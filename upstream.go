package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

const dnsMessage = "application/dns-message"

// cooldown is how long an endpoint is skipped after a failure. After that it
// gets tried again, so a recovered provider is picked back up. Var for tests.
var cooldown = 30 * time.Second

// preset is a built-in DoH provider. Endpoints are addressed by IP
// (https://<ip>/dns-query) so tornadoh needs no DNS to find its DNS server,
// and no hostname appears in the TLS handshake (Go sends no SNI for an IP).
// Some firewalls reset DoH connections that announce a provider hostname
// such as cloudflare-dns.com. Certificates are still verified: each of these
// providers lists its service IPs in its certificate.
type preset struct {
	name string
	ips  []string
	desc string
}

// The first entry is the default.
var presets = []preset{
	{"cloudflare", []string{"1.1.1.1", "1.0.0.1"}, "Cloudflare (default)"},
	{"quad9", []string{"9.9.9.9", "149.112.112.112"}, "Quad9, malware blocking + DNSSEC validation"},
	{"google", []string{"8.8.8.8", "8.8.4.4"}, "Google Public DNS"},
}

func findPreset(name string) (preset, bool) {
	for _, p := range presets {
		if strings.EqualFold(p.name, name) {
			return p, true
		}
	}
	return preset{}, false
}

func ipURL(ip string) string {
	if strings.Contains(ip, ":") {
		ip = "[" + ip + "]" // IPv6
	}
	return "https://" + ip + "/dns-query"
}

// endpoint is one address of an upstream.
type endpoint struct {
	url       string
	addr      string // IP we connect to, for logs
	newClient func() *http.Client
	client    atomic.Pointer[http.Client]
	failedAt  atomic.Int64 // unix nanos of the last failure; 0 when healthy
}

type endpointSpec struct {
	url    string
	dialIP string // connect here instead of the URL host; "" if the URL host is already an IP
}

func newEndpoint(s endpointSpec, tlsConf *tls.Config) (*endpoint, error) {
	u, err := url.Parse(s.url)
	if err != nil {
		return nil, fmt.Errorf("upstream %q: %w", s.url, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("upstream %q: must be an https:// URL", s.url)
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "443"
	}
	dialIP := s.dialIP
	if dialIP == "" {
		if net.ParseIP(host) == nil {
			return nil, fmt.Errorf("upstream %q uses a hostname; add -b <ip> after it so tornadoh "+
				"doesn't need DNS to find its DNS server (or put the IP in the URL if the cert covers it)", s.url)
		}
		dialIP = host
	}
	if tlsConf == nil {
		tlsConf = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	target := net.JoinHostPort(dialIP, port)
	dialer := &net.Dialer{Timeout: 2 * time.Second, KeepAlive: 15 * time.Second}
	e := &endpoint{url: s.url, addr: dialIP}
	e.newClient = func() *http.Client {
		return &http.Client{Transport: &http.Transport{
			// Always dial the pinned IP, never resolve the URL host.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, target)
			},
			TLSClientConfig:     tlsConf,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        8,
			MaxIdleConnsPerHost: 8,
			// Stay under typical middlebox idle timeouts, so we close idle
			// connections before something on the path silently drops them.
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
		}}
	}
	e.client.Store(e.newClient())
	return e, nil
}

func (e *endpoint) cooling(now time.Time) bool {
	f := e.failedAt.Load()
	return f != 0 && now.Sub(time.Unix(0, f)) < cooldown
}

// resetConns swaps in a fresh client. A connection a middlebox has
// black-holed still looks healthy to the kernel and stays pooled; without
// this, every later query would wait out its timeout on that dead connection
// until TCP keepalive gives up minutes later. The old client's connections
// close when idle (IdleConnTimeout).
func (e *endpoint) resetConns() {
	old := e.client.Swap(e.newClient())
	old.CloseIdleConnections()
}

// exchange sends one wire-format query and returns a validated reply. Any
// failure puts the endpoint in cooldown.
func (e *endpoint) exchange(ctx context.Context, q []byte) ([]byte, error) {
	ans, err := e.roundTrip(ctx, q)
	if err != nil {
		e.failedAt.Store(time.Now().UnixNano())
		return nil, err
	}
	e.failedAt.Store(0)
	return ans, nil
}

func (e *endpoint) roundTrip(ctx context.Context, q []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dnsMessage)
	req.Header.Set("Accept", dnsMessage)
	req.Header.Set("User-Agent", "tornadoh")
	// A DNS query is safe to resend. A nil Idempotency-Key tells net/http so
	// without sending the header, which lets it transparently retry a request
	// that hit a pooled connection the far end had already closed.
	req.Header["Idempotency-Key"] = nil

	resp, err := e.client.Load().Do(req)
	if err != nil {
		e.resetConns()
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != dnsMessage {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("reply is %q, not %s (a proxy or captive portal?)",
			resp.Header.Get("Content-Type"), dnsMessage)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMsgSize+1))
	if err != nil {
		e.resetConns()
		return nil, err
	}
	if len(body) > maxMsgSize {
		return nil, errors.New("reply larger than 65535 bytes")
	}
	if err := checkResponse(q, body); err != nil {
		return nil, err
	}
	return body, nil
}

// upstream is a named provider with one or more endpoints.
type upstream struct {
	name string
	eps  []*endpoint
}

func newUpstream(name string, specs []endpointSpec, tlsConf *tls.Config) (*upstream, error) {
	u := &upstream{name: name}
	for _, s := range specs {
		e, err := newEndpoint(s, tlsConf)
		if err != nil {
			return nil, err
		}
		u.eps = append(u.eps, e)
	}
	return u, nil
}

func (u *upstream) addrs() string {
	a := make([]string, len(u.eps))
	for i, e := range u.eps {
		a[i] = e.addr
	}
	return strings.Join(a, ",")
}

type resolver struct {
	ups     []*upstream
	timeout time.Duration // budget for one query across all attempts
}

type candidate struct {
	u *upstream
	e *endpoint
}

// order lists endpoints in configured order with healthy ones first.
// Endpoints in cooldown come last rather than being dropped, so a total
// outage still keeps trying.
func (r *resolver) order(now time.Time) []candidate {
	var fresh, cooling []candidate
	for _, u := range r.ups {
		for _, e := range u.eps {
			if e.cooling(now) {
				cooling = append(cooling, candidate{u, e})
			} else {
				fresh = append(fresh, candidate{u, e})
			}
		}
	}
	return append(fresh, cooling...)
}

// resolve answers q within r.timeout. Each attempt gets at most half the
// budget so one black-holed endpoint can't eat all of it. It returns the
// reply and a "name/ip" label of whoever answered.
func (r *resolver) resolve(q []byte) ([]byte, string, error) {
	// RFC 8484 4.1: use ID 0 on the wire (cache friendly), restore it after.
	wire := append([]byte(nil), q...)
	wire[0], wire[1] = 0, 0
	deadline := time.Now().Add(r.timeout)
	var errs []string
	for _, c := range r.order(time.Now()) {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			errs = append(errs, "out of time")
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), min(remaining, r.timeout/2))
		ans, err := c.e.exchange(ctx, wire)
		cancel()
		if err == nil {
			ans[0], ans[1] = q[0], q[1]
			return ans, c.u.name + "/" + c.e.addr, nil
		}
		errs = append(errs, c.u.name+"/"+c.e.addr+": "+err.Error())
	}
	return nil, "", errors.New(strings.Join(errs, "; "))
}

func buildUpstreams(specs []*upstreamSpec, tlsConf *tls.Config) ([]*upstream, error) {
	if len(specs) == 0 {
		specs = []*upstreamSpec{{raw: presets[0].name}}
	}
	var ups []*upstream
	for _, s := range specs {
		var (
			name string
			eps  []endpointSpec
		)
		if p, ok := findPreset(s.raw); ok {
			if len(s.boot) > 0 {
				return nil, fmt.Errorf("-b only applies to custom URL upstreams; %q has built-in addresses", p.name)
			}
			name = p.name
			for _, ip := range p.ips {
				eps = append(eps, endpointSpec{url: ipURL(ip)})
			}
		} else if strings.HasPrefix(strings.ToLower(s.raw), "https://") {
			pu, err := url.Parse(s.raw)
			if err != nil {
				return nil, fmt.Errorf("upstream %q: %w", s.raw, err)
			}
			name = pu.Hostname()
			if len(s.boot) == 0 {
				eps = []endpointSpec{{url: s.raw}}
			}
			for _, ip := range s.boot {
				eps = append(eps, endpointSpec{url: s.raw, dialIP: ip})
			}
		} else {
			return nil, fmt.Errorf("unknown upstream %q (built-in: %s, or an https:// URL)", s.raw, presetNames())
		}
		u, err := newUpstream(name, eps, tlsConf)
		if err != nil {
			return nil, err
		}
		ups = append(ups, u)
	}
	return ups, nil
}

func presetNames() string {
	names := make([]string, len(presets))
	for i, p := range presets {
		names[i] = p.name
	}
	return strings.Join(names, ", ")
}
