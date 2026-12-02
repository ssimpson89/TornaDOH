package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- helpers ----

// fakeAnswer turns a query into a response with n A records (n large => >512 bytes).
func fakeAnswer(q []byte, n int) []byte {
	ans := append([]byte(nil), q...)
	ans[2] |= 0x80
	ans[3] = 0x80
	qq, _ := parseQuestion(q)
	ans = ans[:qq.end]
	setCounts(ans, 1, n, 0, 0)
	for i := 0; i < n; i++ {
		ans = append(ans, 0xC0, 0x0C, 0, typeA, 0, classINET, 0, 0, 0, 60, 0, 4, 192, 0, 2, byte(i))
	}
	return ans
}

func withOPT(q []byte, size uint16) []byte {
	q = append([]byte(nil), q...)
	binary.BigEndian.PutUint16(q[10:], 1)
	return append(q, 0, 0, typeOPT, byte(size>>8), byte(size), 0, 0, 0, 0, 0, 0)
}

func query(t *testing.T, name string) []byte {
	t.Helper()
	q, err := buildQuery(name, typeA)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// wireQuery is a query as the resolver puts it on the wire (ID 0).
func wireQuery(t *testing.T) []byte {
	q := query(t, "example.com")
	q[0], q[1] = 0, 0
	return q
}

type fake struct {
	port string
	tls  *tls.Config // client config trusting the fake's cert
	sni  chan string // ServerName from each TLS ClientHello
	hits atomic.Int32
}

// fakeDoH runs a TLS DoH server (cert valid for 127.0.0.1 and example.com;
// every httptest server shares that cert) and records SNI and hit count.
func fakeDoH(t *testing.T, h http.HandlerFunc) *fake {
	t.Helper()
	f := &fake{sni: make(chan string, 64)}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		h(w, r)
	}))
	ts.EnableHTTP2 = true
	ts.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		select {
		case f.sni <- hello.ServerName:
		default:
		}
		return nil, nil
	}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	f.tls = &tls.Config{RootCAs: pool}
	_, f.port, _ = net.SplitHostPort(ts.Listener.Addr().String())
	return f
}

// ipSpec addresses the fake the way presets do: IP in the URL, so no SNI.
func (f *fake) ipSpec() endpointSpec {
	return endpointSpec{url: "https://127.0.0.1:" + f.port + "/dns-query"}
}

// hostSpec addresses it like a custom -u hostname -b ip: SNI + pinned dial.
func (f *fake) hostSpec() endpointSpec {
	return endpointSpec{url: "https://example.com:" + f.port + "/dns-query", dialIP: "127.0.0.1"}
}

func mustUpstream(t *testing.T, cfg *tls.Config, specs ...endpointSpec) *upstream {
	t.Helper()
	u, err := newUpstream("fake", specs, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// fakeUp starts a fake server and returns it plus a one-endpoint upstream.
func fakeUp(t *testing.T, h http.HandlerFunc) (*fake, *upstream) {
	t.Helper()
	f := fakeDoH(t, h)
	return f, mustUpstream(t, f.tls, f.ipSpec())
}

func dohHandler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != dnsMessage {
			http.Error(w, "bad request", 400)
			return
		}
		if _, ok := r.Header["Idempotency-Key"]; ok {
			t.Errorf("Idempotency-Key must not be sent on the wire")
		}
		q, _ := io.ReadAll(r.Body)
		if q[0] != 0 || q[1] != 0 {
			t.Errorf("query ID on the wire should be 0, got %x%x", q[0], q[1])
		}
		n := 1
		if qq, _ := parseQuestion(q); strings.HasPrefix(qq.name, "big.") {
			n = 60
		}
		w.Header().Set("Content-Type", dnsMessage)
		w.Write(fakeAnswer(q, n))
	}
}

func failHandler(w http.ResponseWriter, r *http.Request) { http.Error(w, "nope", 500) }

func withCooldown(t *testing.T, d time.Duration) {
	old := cooldown
	cooldown = d
	t.Cleanup(func() { cooldown = old })
}

func startServer(t *testing.T, srv *server) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go srv.serveUDP(pc)
	go srv.serveTCP(ln)
	return addr
}

func serve(t *testing.T, ups ...*upstream) string {
	return startServer(t, newServer(&resolver{ups: ups, timeout: 2 * time.Second}, false))
}

func udpQuery(t *testing.T, addr string, q []byte) []byte {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(q)
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func tcpWrite(t *testing.T, c net.Conn, q []byte) {
	t.Helper()
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		t.Fatal(err)
	}
}

func tcpRead(t *testing.T, c net.Conn) []byte {
	t.Helper()
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		t.Fatal(err)
	}
	ans := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, ans); err != nil {
		t.Fatal(err)
	}
	return ans
}

func tcpQuery(t *testing.T, addr string, q []byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	tcpWrite(t, c, q)
	return tcpRead(t, c)
}

// ---- wire format ----

func TestBuildAndParse(t *testing.T) {
	q, err := buildQuery("www.example.com.", typeAAAA)
	if err != nil {
		t.Fatal(err)
	}
	qq, err := parseQuestion(q)
	if err != nil {
		t.Fatal(err)
	}
	if qq.name != "www.example.com." || qq.qtype != typeAAAA || qq.qclass != classINET || qq.end != len(q) {
		t.Fatalf("got %+v len %d", qq, len(q))
	}
	for _, c := range []struct {
		q    []byte
		want int
	}{
		{q, 512},               // no EDNS
		{withOPT(q, 100), 512}, // below floor
		{withOPT(q, 1000), 1000},
		{withOPT(q, 4096), maxUDPSize}, // capped to avoid fragmentation
	} {
		if got := udpSize(c.q); got != c.want {
			t.Errorf("udpSize = %d, want %d", got, c.want)
		}
	}
	ips := answerIPs(fakeAnswer(q, 3))
	if len(ips) != 3 || ips[2].String() != "192.0.2.2" {
		t.Fatalf("answerIPs = %v", ips)
	}
}

func TestReadNameEscapes(t *testing.T) {
	msg := make([]byte, headerLen)
	binary.BigEndian.PutUint16(msg[4:], 1)
	msg = append(msg, 7, 'e', 'v', '\n', 'i', '.', 'l', '\\', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	qq, err := parseQuestion(msg)
	if err != nil {
		t.Fatal(err)
	}
	if want := `ev\010i\.l\\.com.`; qq.name != want {
		t.Fatalf("name = %q, want %q", qq.name, want)
	}
}

func TestMalformedNames(t *testing.T) {
	loop := make([]byte, headerLen+2)
	binary.BigEndian.PutUint16(loop[4:], 1)
	loop[12], loop[13] = 0xC0, 0x0C
	if _, err := readName(loop, headerLen); err == nil {
		t.Fatal("expected error on pointer loop")
	}
	if _, err := parseQuestion([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error on short message")
	}
}

func TestErrorRepliesAndTruncate(t *testing.T) {
	q := query(t, "example.com")

	tr := truncate(fakeAnswer(q, 50), q)
	if tr[2]&0x02 == 0 || ancount(tr) != 0 || arcount(tr) != 0 || len(tr) != len(q) {
		t.Fatalf("bad truncate: % x", tr)
	}
	sf := errorReply(q, rcodeServFail)
	if !bytes.Equal(sf[:2], q[:2]) || sf[2]&0x80 == 0 || rcode(sf) != rcodeServFail || qdcount(sf) != 1 || arcount(sf) != 0 {
		t.Fatalf("bad servfail: % x", sf)
	}
	if rcode(errorReply(q[:headerLen+2], rcodeServFail)) != rcodeFormErr {
		t.Fatal("unreadable question should be FORMERR")
	}

	// EDNS queries get OPT back (RFC 6891), with our size, DO clear.
	eq := withOPT(q, 4096)
	eq[len(eq)-5] = 0x80 // set DO in the query's OPT TTL
	for name, r := range map[string][]byte{
		"servfail": errorReply(eq, rcodeServFail),
		"truncate": truncate(fakeAnswer(q, 50), eq),
	} {
		if arcount(r) != 1 {
			t.Fatalf("%s: arcount = %d, want 1 (OPT)", name, arcount(r))
		}
		size, ok := findOPT(r)
		if !ok || size != maxUDPSize {
			t.Fatalf("%s: OPT size = %d ok=%v", name, size, ok)
		}
		if r[len(r)-5] != 0 {
			t.Fatalf("%s: DO bit should be clear", name)
		}
	}
}

func TestCheckResponse(t *testing.T) {
	q := query(t, "Example.COM")
	good := fakeAnswer(q, 1)
	if err := checkResponse(q, good); err != nil {
		t.Fatalf("good reply rejected: %v", err)
	}
	lower := fakeAnswer(query(t, "example.com"), 1)
	if err := checkResponse(q, lower); err != nil {
		t.Fatalf("names should compare case-insensitively: %v", err)
	}
	nx := append([]byte(nil), good...)
	nx[3] = 0x83 // NXDOMAIN is a valid answer, not a failure
	if err := checkResponse(q, nx); err != nil {
		t.Fatalf("NXDOMAIN rejected: %v", err)
	}
	bad := map[string][]byte{
		"html":         []byte("<html><body>Please log in to continue</body></html>"),
		"not response": q,
		"other name":   fakeAnswer(query(t, "evil.example"), 1),
		"other qtype":  func() []byte { a, _ := buildQuery("example.com", typeAAAA); return fakeAnswer(a, 1) }(),
		"short":        good[:10],
		"no question":  func() []byte { b := append([]byte(nil), good[:headerLen]...); setCounts(b, 0, 0, 0, 0); return b }(),
	}
	for name, ans := range bad {
		if err := checkResponse(q, ans); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---- server ----

func TestEndToEnd(t *testing.T) {
	_, u := fakeUp(t, dohHandler(t))
	addr := serve(t, u)

	q := query(t, "example.com")
	ans := udpQuery(t, addr, q)
	if !bytes.Equal(ans[:2], q[:2]) {
		t.Fatalf("ID not restored: got %x want %x", ans[:2], q[:2])
	}
	if ips := answerIPs(ans); len(ips) != 1 || ips[0].String() != "192.0.2.0" {
		t.Fatalf("udp answer IPs = %v", ips)
	}

	big := query(t, "big.example.com")
	if tr := udpQuery(t, addr, big); tr[2]&0x02 == 0 {
		t.Fatal("big UDP answer without EDNS should be truncated")
	}
	if full := udpQuery(t, addr, withOPT(big, 4096)); full[2]&0x02 != 0 || ancount(full) != 60 {
		t.Fatal("big UDP answer with EDNS should fit in 1232")
	}
	if full := tcpQuery(t, addr, big); full[2]&0x02 != 0 || ancount(full) != 60 {
		t.Fatalf("TCP answer should be complete, got ancount %d", ancount(full))
	}
}

func TestTCPIgnoresResponsesAndHandlesSeveralQueries(t *testing.T) {
	_, u := fakeUp(t, dohHandler(t))
	addr := serve(t, u)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))

	q1, q2 := query(t, "a.example"), query(t, "b.example")
	tcpWrite(t, c, fakeAnswer(q1, 1)) // a response, must be ignored
	tcpWrite(t, c, q1)
	tcpWrite(t, c, q2)
	for _, q := range [][]byte{q1, q2} {
		if a := tcpRead(t, c); !bytes.Equal(a[:2], q[:2]) || checkResponse(q, a) != nil {
			t.Fatalf("wrong reply for %x", q[:2])
		}
	}
}

func TestNonQueryOpcodeGetsNotImp(t *testing.T) {
	f, u := fakeUp(t, dohHandler(t))
	addr := serve(t, u)
	q := query(t, "example.com")
	q[2] = q[2]&^0x78 | 4<<3 // opcode NOTIFY
	if a := udpQuery(t, addr, q); rcode(a) != rcodeNotImp {
		t.Fatalf("got %s, want NOTIMP", rcodeName(rcode(a)))
	}
	if f.hits.Load() != 0 {
		t.Fatal("NOTIFY must not be forwarded upstream")
	}
}

func TestUDPOverloadAnswersServfail(t *testing.T) {
	f, u := fakeUp(t, dohHandler(t))
	srv := newServer(&resolver{ups: []*upstream{u}, timeout: 2 * time.Second}, false)
	srv.sem = make(chan struct{}) // no capacity: every query is "over the limit"
	addr := startServer(t, srv)
	if a := udpQuery(t, addr, query(t, "example.com")); rcode(a) != rcodeServFail {
		t.Fatalf("got %s, want SERVFAIL", rcodeName(rcode(a)))
	}
	if f.hits.Load() != 0 {
		t.Fatal("overloaded query should not reach upstream")
	}
}

// ---- upstream behaviour ----

func TestFailoverToNextUpstream(t *testing.T) {
	_, bad := fakeUp(t, failHandler)
	_, good := fakeUp(t, dohHandler(t))
	addr := serve(t, bad, good)
	if ans := udpQuery(t, addr, query(t, "example.com")); rcode(ans) != 0 || ancount(ans) != 1 {
		t.Fatalf("failover answer rcode=%d an=%d", rcode(ans), ancount(ans))
	}
}

func TestAllUpstreamsDownServfail(t *testing.T) {
	_, bad := fakeUp(t, failHandler)
	addr := serve(t, bad)
	if ans := udpQuery(t, addr, query(t, "example.com")); rcode(ans) != rcodeServFail {
		t.Fatalf("want SERVFAIL, got %s", rcodeName(rcode(ans)))
	}
}

func TestBadRepliesFailOver(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"captive portal": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<html>Please log in to continue browsing</html>"))
		},
		"wrong question": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", dnsMessage)
			w.Write(fakeAnswer(query(t, "evil.example"), 1))
		},
		"oversized": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", dnsMessage)
			w.Write(make([]byte, 65536))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			_, bad := fakeUp(t, h)
			good, gu := fakeUp(t, dohHandler(t))
			addr := serve(t, bad, gu)
			if a := udpQuery(t, addr, query(t, "example.com")); rcode(a) != 0 || ancount(a) != 1 {
				t.Fatalf("rcode=%s an=%d", rcodeName(rcode(a)), ancount(a))
			}
			if good.hits.Load() != 1 {
				t.Fatal("expected failover to the good upstream")
			}
		})
	}
}

func TestSlowEndpointStaysWithinBudget(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	_, slow := fakeUp(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	_, good := fakeUp(t, dohHandler(t))
	res := &resolver{ups: []*upstream{slow, good}, timeout: 600 * time.Millisecond}
	start := time.Now()
	ans, _, err := res.resolve(query(t, "example.com"))
	if err != nil || ancount(ans) != 1 {
		t.Fatalf("err=%v", err)
	}
	// The slow endpoint gets at most half the budget, leaving time for the next.
	if el := time.Since(start); el > 500*time.Millisecond {
		t.Fatalf("took %v; slow endpoint should have been cut off at ~300ms", el)
	}
}

func TestCooldownSkipsThenRecovers(t *testing.T) {
	withCooldown(t, 150*time.Millisecond)
	var healthy atomic.Bool
	ok := dohHandler(t)
	first, fu := fakeUp(t, func(w http.ResponseWriter, r *http.Request) {
		if healthy.Load() {
			ok(w, r)
			return
		}
		failHandler(w, r)
	})
	second, su := fakeUp(t, ok)
	res := &resolver{ups: []*upstream{fu, su}, timeout: 2 * time.Second}
	q := query(t, "example.com")

	for i := 0; i < 3; i++ {
		if _, _, err := res.resolve(q); err != nil {
			t.Fatal(err)
		}
	}
	if first.hits.Load() != 1 || second.hits.Load() != 3 {
		t.Fatalf("failed endpoint should be skipped during cooldown: first=%d second=%d",
			first.hits.Load(), second.hits.Load())
	}

	healthy.Store(true)
	time.Sleep(200 * time.Millisecond)
	if _, via, err := res.resolve(q); err != nil || first.hits.Load() != 2 {
		t.Fatalf("after cooldown the first upstream should be tried again (via %s, err %v)", via, err)
	}
	if second.hits.Load() != 3 {
		t.Fatal("recovered first upstream should be preferred again")
	}
}

// blackholeProxy forwards TCP to a backend. blackhole() silently drops all
// traffic on existing connections (like a middlebox killing a flow) while new
// connections still work.
type blackholeProxy struct {
	addr  string
	dials atomic.Int32
	mu    sync.Mutex
	dead  []*atomic.Bool
	conns []net.Conn
}

func startBlackholeProxy(t *testing.T, backend string) *blackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &blackholeProxy{addr: ln.Addr().String()}
	t.Cleanup(func() {
		ln.Close()
		p.mu.Lock()
		for _, c := range p.conns {
			c.Close()
		}
		p.mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", backend)
			if err != nil {
				c.Close()
				continue
			}
			p.dials.Add(1)
			dead := &atomic.Bool{}
			p.mu.Lock()
			p.dead = append(p.dead, dead)
			p.conns = append(p.conns, c, b)
			p.mu.Unlock()
			pipe := func(dst, src net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					if err != nil {
						dst.Close()
						return
					}
					if !dead.Load() {
						dst.Write(buf[:n])
					}
				}
			}
			go pipe(b, c)
			go pipe(c, b)
		}
	}()
	return p
}

func (p *blackholeProxy) blackhole() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.dead {
		d.Store(true)
	}
}

func TestDeadPooledConnectionIsReplaced(t *testing.T) {
	withCooldown(t, 10*time.Millisecond)
	f := fakeDoH(t, dohHandler(t))
	p := startBlackholeProxy(t, "127.0.0.1:"+f.port)
	_, port, _ := net.SplitHostPort(p.addr)
	u := mustUpstream(t, f.tls, endpointSpec{url: "https://127.0.0.1:" + port + "/dns-query"})
	res := &resolver{ups: []*upstream{u}, timeout: 600 * time.Millisecond}
	q := query(t, "example.com")

	if _, _, err := res.resolve(q); err != nil {
		t.Fatal(err)
	}
	p.blackhole() // the pooled connection is now silently dead
	if _, _, err := res.resolve(q); err == nil {
		t.Fatal("query over a black-holed connection should fail")
	}
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	if _, _, err := res.resolve(q); err != nil {
		t.Fatalf("after a failure the next query should use a fresh connection: %v", err)
	}
	if el := time.Since(start); el > 250*time.Millisecond {
		t.Fatalf("recovery took %v; it waited on the dead connection", el)
	}
	if n := p.dials.Load(); n != 2 {
		t.Fatalf("dials = %d, want 2 (original + replacement)", n)
	}
}

func TestIPEndpointSendsNoSNI(t *testing.T) {
	f := fakeDoH(t, dohHandler(t))
	u := mustUpstream(t, f.tls, f.ipSpec())
	if _, err := u.eps[0].exchange(context.Background(), wireQuery(t)); err != nil {
		t.Fatal(err)
	}
	if got := <-f.sni; got != "" {
		t.Fatalf("IP endpoint sent SNI %q; it must send none", got)
	}
}

func TestHostnameEndpointSendsSNI(t *testing.T) {
	f := fakeDoH(t, dohHandler(t))
	u := mustUpstream(t, f.tls, f.hostSpec())
	if _, err := u.eps[0].exchange(context.Background(), wireQuery(t)); err != nil {
		t.Fatal(err)
	}
	if got := <-f.sni; got != "example.com" {
		t.Fatalf("hostname endpoint sent SNI %q, want example.com", got)
	}
}

// ---- config ----

func TestPresetsAreIPURLs(t *testing.T) {
	for _, p := range presets {
		ups, err := buildUpstreams([]*upstreamSpec{{raw: p.name}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(ups[0].eps) != len(p.ips) {
			t.Fatalf("%s: %d endpoints, want %d", p.name, len(ups[0].eps), len(p.ips))
		}
		for i, e := range ups[0].eps {
			if want := "https://" + p.ips[i] + "/dns-query"; e.url != want {
				t.Errorf("%s endpoint %d url = %s, want %s", p.name, i, e.url, want)
			}
		}
	}
}

func TestUpstreamSpecs(t *testing.T) {
	ups, err := buildUpstreams(nil, nil)
	if err != nil || len(ups) != 1 || ups[0].name != "cloudflare" {
		t.Fatalf("default should be cloudflare: %v %v", ups, err)
	}
	cases := []struct {
		specs []*upstreamSpec
		ok    bool
	}{
		{[]*upstreamSpec{{raw: "Quad9"}, {raw: "google"}}, true},
		{[]*upstreamSpec{{raw: "https://9.9.9.9/dns-query"}}, true},
		{[]*upstreamSpec{{raw: "https://doh.example/dns-query", boot: []string{"192.0.2.1"}}}, true},
		{[]*upstreamSpec{{raw: "https://doh.example/dns-query"}}, false}, // hostname without -b
		{[]*upstreamSpec{{raw: "quad9", boot: []string{"192.0.2.1"}}}, false},
		{[]*upstreamSpec{{raw: "http://1.1.1.1/dns-query"}}, false},
		{[]*upstreamSpec{{raw: "opendns"}}, false},
	}
	for _, c := range cases {
		_, err := buildUpstreams(c.specs, nil)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", c.specs[0].raw, err, c.ok)
		}
	}
}

func TestBootstrapFlagOrdering(t *testing.T) {
	c := &config{}
	fs := newFlagSet("t", c)
	err := fs.Parse([]string{"-u", "https://a.example/dns-query", "-b", "192.0.2.1,192.0.2.2",
		"--upstream", "quad9", "-u", "https://b.example/dns-query", "--bootstrap", "192.0.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.specs) != 3 || len(c.specs[0].boot) != 2 || len(c.specs[1].boot) != 0 || c.specs[2].boot[0] != "192.0.2.3" {
		t.Fatalf("specs = %+v %+v %+v", *c.specs[0], *c.specs[1], *c.specs[2])
	}
	quiet := newFlagSet("t", &config{})
	quiet.SetOutput(io.Discard)
	if err := quiet.Parse([]string{"-b", "192.0.2.1"}); err == nil {
		t.Fatal("-b before any -u should fail")
	}
	args, err := serviceArgs(c)
	if err != nil || args[0] != "run" || !strings.Contains(strings.Join(args, " "), "-u https://a.example/dns-query -b 192.0.2.1,192.0.2.2 -u quad9") {
		t.Fatalf("serviceArgs = %v %v", args, err)
	}
}

func TestValidateConfig(t *testing.T) {
	good := config{listen: "127.0.0.1", port: 53, timeout: 4 * time.Second}
	if err := validateConfig(&good); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*config){
		"zero timeout":     func(c *config) { c.timeout = 0 },
		"negative timeout": func(c *config) { c.timeout = -time.Second },
		"port 0":           func(c *config) { c.port = 0 },
		"port too big":     func(c *config) { c.port = 70000 },
		"hostname listen":  func(c *config) { c.listen = "localhost" },
	} {
		c := good
		mod(&c)
		if validateConfig(&c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadPid(t *testing.T) {
	dir := t.TempDir()
	for content, ok := range map[string]bool{"4242\n": true, "-5\n": false, "1\n": false, "0": false, "abc": false} {
		p := filepath.Join(dir, "pid")
		os.WriteFile(p, []byte(content), 0o644)
		if _, err := readPid(p); (err == nil) != ok {
			t.Errorf("readPid(%q) err=%v, want ok=%v", content, err, ok)
		}
	}
	if !processAlive(os.Getpid()) {
		t.Fatal("own process should be alive")
	}
}

func TestWritePidfileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "victim")
	os.WriteFile(target, []byte("keep"), 0o644)
	link := filepath.Join(dir, "tornadoh.pid")
	os.Symlink(target, link)
	if err := writePidfile(link); err == nil {
		t.Fatal("writePidfile followed a symlink")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("symlink target was overwritten")
	}
}

// ---- fuzz ----

func FuzzWireHelpers(f *testing.F) {
	q, _ := buildQuery("example.com", typeA)
	f.Add(q)
	f.Add(withOPT(q, 4096))
	f.Add(fakeAnswer(q, 3))
	f.Add([]byte{})
	f.Add(make([]byte, headerLen))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseQuestion(b)
		udpSize(b)
		findOPT(b)
		answerIPs(b)
		checkResponse(q, b)
		checkResponse(b, b)
		if len(b) >= headerLen {
			readName(b, headerLen)
			if r := errorReply(b, rcodeServFail); len(r) < headerLen || r[2]&0x80 == 0 {
				t.Fatal("errorReply produced a non-response")
			}
			if r := truncate(b, b); len(r) > len(b)+11 {
				t.Fatal("truncate grew the message")
			}
		}
	})
}

func TestIsTornadoh(t *testing.T) {
	// The test binary is TornaDOH.test, so it counts as tornadoh.
	if !isTornadoh(os.Getpid()) {
		t.Error("our own pid should count")
	}
	if isTornadoh(1 << 22) { // above any pid_max
		t.Error("a pid that doesn't exist counted")
	}
	if isTornadoh(1) { // init/launchd: alive, but not us
		t.Error("pid 1 counted as tornadoh")
	}
}

func TestWritePidfileKeepsOthersFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to make a file owned by someone else")
	}
	p := filepath.Join(t.TempDir(), "pid")
	os.WriteFile(p, []byte("keep me\n"), 0o666)
	os.Chown(p, 65534, 65534)
	if err := writePidfile(p); err == nil {
		t.Fatal("wrote into another user's pidfile")
	}
	if b, _ := os.ReadFile(p); string(b) != "keep me\n" {
		t.Errorf("their file was changed to %q", b)
	}
}

func TestSdNotify(t *testing.T) {
	dir, err := os.MkdirTemp("", "sd") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "n")
	pc, err := net.ListenPacket("unixgram", sock)
	if err != nil {
		t.Skip("no unixgram:", err)
	}
	defer pc.Close()
	t.Setenv("NOTIFY_SOCKET", sock)
	sdNotify("READY=1")
	buf := make([]byte, 64)
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "READY=1" {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
	t.Setenv("NOTIFY_SOCKET", "")
	sdNotify("READY=1") // no socket: must be a no-op
}
