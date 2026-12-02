package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// status answers what people ask first: is tornadoh running, how was it
// started, does it answer, and does this box actually send lookups to it.
// It changes nothing. It exits non-zero when nothing answers.
func status(c *config) error {
	ns := c.listen
	if ip := net.ParseIP(ns); ip.IsUnspecified() {
		ns = "127.0.0.1"
	}
	addr := net.JoinHostPort(ns, strconv.Itoa(c.port))

	if pf, pid, ok := findBackground(c); ok {
		fmt.Printf("background:  running, pid %d (%s)\n", pid, pf)
	} else {
		fmt.Println("background:  not running")
	}
	if _, err := os.Stat(installUnit); err == nil {
		fmt.Printf("service:     installed, %s\n", serviceState())
	} else {
		fmt.Println("service:     not installed")
	}

	ms, rc, err := askLocal(addr, c.timeout+time.Second)
	switch {
	case err != nil:
		fmt.Printf("answering:   no, on %s: %v\n", addr, err)
	case rc != 0:
		fmt.Printf("answering:   on %s, but the upstreams fail (%s); see: tornadoh check\n", addr, rcodeName(rc))
	default:
		fmt.Printf("answering:   yes, on %s (example.com in %dms)\n", addr, ms)
	}
	if c.port != 53 {
		fmt.Printf("system DNS:  no, the system resolver only uses port 53 (this is port %d)\n", c.port)
	} else {
		fmt.Printf("system DNS:  %s\n", systemUses(ns))
	}
	if err != nil {
		return fmt.Errorf("nothing answers on %s", addr)
	}
	return nil
}

func serviceState() string {
	out, _ := exec.Command("systemctl", "is-active", "tornadoh").Output()
	if s := strings.TrimSpace(string(out)); s != "" {
		return s
	}
	return "state unknown"
}

// askLocal sends one query for example.com to addr over UDP.
func askLocal(addr string, timeout time.Duration) (ms int64, rc int, err error) {
	q, err := buildQuery("example.com", typeA)
	if err != nil {
		return 0, 0, err
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.Write(q); err != nil {
		return 0, 0, err
	}
	buf := make([]byte, maxUDPSize)
	n, err := conn.Read(buf)
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			err = errors.New("nothing is listening")
		case errors.As(err, &ne) && ne.Timeout():
			err = errors.New("no reply")
		}
		return 0, 0, err
	}
	if err := checkResponse(q, buf[:n]); err != nil {
		return 0, 0, err
	}
	return time.Since(start).Milliseconds(), rcode(buf[:n]), nil
}

// systemUses says whether this box's resolver sends lookups to ns.
func systemUses(ns string) string {
	conf, err := os.ReadFile(resolvPath)
	if err != nil {
		return fmt.Sprintf("unknown (%v)", err)
	}
	switch {
	case onlyNameservers(string(conf), ns):
		return "yes, " + resolvPath + " points here"
	case usesResolvedStub(string(conf)):
		link := resolvedLinkFor(ns)
		switch {
		case link == "":
		case link == "Global" || resolvedCatchAll(link):
			return "yes, systemd-resolved sends lookups here (" + link + ")"
		default:
			return "partly, systemd-resolved has it on " + link + " but not for all names (no ~. domain); see: tornadoh howto"
		}
		return "no, systemd-resolved uses other servers; see: tornadoh howto"
	case slices.Contains(nameservers(string(conf)), ns):
		return "partly, " + resolvPath + " lists it alongside other servers"
	}
	return "no; see: tornadoh howto"
}

// resolvedCatchAll reports whether a link (as named by resolvectl, e.g.
// "Link 2 (ens3)") has the catch-all routing domain "~.".
func resolvedCatchAll(link string) bool {
	out, err := exec.Command("resolvectl", "domain").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		name, domains, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(name) == link && slices.Contains(strings.Fields(domains), "~.") {
			return true
		}
	}
	return false
}

// resolvedLinkFor returns the systemd-resolved link (or "Global") whose DNS
// servers include ns, from `resolvectl dns` lines like "Link 2 (ens3): 127.0.0.1".
func resolvedLinkFor(ns string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "resolvectl", "dns").Output()
	if err != nil {
		return ""
	}
	found := ""
	for _, line := range strings.Split(string(out), "\n") {
		name, servers, ok := strings.Cut(line, ":")
		if ok && slices.Contains(strings.Fields(servers), ns) {
			if found = strings.TrimSpace(name); strings.HasPrefix(found, "Link") {
				return found // an interface says more than "Global"
			}
		}
	}
	return found
}
