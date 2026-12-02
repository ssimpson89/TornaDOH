package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// tornadoh never changes the system resolver itself. `tornadoh howto` looks
// at how this box manages DNS and prints the commands that point it at
// tornadoh, and the ones that put it back.

// Swappable in tests.
var (
	resolvPath    = "/etc/resolv.conf"
	routePath     = "/proc/net/route"
	serviceActive = func(name string) bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, _ := exec.CommandContext(ctx, "systemctl", "is-active", name).Output()
		return strings.TrimSpace(string(out)) == "active"
	}
)

// usesResolvedStub reports whether every nameserver is systemd-resolved's
// stub listener, i.e. glibc asks resolved and resolved decides.
func usesResolvedStub(conf string) bool {
	n := 0
	for _, line := range strings.Split(conf, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			if f[1] != "127.0.0.53" && f[1] != "127.0.0.54" {
				return false
			}
			n++
		}
	}
	return n > 0
}

// defaultIface is the interface holding the IPv4 default route.
func defaultIface() string {
	b, _ := os.ReadFile(routePath)
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[1] == "00000000" {
			return f[0]
		}
	}
	return "IFACE" // none found; the user picks one from: ip -br link
}

// newResolvConf keeps the search/domain/options lines (so short hostnames
// and tuning still work) and replaces the nameservers with ours.
func newResolvConf(old, ns string) []string {
	var out []string
	for _, line := range strings.Split(old, "\n") {
		if f := strings.Fields(line); len(f) > 1 && (f[0] == "search" || f[0] == "domain" || f[0] == "options") {
			out = append(out, strings.Join(f, " "))
		}
	}
	return append(out, "nameserver "+ns)
}

func howto(c *config) string {
	ns := c.listen
	if ip := net.ParseIP(ns); ip.IsUnspecified() {
		ns = "127.0.0.1"
	}
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	if c.port != 53 {
		p("Note: the system resolver can only use port 53, so run tornadoh without -p %d.\n", c.port)
	}
	p("With tornadoh running, check that it answers:\n\n  dig @%s example.com\n", ns)

	conf, err := os.ReadFile(resolvPath)
	fi, lerr := os.Lstat(resolvPath)
	nm := serviceActive("NetworkManager")
	switch {
	case err == nil && usesResolvedStub(string(conf)):
		ifc := defaultIface()
		p("This box resolves names through systemd-resolved. Point it at tornadoh (nothing is written to disk):\n")
		p("  sudo resolvectl dns %s %s", ifc, ns)
		p("  sudo resolvectl domain %s '~.'", ifc)
		p("\nIf a DHCP renewal puts the old servers back, run those two again.")
		p("To undo (a reboot does it too):\n")
		p("  sudo resolvectl revert %s", ifc)
		if nm {
			p("  sudo nmcli device reapply %s       # NetworkManager hands its DNS settings back", ifc)
		} else {
			p("  sudo networkctl reconfigure %s     # networkd hands its DNS settings back", ifc)
		}
	case err == nil && lerr == nil && fi.Mode()&os.ModeSymlink == 0:
		lines := strings.Join(newResolvConf(string(conf), ns), `\n`)
		if nm {
			p("NetworkManager writes %s on this box. Replace its contents:\n", resolvPath)
			p("  printf '%s\\n' | sudo tee %s", lines, resolvPath)
			p("\nNetworkManager rewrites the file when the connection changes; run that again if it does.")
			p("To undo, have NetworkManager write the file now:\n")
			p("  sudo nmcli general reload dns-rc")
		} else {
			p("%s is a plain file on this box. Keep a copy, then replace its contents:\n", resolvPath)
			p("  sudo cp %s %s.pre-tornadoh", resolvPath, resolvPath)
			p("  printf '%s\\n' | sudo tee %s", lines, resolvPath)
			p("\nTo undo:\n")
			p("  sudo cp %s.pre-tornadoh %s", resolvPath, resolvPath)
		}
	default:
		if target, _ := os.Readlink(resolvPath); target != "" {
			p("%s is a symlink to %s, which another program generates.", resolvPath, target)
		} else {
			p("Couldn't read %s (%v).", resolvPath, err)
		}
		p("See \"Pointing the system at it permanently\" in the README.")
	}
	return b.String()
}
