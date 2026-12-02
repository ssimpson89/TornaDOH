package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHowto(t *testing.T) {
	stub := "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch corp.example\n"
	plain := "# made by NetworkManager\nsearch corp.example\nnameserver 10.0.0.2\n"
	for _, tc := range []struct {
		name, conf string
		symlink    bool
		nm         bool
		want, not  []string
	}{
		{"resolved + networkd", stub, false, false,
			[]string{"resolvectl dns ens3 127.0.0.1", "resolvectl domain ens3 '~.'", "resolvectl revert ens3", "networkctl reconfigure ens3"},
			[]string{"tee", "nmcli"}},
		{"resolved + NetworkManager", stub, false, true,
			[]string{"resolvectl dns ens3 127.0.0.1", "nmcli device reapply ens3"}, []string{"networkctl"}},
		{"NetworkManager file", plain, false, true,
			[]string{`printf 'search corp.example\nnameserver 127.0.0.1\n' | sudo tee`, "nmcli general reload dns-rc"},
			[]string{"resolvectl", "10.0.0.2", ".pre-tornadoh"}},
		{"plain file", plain, false, false,
			[]string{"sudo cp", ".pre-tornadoh", `printf 'search corp.example\nnameserver 127.0.0.1\n' | sudo tee`},
			[]string{"nmcli", "resolvectl"}},
		{"symlink to something else", plain, true, false,
			[]string{"is a symlink to", "README"}, []string{"tee", "resolvectl"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			oldR, oldRoute, oldActive := resolvPath, routePath, serviceActive
			t.Cleanup(func() { resolvPath, routePath, serviceActive = oldR, oldRoute, oldActive })
			resolvPath = filepath.Join(dir, "resolv.conf")
			routePath = filepath.Join(dir, "route")
			serviceActive = func(string) bool { return tc.nm }
			os.WriteFile(routePath, []byte("Iface\tDestination\tGateway\nens3\t0000FEA9\t00000000\nens3\t00000000\t0102000A\n"), 0o644)
			if tc.symlink {
				os.WriteFile(filepath.Join(dir, "generated"), []byte(tc.conf), 0o644)
				os.Symlink(filepath.Join(dir, "generated"), resolvPath)
			} else {
				os.WriteFile(resolvPath, []byte(tc.conf), 0o644)
			}
			got := howto(&config{listen: "127.0.0.1", port: 53})
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(got, n) {
					t.Errorf("unexpected %q in:\n%s", n, got)
				}
			}
		})
	}
}

func TestHowtoMissingResolvConf(t *testing.T) {
	oldR, oldActive := resolvPath, serviceActive
	t.Cleanup(func() { resolvPath, serviceActive = oldR, oldActive })
	resolvPath = filepath.Join(t.TempDir(), "resolv.conf")
	serviceActive = func(string) bool { return false }
	if got := howto(&config{listen: "0.0.0.0", port: 5353}); !strings.Contains(got, "Couldn't read") ||
		!strings.Contains(got, "dig @127.0.0.1") || !strings.Contains(got, "port 53") {
		t.Errorf("got:\n%s", got)
	}
}
