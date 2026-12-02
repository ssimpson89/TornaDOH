package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSystemUses(t *testing.T) {
	old := resolvPath
	t.Cleanup(func() { resolvPath = old })
	resolvPath = filepath.Join(t.TempDir(), "resolv.conf")
	for conf, want := range map[string]string{
		"search corp.example\nnameserver 127.0.0.1\n":   "yes, ",
		"nameserver 127.0.0.1\nnameserver 10.0.0.2\n":   "partly",
		"nameserver 10.0.0.2\n":                         "no; see: tornadoh howto",
		"nameserver 127.0.0.53\noptions edns0 trust-ad": "systemd-resolved",
	} {
		os.WriteFile(resolvPath, []byte(conf), 0o644)
		if got := systemUses("127.0.0.1"); !strings.Contains(got, want) {
			t.Errorf("%q: got %q, want it to contain %q", conf, got, want)
		}
	}
}

func TestAskLocalNothingListening(t *testing.T) {
	// Borrow a free port, then close it so nothing listens there.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	if _, _, err := askLocal(addr, 2*time.Second); err == nil || !strings.Contains(err.Error(), "nothing is listening") {
		t.Errorf("got %v", err)
	}
}
