// tornadoh is a tiny DNS-over-HTTPS forwarder: it listens for plain DNS on
// UDP+TCP (default 127.0.0.1:53) and forwards each query to a DoH provider.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

const usageText = `tornadoh: tiny DNS-over-HTTPS forwarder

Usage:
  tornadoh run [flags]          run in the foreground (good for tmux); Ctrl-C stops it
  tornadoh run -d [flags]       run in the background (pidfile + logfile)
  tornadoh stop                 stop the background one
  tornadoh status               is it running, does it answer, does this box use it?
  tornadoh howto                print the commands that point this box's DNS at tornadoh
  tornadoh install [flags]      install + start as a systemd service (root)
  tornadoh uninstall            stop + remove the systemd service (root)
  tornadoh check [flags] [name] test every upstream address individually
  tornadoh list                 show built-in providers
  tornadoh version

Upstreams (tried in order; default cloudflare):
  -u cloudflare | quad9 | google
  -u https://1.2.3.4/dns-query                       custom, IP in URL (no SNI)
  -u https://doh.example.com/dns-query -b 1.2.3.4    custom, hostname + bootstrap IP

Flags:
  -u, -upstream NAME|URL   upstream provider (repeatable)
  -b, -bootstrap IP[,IP]   IPs to connect to for the preceding custom -u
  -l, -listen IP           listen address (default 127.0.0.1)
  -p, -port N              listen port, UDP and TCP (default 53)
  -t, -timeout DURATION    time budget per query, all upstreams (default 4s)
  -v, -verbose             log every query
  -d, -daemon              with run: run in the background
  -pidfile PATH            for run -d, stop and status; default /run/tornadoh.pid as root,
                           else $XDG_RUNTIME_DIR or $TMPDIR
  -logfile PATH            log for -d; default /var/log/tornadoh.log as root,
                           else next to the pidfile
`

type upstreamSpec struct {
	raw  string   // preset name or URL, as typed
	boot []string // bootstrap IPs for a custom hostname URL
}

type config struct {
	specs   []*upstreamSpec
	listen  string
	port    int
	timeout time.Duration
	verbose bool
	daemon  bool
	pidfile string
	logfile string
}

type upstreamFlag struct{ c *config }

func (f upstreamFlag) String() string { return "" }
func (f upstreamFlag) Set(v string) error {
	f.c.specs = append(f.c.specs, &upstreamSpec{raw: v})
	return nil
}

// bootstrapFlag attaches IPs to the -u that precedes it.
type bootstrapFlag struct{ c *config }

func (f bootstrapFlag) String() string { return "" }
func (f bootstrapFlag) Set(v string) error {
	if len(f.c.specs) == 0 {
		return errors.New("-b must come after the -u it applies to")
	}
	last := f.c.specs[len(f.c.specs)-1]
	for _, ip := range strings.Split(v, ",") {
		ip = strings.TrimSpace(ip)
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("%q is not an IP address", ip)
		}
		last.boot = append(last.boot, ip)
	}
	return nil
}

// newFlagSet registers flags. Every subcommand accepts the same flags so
// `install` can take exactly what you'd pass to a foreground run.
func newFlagSet(name string, c *config) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usageText) }
	both := func(short, long string, fn func(string)) { fn(short); fn(long) }
	both("u", "upstream", func(n string) { fs.Var(upstreamFlag{c}, n, "") })
	both("b", "bootstrap", func(n string) { fs.Var(bootstrapFlag{c}, n, "") })
	both("l", "listen", func(n string) { fs.StringVar(&c.listen, n, "127.0.0.1", "") })
	both("p", "port", func(n string) { fs.IntVar(&c.port, n, 53, "") })
	both("t", "timeout", func(n string) { fs.DurationVar(&c.timeout, n, 4*time.Second, "") })
	both("v", "verbose", func(n string) { fs.BoolVar(&c.verbose, n, false, "") })
	both("d", "daemon", func(n string) { fs.BoolVar(&c.daemon, n, false, "") })
	fs.StringVar(&c.pidfile, "pidfile", "", "")
	fs.StringVar(&c.logfile, "logfile", "", "")
	return fs
}

func validateConfig(c *config) error {
	if c.timeout <= 0 {
		return fmt.Errorf("-t must be positive, got %v", c.timeout)
	}
	if c.port < 1 || c.port > 65535 {
		return fmt.Errorf("-p must be 1-65535, got %d", c.port)
	}
	if net.ParseIP(c.listen) == nil {
		return fmt.Errorf("-l must be an IP address, got %q", c.listen)
	}
	return nil
}

func main() {
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}

	c := &config{}
	fs := newFlagSet("tornadoh", c)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}

	var err error
	switch {
	case cmd == "" && len(args) == 0:
		fs.SetOutput(os.Stdout) // plain `tornadoh`: show what it does, start nothing
		fs.Usage()
		return
	case cmd == "":
		err = fmt.Errorf("flags need a command; to start it: tornadoh run %s", strings.Join(args, " "))
	case c.daemon && cmd != "run":
		err = errors.New("-d goes with run: tornadoh run -d")
	case cmd == "check" && fs.NArg() > 1:
		err = fmt.Errorf("check takes flags first, then one name: tornadoh check -u quad9 example.com")
	case cmd != "check" && fs.NArg() > 0:
		err = fmt.Errorf("unexpected argument %q", fs.Arg(0))
		if _, ok := findPreset(fs.Arg(0)); ok {
			err = fmt.Errorf("unexpected argument %q (did you mean -u %s?)", fs.Arg(0), fs.Arg(0))
		}
	default:
		err = validateConfig(c)
	}
	if err == nil {
		switch cmd {
		case "run":
			err = run(c)
		case "check":
			err = check(c, fs.Args())
		case "list":
			listPresets()
		case "install":
			err = install(c)
		case "uninstall":
			err = uninstall()
		case "stop":
			err = stop(c)
		case "status":
			err = status(c)
		case "howto":
			fmt.Print(howto(c))
		case "version":
			fmt.Println("tornadoh", version)
		case "help":
			fs.SetOutput(os.Stdout)
			fs.Usage()
		default:
			err = fmt.Errorf("unknown command %q (try: tornadoh help)", cmd)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tornadoh:", err)
		os.Exit(1)
	}
}

func listPresets() {
	for _, p := range presets {
		urls := make([]string, len(p.ips))
		for i, ip := range p.ips {
			urls[i] = ipURL(ip)
		}
		fmt.Printf("  %-11s %-60s %s\n", p.name, strings.Join(urls, ", "), p.desc)
	}
}

// defaultPath picks pidfile/logfile locations: system paths for root,
// otherwise a per-user directory rather than a shared, guessable /tmp path.
func defaultPath(rootPath, base string) string {
	if os.Geteuid() == 0 {
		return rootPath
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, base)
	}
	return filepath.Join(os.TempDir(), base)
}

func run(c *config) error {
	ups, err := buildUpstreams(c.specs, nil)
	if err != nil {
		return err
	}
	child := isDaemonChild()
	if c.daemon && !child {
		return daemonize(c)
	}
	os.Unsetenv(daemonEnv)                // don't pass the marker on to anything we run
	if os.Getenv("INVOCATION_ID") != "" { // under systemd: journald adds timestamps
		log.SetFlags(0)
	}

	// Anything that fails before we're listening is reported to a waiting parent.
	fail := func(err error) error {
		if child {
			notifyParent(err)
		}
		return err
	}

	addr := net.JoinHostPort(c.listen, strconv.Itoa(c.port))
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fail(bindHint(err, c.port))
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return fail(bindHint(err, c.port))
	}
	if c.pidfile != "" {
		if err := writePidfile(c.pidfile); err != nil {
			return fail(fmt.Errorf("writing pidfile: %w", err))
		}
		defer func() {
			if pid, _ := readPid(c.pidfile); pid == os.Getpid() { // not another instance's
				os.Remove(c.pidfile)
			}
		}()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	if child {
		// Detached, nothing sends SIGHUP by accident. A person or logrotate
		// sending it expects a log reopen, not the box's DNS going away.
		signal.Ignore(syscall.SIGHUP)
	} else {
		signal.Notify(sig, syscall.SIGHUP) // a closing tmux pane or terminal
	}

	names := make([]string, len(ups))
	for i, u := range ups {
		names[i] = u.name + " (" + u.addrs() + ")"
	}
	log.Printf("tornadoh %s listening on %s (udp+tcp), upstreams: %s", version, addr, strings.Join(names, " -> "))
	if ip := net.ParseIP(c.listen); !ip.IsLoopback() {
		log.Printf("WARNING: listening on %s, not loopback. If this port is reachable from outside "+
			"you are running an open resolver; firewall it.", c.listen)
	}

	res := &resolver{ups: ups, timeout: c.timeout}
	go probe(res)

	srv := newServer(res, c.verbose)
	go srv.serveUDP(pc)
	go srv.serveTCP(ln)

	if child {
		notifyParent(nil)
	}
	sdNotify("READY=1")
	if c.port == 53 {
		log.Printf("the system resolver is not changed; to send this box's lookups here, see: tornadoh howto")
	}

	log.Printf("received %v, shutting down", <-sig)
	pc.Close()
	ln.Close()
	return nil
}

// probe does one lookup per upstream at startup so a blocked egress path
// shows up in the log immediately. Failed endpoints go into cooldown, so
// real queries skip them right away.
func probe(res *resolver) {
	q, err := buildQuery("example.com", typeA)
	if err != nil {
		return
	}
	for _, u := range res.ups {
		var errs []string
		for _, e := range u.eps {
			start := time.Now()
			_, err := exchangeWithTimeout(e, q, res.timeout)
			if err == nil {
				log.Printf("upstream %s OK via %s (%dms)", u.name, e.addr, time.Since(start).Milliseconds())
				errs = nil
				break
			}
			errs = append(errs, e.addr+": "+err.Error())
		}
		if errs != nil {
			log.Printf("WARNING: upstream %s not reachable: %s", u.name, strings.Join(errs, "; "))
		}
	}
}

func exchangeWithTimeout(e *endpoint, q []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return e.exchange(ctx, q)
}

func bindHint(err error, port int) error {
	switch {
	case errors.Is(err, syscall.EACCES) && port < 1024:
		exe, _ := os.Executable()
		return fmt.Errorf("%w\n  port %d needs root or CAP_NET_BIND_SERVICE. Either run as root, grant the cap once:\n"+
			"    sudo setcap cap_net_bind_service=+ep %s\n  or test on a high port with -p 5353", err, port, exe)
	case errors.Is(err, syscall.EADDRINUSE):
		return fmt.Errorf("%w\n  something already owns that port; see: ss -lntup 'sport = :%d'", err, port)
	}
	return err
}

// check tests every endpoint on its own so you can see exactly which
// addresses get through the network.
func check(c *config, rest []string) error {
	name := "example.com"
	if len(rest) > 0 {
		name = rest[0]
	}
	ups, err := buildUpstreams(c.specs, nil)
	if err != nil {
		return err
	}
	q, err := buildQuery(name, typeA)
	if err != nil {
		return err
	}
	ok := 0
	for _, u := range ups {
		for _, e := range u.eps {
			start := time.Now()
			ans, err := exchangeWithTimeout(e, q, c.timeout)
			ms := time.Since(start).Milliseconds()
			if err != nil {
				fmt.Printf("FAIL  %-11s %-16s %s: %v\n", u.name, e.addr, e.url, err)
				continue
			}
			ok++
			ips := answerIPs(ans)
			strs := make([]string, len(ips))
			for i, ip := range ips {
				strs[i] = ip.String()
			}
			fmt.Printf("OK    %-11s %-16s %s A %s %v (%dms)\n", u.name, e.addr, name, rcodeName(rcode(ans)), strs, ms)
		}
	}
	if ok == 0 {
		return errors.New("no upstream answered; check that outbound TCP 443 is allowed")
	}
	return nil
}
