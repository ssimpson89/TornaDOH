package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const daemonEnv = "TORNADOH_DAEMON_CHILD"

func isDaemonChild() bool { return os.Getenv(daemonEnv) == "1" }

// openNoFollow opens a pid/log file without following a symlink, so a
// planted link can't redirect the write somewhere else, and refuses a file
// someone else owns (another user could pre-create it in a shared /tmp).
func openNoFollow(path string, flag int, mode os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return nil, err
	}
	if st, ok := statOwner(f); ok && st != os.Geteuid() {
		f.Close()
		return nil, fmt.Errorf("%s belongs to uid %d, not you; remove it or pick another path", path, st)
	}
	return f, nil
}

func statOwner(f *os.File) (int, bool) {
	fi, err := f.Stat()
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

func writePidfile(path string) error {
	// No O_TRUNC: openNoFollow checks the owner first, and only then do we
	// empty the file, so someone else's file is refused, not destroyed.
	f, err := openNoFollow(path, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if err = f.Truncate(0); err == nil {
		_, err = fmt.Fprintln(f, os.Getpid())
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// daemonize re-executes tornadoh detached (new session, stdio to the logfile)
// and waits for the child to report that it bound its sockets, so bind errors
// show up in your terminal instead of only in the log.
func daemonize(c *config) error {
	if c.pidfile == "" {
		c.pidfile = defaultPath("/run/tornadoh.pid", "tornadoh.pid")
	}
	if c.logfile == "" {
		c.logfile = defaultPath("/var/log/tornadoh.log", "tornadoh.log")
	}
	// The child runs in /, so relative paths have to be made absolute here.
	var err error
	if c.pidfile, err = filepath.Abs(c.pidfile); err != nil {
		return err
	}
	if c.logfile, err = filepath.Abs(c.logfile); err != nil {
		return err
	}
	if pid, err := readPid(c.pidfile); err == nil && isTornadoh(pid) {
		return fmt.Errorf("already running as pid %d (pidfile %s)", pid, c.pidfile)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// The log holds the names clients look up; keep it off world-readable.
	lf, err := openNoFollow(c.logfile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("opening logfile: %w", err)
	}
	defer lf.Close()
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer devnull.Close()
	rd, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	defer rd.Close()

	// Pass resolved paths explicitly so the child agrees with the parent.
	args := append(os.Args[1:], "-pidfile", c.pidfile, "-logfile", c.logfile)
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), daemonEnv+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, lf, lf
	cmd.ExtraFiles = []*os.File{wr} // fd 3 in the child
	cmd.Dir = "/"                   // don't keep the start directory busy
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		wr.Close()
		return err
	}
	wr.Close()

	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(rd).ReadString('\n')
		ch <- result{strings.TrimSpace(line), err}
	}()
	select {
	case r := <-ch:
		if r.line == "ok" {
			pid := cmd.Process.Pid
			cmd.Process.Release()
			fmt.Printf("tornadoh started (pid %d), log %s, stop with: tornadoh stop -pidfile %s\n",
				pid, c.logfile, c.pidfile)
			return nil
		}
		cmd.Wait() // reap it
		if r.line == "" && r.err == io.EOF {
			return fmt.Errorf("daemon exited during startup; see %s", c.logfile)
		}
		return errors.New(strings.ReplaceAll(r.line, "\\n", "\n"))
	case <-time.After(10 * time.Second):
		cmd.Process.Kill() // don't leave a half-started daemon behind
		cmd.Wait()
		return fmt.Errorf("daemon did not report ready within 10s; see %s", c.logfile)
	}
}

// notifyParent tells a waiting daemonize() whether startup worked. It only
// writes if fd 3 really is a pipe, in case the env marker leaked into an
// unrelated process.
func notifyParent(err error) {
	f := os.NewFile(3, "ready")
	if f == nil {
		return
	}
	defer f.Close()
	if st, serr := f.Stat(); serr != nil || st.Mode()&os.ModeNamedPipe == 0 {
		return
	}
	if err == nil {
		fmt.Fprintln(f, "ok")
		return
	}
	fmt.Fprintln(f, strings.ReplaceAll(err.Error(), "\n", "\\n"))
}

func readPid(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, err
	}
	if pid <= 1 { // 0, 1 and negatives would signal init or a process group
		return 0, fmt.Errorf("pidfile %s has invalid pid %d", path, pid)
	}
	return pid, nil
}

// processAlive reports whether pid exists. EPERM means it exists but belongs
// to someone else, which still counts as alive.
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// processName returns the name pid runs under: on Linux /proc/PID/comm (the
// executable's file name, cut to 15 characters), which anyone may read even
// for a setcap'd process whose /proc/PID/exe is hidden; elsewhere, ps.
func processName(pid int) (string, error) {
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		return strings.TrimSpace(string(b)), err
	}
	out, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	return filepath.Base(strings.TrimSpace(string(out))), err
}

// isTornadoh reports whether pid runs this program, by an exact match of its
// process name with ours (so a renamed copy stopping itself works, and
// "not-tornadoh" doesn't match). A pidfile left by a killed tornadoh can name
// a pid the kernel has since given to something else, and stop must never
// signal that. An unknown name never counts.
func isTornadoh(pid int) bool {
	name, err := processName(pid)
	exe, eerr := os.Executable() // symlinks resolved, like the path -d re-execs
	if err != nil || eerr != nil || name == "" {
		return false
	}
	self := filepath.Base(exe)
	if runtime.GOOS == "linux" && len(self) > 15 {
		self = self[:15] // comm keeps 15 bytes
	}
	return name == self
}

// sdNotify tells systemd we're ready when running as a Type=notify service
// (sd_notify(3); the protocol is one datagram, no library needed).
func sdNotify(state string) {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return
	}
	c, err := net.Dial("unixgram", addr) // Go maps a leading @ to the abstract namespace
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte(state))
}

// pidfiles lists where a background tornadoh's pidfile may be: the one
// given with -pidfile, else ours and root's (so a plain `tornadoh stop` or
// `status` finds one started with sudo).
func pidfiles(c *config) []string {
	if c.pidfile != "" {
		return []string{c.pidfile}
	}
	own := defaultPath("/run/tornadoh.pid", "tornadoh.pid")
	if own == "/run/tornadoh.pid" {
		return []string{own}
	}
	return []string{own, "/run/tornadoh.pid"}
}

// findBackground returns a running background tornadoh, if there is one.
func findBackground(c *config) (pidfile string, pid int, ok bool) {
	for _, pf := range pidfiles(c) {
		if pid, err := readPid(pf); err == nil && isTornadoh(pid) {
			return pf, pid, true
		}
	}
	return "", 0, false
}

func stop(c *config) error {
	// A live tornadoh anywhere wins over a stale file found first.
	pf, _, ok := findBackground(c)
	candidates := pidfiles(c)
	var err error
	if !ok {
		for _, f := range candidates {
			if _, err = os.Stat(f); err == nil {
				pf = f
				break
			}
		}
	}
	c.pidfile = pf
	if err != nil {
		if serviceActive("tornadoh") {
			return errors.New("no background tornadoh found; the installed service is running, stop it with: sudo systemctl stop tornadoh")
		}
		return fmt.Errorf("no background tornadoh found (no pidfile at %s)", strings.Join(candidates, " or "))
	}
	pid, err := readPid(c.pidfile)
	if err != nil {
		return fmt.Errorf("reading pidfile: %w", err)
	}
	if !processAlive(pid) {
		os.Remove(c.pidfile)
		return fmt.Errorf("tornadoh (pid %d) isn't running; removed the stale pidfile", pid)
	}
	if !isTornadoh(pid) {
		// Either the pid was reused, or tornadoh runs from a binary with a
		// different name. Don't guess: signal nothing, delete nothing.
		exe, _ := processName(pid)
		if exe == "" {
			exe = "something unknown"
		}
		return fmt.Errorf("pid %d from %s is running %s, not this tornadoh, so it wasn't signalled. "+
			"If that is tornadoh, stop it with: kill %d; if not, delete the stale pidfile", pid, c.pidfile, exe, pid)
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.EPERM) {
			return fmt.Errorf("tornadoh (pid %d) belongs to another user; run: sudo tornadoh stop", pid)
		}
		return fmt.Errorf("signalling pid %d: %w", pid, err)
	}
	for i := 0; i < 50; i++ {
		if !processAlive(pid) {
			fmt.Printf("stopped pid %d\n", pid)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("pid %d did not exit after SIGTERM", pid)
}

// ---- systemd ----

const (
	installBin  = "/usr/local/bin/tornadoh"
	installUnit = "/etc/systemd/system/tornadoh.service"
)

const unitTemplate = `[Unit]
Description=tornadoh DNS-over-HTTPS forwarder
After=network-online.target
Wants=network-online.target
Before=nss-lookup.target
Wants=nss-lookup.target

[Service]
Type=notify
ExecStart=%s
Restart=always
RestartSec=2
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`

// serviceArgs rebuilds a foreground command line from the parsed config.
func serviceArgs(c *config) ([]string, error) {
	args := []string{"run", "-l", c.listen, "-p", strconv.Itoa(c.port), "-t", c.timeout.String()}
	if c.verbose {
		args = append(args, "-v")
	}
	for _, s := range c.specs {
		args = append(args, "-u", s.raw)
		if len(s.boot) > 0 {
			args = append(args, "-b", strings.Join(s.boot, ","))
		}
	}
	for _, a := range args {
		if strings.ContainsAny(a, " \t\n\"'\\%$") {
			return nil, fmt.Errorf("argument %q has characters that can't go in a unit file", a)
		}
	}
	return args, nil
}

func install(c *config) error {
	if os.Geteuid() != 0 {
		return errors.New("install needs root (sudo tornadoh install ...)")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemctl not found; use tornadoh run or tornadoh run -d instead")
	}
	if _, pid, ok := findBackground(c); ok {
		return fmt.Errorf("a background tornadoh (pid %d) already has the port; stop it first: sudo tornadoh stop", pid)
	}
	if _, err := buildUpstreams(c.specs, nil); err != nil { // validate before touching anything
		return err
	}
	args, err := serviceArgs(c)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe != installBin {
		if err := copyFile(exe, installBin, 0o755); err != nil {
			return fmt.Errorf("copying binary to %s: %w", installBin, err)
		}
		fmt.Println("installed", installBin)
	}
	if _, err := exec.LookPath("restorecon"); err == nil {
		// SELinux: a binary moved here from a home directory keeps its home
		// label, and systemd then can't execute it.
		exec.Command("restorecon", installBin).Run()
	}
	unit := fmt.Sprintf(unitTemplate, installBin+" "+strings.Join(args, " "))
	if err := os.WriteFile(installUnit, []byte(unit), 0o644); err != nil {
		return err
	}
	fmt.Println("wrote", installUnit)
	for _, a := range [][]string{{"daemon-reload"}, {"enable", "tornadoh"}} {
		if out, err := exec.Command("systemctl", a...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %v\n%s", strings.Join(a, " "), err, out)
		}
	}
	// Type=notify: restart returns once tornadoh has bound its port, or
	// fails if it couldn't.
	if err := exec.Command("systemctl", "restart", "tornadoh").Run(); err != nil {
		logs, _ := exec.Command("journalctl", "-u", "tornadoh", "-n", "8", "--no-pager", "-o", "cat").CombinedOutput()
		return fmt.Errorf("service installed but didn't start. Recent log:\n%s", logs)
	}
	fmt.Printf(`tornadoh is running. Check it with:
  systemctl status tornadoh
  dig @%s -p %d example.com

Your system resolver is NOT changed. For the commands that point this
box at it, run: tornadoh howto
`, c.listen, c.port)
	return nil
}

func uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall needs root")
	}
	exec.Command("systemctl", "disable", "--now", "tornadoh").Run()
	if err := os.Remove(installUnit); err != nil && !os.IsNotExist(err) {
		return err
	}
	exec.Command("systemctl", "daemon-reload").Run()
	fmt.Printf("removed %s (binary left at %s)\n", installUnit, installBin)
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst) // atomic, safe even if the old binary is running
}
