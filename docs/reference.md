# tornadoh reference

A tiny DNS-over-HTTPS forwarder for servers that can't do plain DNS. It listens
for normal DNS on UDP and TCP (default `127.0.0.1:53`) and forwards every
query over HTTPS (RFC 8484) to Cloudflare, Quad9, Google, or a provider you
choose.

One static binary (~6 MB), no config file, no dependencies beyond the
system CA bundle. The only network access it needs is **outbound TCP 443** to
the provider's IPs. It never needs working DNS itself.

## Build

```sh
make linux        # bin/tornadoh-linux-amd64, bin/tornadoh-linux-arm64 (static)
make test
make snapshot     # goreleaser: all platforms as tar.gz + checksums.txt in dist/
```

The goreleaser config (`.goreleaser.yaml`) builds linux amd64/arm64/armv7 and
darwin amd64/arm64. `make release` publishes a release for the current git tag.

Copy the right binary to the server however you can (console, image, config
management) and `chmod +x` it.

## First: confirm the server can reach a provider

```sh
./tornadoh check                       # each Cloudflare IP, looks up example.com
./tornadoh check -u quad9 -u google github.com
```

Every provider IP is tested on its own, so you can see exactly which addresses
your network lets through. If everything fails, outbound 443 is blocked too and
DoH can't help.

## Choosing upstreams

```sh
tornadoh run                                   # cloudflare (default)
tornadoh run -u quad9
tornadoh run -u cloudflare -u google           # failover, tried in order
tornadoh run -u https://9.9.9.9/dns-query      # custom URL with an IP
tornadoh run -u https://doh.example.com/dns-query -b 192.0.2.10,192.0.2.11
tornadoh list                              # show the built-in providers
```

Built-in providers connect by IP (`https://1.1.1.1/dns-query` and so on), so
tornadoh never needs DNS to find its DNS server. Because those URLs have no
hostname, the TLS handshake carries no server name. That matters on networks
whose firewall resets DoH connections that announce names like
`cloudflare-dns.com`. Certificates are still fully verified: Cloudflare,
Quad9, and Google all list their service IPs in their certificates.

A custom URL with a hostname needs its IPs given with `-b` right after that
`-u`. That form does send the hostname in the handshake, so prefer an IP URL
when the provider's certificate covers its IP.

## Running it

Port 53 needs root or `CAP_NET_BIND_SERVICE`. To run as a regular user, grant
the capability once:

```sh
sudo setcap cap_net_bind_service=+ep ./tornadoh
```

(`setcap` is in the `libcap` package. The capability is cleared if you replace
the binary, so run it again after an upgrade.)

**Foreground** (tmux, debugging). Logs go to stderr. Ctrl-C stops it.

```sh
./tornadoh run -v                # -v logs every query
./tornadoh run -p 5353 -v        # high port, no root or cap needed
```

**Background.** Keeps running after you log out, until `stop` or a reboot.
The command doesn't return until the server has bound its port, so bind
errors show up in your terminal.

```sh
sudo ./tornadoh run -d -u quad9
sudo ./tornadoh status
sudo ./tornadoh stop
```

As root, the defaults are `/run/tornadoh.pid` and `/var/log/tornadoh.log`.
Otherwise both go in `$XDG_RUNTIME_DIR` (or `$TMPDIR` if that's unset).
Override them with `-pidfile` and `-logfile`, and pass the same `-pidfile` to
`stop`. The log records the names clients look up, so it's created `0640`.
`stop` checks that the pidfile really names a running tornadoh before
signalling it.

The log only grows by startup lines and failures (at most one per second),
unless you add `-v`, which logs every query. To rotate it, use `copytruncate`;
a background tornadoh ignores SIGHUP, so a `postrotate kill -HUP` does
nothing:

```
/var/log/tornadoh.log {
    weekly
    rotate 4
    compress
    missingok
    copytruncate
}
```

To keep it running across reboots, use `install` below instead. Don't run both
at once: they'd both want port 53.

**Status.** `tornadoh status` changes nothing. It says whether a background
tornadoh or the service is running, whether anything answers on the listen
address, and whether this box's resolver actually sends lookups there. It
exits non-zero when nothing answers, so scripts can use it as a health check.
`stop` and `status` look for the pidfile in your own directory and in
`/run/tornadoh.pid`, so a background tornadoh started with sudo is found
without sudo (stopping it still needs sudo).

**systemd.** Copies the binary to `/usr/local/bin`, writes
`/etc/systemd/system/tornadoh.service` from the flags you give, enables and
starts the service, and waits until it has bound its port (if it can't, it
prints the last log lines). The unit runs as a throwaway `DynamicUser` with only
`CAP_NET_BIND_SERVICE` and a hardened sandbox. Logs go to the journal.

```sh
sudo ./tornadoh install -u cloudflare -u quad9
systemctl status tornadoh
journalctl -u tornadoh -f
sudo tornadoh uninstall
```

To change the upstreams, run `install` again with new flags.

## Pointing the system at it

tornadoh never changes the system resolver itself. It answers on
`127.0.0.1:53`, and the box keeps using whatever DNS it had until you point it
there. `howto` looks at how this box manages DNS and prints the exact commands
for it, with the commands that undo them:

```sh
./tornadoh howto
```

On Ubuntu (systemd-resolved) that is two `resolvectl` commands that change
runtime state only. On Rocky/RHEL (NetworkManager writing `/etc/resolv.conf`)
it is one line that replaces the file's contents, undone by having
NetworkManager write the file again. Both are temporary: a reboot, and
sometimes a DHCP renewal, puts the old servers back.

## Pointing the system at it permanently

For a
permanent setup (usually with `tornadoh install`), test with
`dig @127.0.0.1 example.com` first, then pick the section that matches how the
box manages DNS. `ls -l /etc/resolv.conf` and `systemctl is-active
systemd-resolved NetworkManager` will tell you which one applies.

> ⚠️ Changing the resolver affects every process on the box. If tornadoh stops,
> name resolution stops with it. Each section below includes how to undo it.

**NetworkManager** (Rocky/RHEL 8 and 9 default). Save the current file first.
If `ls -l /etc/resolv.conf` shows a symlink, run `sudo rm /etc/resolv.conf`
after the backup, otherwise the write below goes through the link into a file
that gets regenerated.

```sh
sudo cp /etc/resolv.conf /etc/resolv.conf.pre-tornadoh
printf '[main]\ndns=none\n' | sudo tee /etc/NetworkManager/conf.d/90-tornadoh.conf
sudo systemctl reload NetworkManager
{ grep -E '^(search|domain) ' /etc/resolv.conf.pre-tornadoh
  printf 'nameserver 127.0.0.1\noptions edns0 trust-ad\n'; } | sudo tee /etc/resolv.conf
sudo restorecon -v /etc/resolv.conf      # keep the SELinux label right
```

The `grep` keeps your existing `search` and `domain` lines so short hostnames
still work. To undo:

```sh
sudo rm /etc/NetworkManager/conf.d/90-tornadoh.conf
sudo cp /etc/resolv.conf.pre-tornadoh /etc/resolv.conf
sudo systemctl reload NetworkManager
```

**systemd-resolved** (`/etc/resolv.conf` links to `stub-resolv.conf`; the
Ubuntu default, not the default on RHEL/Rocky):

```sh
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNS=127.0.0.1\nDomains=~.\n' | sudo tee /etc/systemd/resolved.conf.d/tornadoh.conf
sudo systemctl restart systemd-resolved
resolvectl status        # check that no link still has DHCP-supplied servers taking priority
```

resolved's stub listens on `127.0.0.53` and doesn't conflict with tornadoh on
`127.0.0.1`. To undo, delete the drop-in and restart `systemd-resolved`.

**Neither** (plain `/etc/resolv.conf`): the same backup, write, and
`restorecon` lines as the NetworkManager section, without the NetworkManager
config. To undo, copy the backup back.

About the options: `edns0` lets glibc accept answers over 512 bytes on UDP
(without it they come back truncated and glibc retries over TCP, which works
but costs a round trip). `trust-ad` passes the DNSSEC "authenticated" flag
from validating providers such as Quad9 through to applications. It needs
glibc 2.31 or later (RHEL 9); older glibc ignores it.

## Security notes

- Keep the default `-l 127.0.0.1`. On a server that accepts inbound traffic,
  binding `0.0.0.0` makes it an open resolver unless a firewall blocks port 53.
  tornadoh logs a warning if you listen on anything other than loopback.
- Queries go to the provider over TLS with certificate verification. The
  provider sees every name you look up, the same as with plain DNS to them.

## How it works

DoH carries the same DNS wire-format packet a UDP client sends, so tornadoh
doesn't rebuild answers. It sets the query ID to 0 (RFC 8484 4.1), POSTs the
packet, restores the original ID, and sends the reply back.

Before passing a reply on, it checks that it really is DNS: the right content
type, marked as a response, and answering the question that was asked. A web
proxy or captive portal page that comes back as HTTP 200 counts as a failure
and moves on to the next address. DNS errors such as NXDOMAIN are real answers
and are passed through, so Quad9's blocking still works.

Each query gets a time budget (`-t`, default 4s, under glibc's default 5s
retry). One address gets at most half of it, so a silent one can't use up the
whole budget. An address that fails is skipped for 30 seconds, then tried
again, so a recovered provider gets picked back up. After a network failure
tornadoh also drops its pooled connections to that address, because a
connection a firewall has silently killed would otherwise keep swallowing
queries until TCP gave up on it minutes later. If nothing answers in time, the
client gets SERVFAIL so it fails fast instead of waiting out its own timeout.

UDP replies bigger than the client's limit (512 bytes, or its EDNS size up to
1232) are sent truncated so the client retries over TCP. tornadoh answers
unusual request types (NOTIFY, UPDATE) with "not implemented" instead of
forwarding them, caps in-flight queries and TCP connections, and escapes
domain names in its logs.

## Not included (yet)

- **No cache.** Every query goes to the provider, usually 10 to 80 ms.
- **IPv4 only for the built-in providers.** Use a custom `-u` with an IPv6
  address if you need it.
- **No HTTP proxy support.** If the server can only get out through a proxy,
  this doesn't handle that yet.
- **Custom hostname upstreams always send the hostname** in the TLS handshake.
- **Not FIPS-validated crypto.** The binary is built without cgo, so TLS uses
  Go's own crypto, not the system's validated library. On a box in FIPS mode
  that may matter for compliance.
