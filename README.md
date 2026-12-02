<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="tornadoh logo" width="140">
  </picture>
</p>

<h1 align="center">tornadoh</h1>

<p align="center"><strong>DNS for servers that can't do DNS.</strong></p>

Some networks block normal DNS but still allow ordinary web traffic (HTTPS).
On a server like that, nothing can look up names: no `apt`, no `dnf`, no
`curl`, no `git`.

tornadoh fixes that. It is one small program that runs on the server, takes
the server's DNS questions, and sends them out as regular HTTPS traffic to a
public DNS provider (Cloudflare, Quad9 or Google).

- One file. Nothing to install, no config file.
- Works on Linux (Ubuntu, Rocky, RHEL, Debian and others) and macOS.
- Only needs outbound HTTPS (port 443).

## Get it

1. Go to the [latest release](../../releases/latest).
2. Download the file for your server. Most servers want
   `tornadoh_..._linux_amd64.tar.gz`. For ARM servers, pick `linux_arm64`.
3. Copy it to the server and unpack it:

   ```sh
   tar xzf tornadoh_*_linux_amd64.tar.gz
   ```

Or with [Homebrew](https://brew.sh) (macOS or Linux):
`brew install ssimpson89/tap/tornadoh`

## Use it

**1. Check that the server can reach a provider.**

```sh
./tornadoh check
```

You should see lines starting with `OK`. If every line says `FAIL`, the
network blocks HTTPS to these providers too, and tornadoh can't help.

**2. Start it.**

```sh
sudo ./tornadoh run
```

Leave it running (a `tmux` window works well). Press Ctrl-C to stop it.

**3. Tell the server to use it.**

tornadoh never changes your server's settings by itself. Ask it what to run:

```sh
./tornadoh howto
```

It looks at your server and prints the exact commands to copy and paste, plus
the commands that undo them.

**4. Try it.**

```sh
curl -I https://example.com
```

## Good to know

- **Pick a different provider:** `sudo ./tornadoh run -u quad9` or
  `-u google`. Give more than one and it falls back in order:
  `-u cloudflare -u quad9`.
- **Run it in the background:** `sudo ./tornadoh run -d`, and later
  `sudo ./tornadoh stop`. It keeps running after you log out, until you stop
  it or reboot. Its log is `/var/log/tornadoh.log`.
- **See if it's working:** `./tornadoh status` says whether it's running,
  whether it answers, and whether your server is actually using it.
- **Keep it running after a reboot:** `sudo ./tornadoh install` sets it up as
  a system service.
- **See every option:** `./tornadoh help`.

The provider you choose can see the names your server looks up, the same as
with any DNS provider. The traffic to them is encrypted.

For everything else (custom providers, permanent setup, how it works), see
the [reference](docs/reference.md).

## License

MIT. See [LICENSE](LICENSE).
