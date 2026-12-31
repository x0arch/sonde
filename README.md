<h1 align="center">Sonde</h1>

<p align="center">
  Monochrome OSINT, forensics, and perimeter audit station in a single static binary.<br>
  Linux · macOS · Windows · FreeBSD · Proxy-first SOCKS5h/Tor contour
</p>

<p align="center">
  <a href="https://github.com/x0arch/sonde/releases/latest/download/sonde-linux-amd64.tar.gz">Linux x64</a> ·
  <a href="https://github.com/x0arch/sonde/releases/latest/download/sonde-linux-arm64.tar.gz">Linux ARM64</a> ·
  <a href="https://github.com/x0arch/sonde/releases/latest/download/sonde-darwin-arm64.tar.gz">macOS Apple Silicon</a> ·
  <a href="https://github.com/x0arch/sonde/releases/latest/download/sonde-darwin-amd64.tar.gz">macOS Intel</a> ·
  <a href="https://github.com/x0arch/sonde/releases/latest/download/sonde-windows-amd64.zip">Windows x64</a> ·
  <a href="https://github.com/x0arch/sonde/releases/latest/download/sonde-windows-arm64.zip">Windows ARM64</a> ·
  <a href="https://github.com/x0arch/sonde/releases/latest">All downloads</a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#tor-and-proxy-setup">Tor &amp; proxy</a> ·
  <a href="#modules">Modules</a> ·
  <a href="#tui-controls">Controls</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="LICENSE">License</a> ·
  <a href="https://github.com/x0arch/sonde/issues">Issues</a>
</p>

> [!IMPORTANT]
> Sonde is intended strictly for authorized security audits, defensive analysis, and open-source intelligence (OSINT). By default, network modules run **proxy-first** (auto-routing through an active local SOCKS5h/Tor/HTTP proxy, or falling back to a direct connection marked `DIRECT` if none is running). Pass `--tor`, `-x/--proxy`, or `--strict` (`SONDE_STRICT=1`) to enforce strict fail-closed blocking. Provided as-is with zero warranties.

<p align="center">
  <img src="docs/screenshots/home.png" alt="Sonde interactive TUI home screen">
</p>

<p align="center">
  <img src="docs/screenshots/report.png" alt="Sonde site audit report">
</p>

## Quick start

Launch the fullscreen monochrome interactive terminal UI:

```sh
sonde
```

Run auto-detected CLI audits directly (module is inferred from the target):

```sh
sonde example.com
sonde 1.1.1.1
sonde @torvalds
sonde "+1 800 555-0199"
sonde CVE-2024-3094
```

Target a specific module or emit structured JSON to stdout for scripting:

```sh
sonde --tor nick torvalds
sonde site example.com --json - | jq '.tls'
sonde opsec
```

Zero external runtime dependencies, zero CGO, single static binary (~8–10 MB).

## Install

### Linux (x86_64 / ARM64)

```sh
curl -fsSLO https://github.com/x0arch/sonde/releases/latest/download/sonde-linux-amd64.tar.gz
tar -xzf sonde-linux-amd64.tar.gz
sudo install -m 0755 sonde /usr/local/bin/sonde
```

For ARM64, replace `amd64` with `arm64`.

### macOS (Apple Silicon / Intel)

```sh
# Apple Silicon (M1–M4)
curl -fsSLO https://github.com/x0arch/sonde/releases/latest/download/sonde-darwin-arm64.tar.gz
tar -xzf sonde-darwin-arm64.tar.gz
sudo install -m 0755 sonde /usr/local/bin/sonde
```

For Intel Macs, replace `arm64` with `amd64`. If Gatekeeper blocks an unsigned archive downloaded via browser, run `xattr -d com.apple.quarantine /usr/local/bin/sonde`.

### Windows (PowerShell, x64 / ARM64)

```powershell
Invoke-WebRequest https://github.com/x0arch/sonde/releases/latest/download/sonde-windows-amd64.zip -OutFile sonde.zip
Expand-Archive sonde.zip -DestinationPath "$env:LOCALAPPDATA\sonde" -Force
```

Add `$env:LOCALAPPDATA\sonde` to your user `PATH`. Windows Terminal (`WT_SESSION`) renders full UTF-8 and ANSI monochrome styling automatically; legacy consoles without VT support automatically fall back to plain text unless `--color` is passed.

### FreeBSD (x86_64)

```sh
fetch https://github.com/x0arch/sonde/releases/latest/download/sonde-freebsd-amd64.tar.gz
tar -xzf sonde-freebsd-amd64.tar.gz
sudo install -m 0755 sonde /usr/local/bin/sonde
```

### Go install

```sh
go install github.com/x0arch/sonde@latest
```

To compile with custom flags or target another platform, see [Build from source](#build-from-source).

## Tor and proxy setup

### How proxy-first and strict OPSEC work

Network modules auto-detect a local proxy when available and fall back to direct egress otherwise, while clearly displaying the active contour (`ANON` vs `DIRECT`) in every report:

- **Remote DNS (`SOCKS5h`, `ATYP=0x03`)**: when routed through a SOCKS5h proxy, hostnames are sent directly inside the CONNECT request so DNS resolution happens remotely on the exit node — zero local UDP/53 leaks. Any `socks5://` or `socks://` URL is automatically upgraded to `socks5h://`.
- **Tunnel auto-discovery order**:
  1. `--tor` (checks `127.0.0.1:9050` Tor daemon, then `127.0.0.1:9150` Tor Browser — fails closed if absent)
  2. `-x` / `--proxy URL` (explicit `socks5h://`, `http://`, or `https://` tunnel — fails closed if unreachable)
  3. Environment variables in order: `ALL_PROXY`, `all_proxy`, `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`
  4. Loopback SOCKS5 probes on `127.0.0.1`: `9050` (Tor daemon), `9150` (Tor Browser), `7897` (Mihomo/Clash mixed), `7890` (Clash), `10808` (Xray/v2ray), `2080` (sing-box/nekoray), `1080` (generic SOCKS5)
  5. If none responds, Sonde connects directly (`DIRECT`) unless `--strict` (`SONDE_STRICT=1`) is set, in which case it exits with an error instead of leaking your real IP.
- **Offline-only modules (`phone`, `token`, `file`)**: never open a socket and work with zero network access or tunnel.
- **Password privacy (`pass`)**: uses the Have I Been Pwned **k-Anonymity** range API with `Add-Padding: true`. Only the first 5 hex characters of the password's SHA-1 hash leave the machine; padded `:0` decoy rows are filtered out locally.

### Tor on Linux

Install and start the local Tor daemon (listens on `127.0.0.1:9050`):

```sh
# Arch Linux
sudo pacman -S tor

# Debian / Ubuntu
sudo apt update && sudo apt install -y tor

# Fedora
sudo dnf install -y tor

# Enable and start
sudo systemctl enable --now tor
```

Verify the SOCKS5h tunnel, exit IP, and DoH reachability:

```sh
sonde opsec
```

### Tor on macOS

Using Homebrew (`127.0.0.1:9050`):

```sh
brew install tor
brew services start tor
sonde opsec
```

Alternatively, open **Tor Browser** and keep it running — Sonde automatically detects its SOCKS5 listener on `127.0.0.1:9150`.

### Tor on Windows

- **Easiest**: install and launch **Tor Browser**; keep it open so Sonde picks up `127.0.0.1:9150`.
- **Headless daemon**: install via Scoop or the Tor Expert Bundle and run on port `9050`:

```powershell
scoop install tor
tor --SocksPort 9050
```

Then verify in another terminal with `sonde opsec`.

### Practical usage examples

```sh
# Require local Tor explicitly (9050 or 9150)
sonde --tor nick torvalds

# Route through a custom SOCKS5h or HTTP proxy
sonde -x socks5h://127.0.0.1:9050 site example.com
sonde -x http://user:pass@127.0.0.1:8080 ip 1.1.1.1

# Configure via standard environment variable
ALL_PROXY=socks5h://127.0.0.1:1080 sonde ip me

# Require an active tunnel (fail closed instead of direct fallback)
sonde --strict site example.com

# Force direct connection (skip local proxy auto-detection)
sonde --direct site example.com
```

Inside the TUI, press `Ctrl+T` at any time to cycle the active contour between detected proxy, Tor (`9050`/`9150`), and direct egress (`--direct`).

### How CLI username OSINT tools work

Tools such as Sherlock, Maigret, and Sonde's `nick` module probe public profile URLs across hundreds of platforms concurrently over HTTP/HTTPS, then filter results using **Soft-404 canary checks** (comparing real responses against nonexistent random handles and platform-specific error markers), HTTP status codes, and extracted `<title>` / bio / API metadata.

Because platforms aggressively change markup or deploy rate limits and WAF/bot challenges:

- A **match** is a lead worth verifying, not proof of identity — common handles collide across unrelated people, so inspect cross-platform correlation signals (shared name, location, avatar, links).
- A **missing** or **blocked** result may reflect a WAF challenge, CAPTCHA, or Tor exit-node throttling rather than a nonexistent account.

## Modules

Sonde ships 14 built-in modules accessible by short key inside the TUI or by name on the CLI:

| Key / CLI | Module | What it inspects | Network mode |
| :--- | :--- | :--- | :--- |
| `[1]` `site` | Web perimeter audit | DNS/DoH, RDAP, TLS/X.509, Certificate Transparency subdomains, WAF/CDN, endpoints, JS bundles, OWASP headers | Proxied or direct |
| `[2]` `ip` | Network & antifraud intel | BGP/RPKI, PeeringDB, 7 GeoIP feeds, 12 DNSBL lists, Shodan InternetDB, threat feeds, direct TLS/HTTP/SSH probe (`--passive` disables) | Proxied or direct |
| `[3]` `nick` | Username OSINT | 220+ platforms, Soft-404 filtering, bio/date extraction, cross-platform correlation graph | Proxied or direct |
| `[4]` `email` | Email OSINT | Service bindings, Gravatar, OpenPGP/Proton keys, GitHub commit links, breach & relay checks | Proxied or direct |
| `[5]` `git` | GitHub / GitLab recon | Profile/repo metadata, commit emails, `.keys`/`.gpg`, `.patch` timezone & sleep-window estimation | Proxied or direct |
| `[6]` `wallet` | Crypto wallet & AML | BTC, ETH, TON, TRON, SOL balances, account age, tokens, OFAC/mixer/scam labels | Proxied or direct |
| `[7]` `phone` | Phone number breakdown | E.164 parsing, country, carrier & DEF/ABC region tables, `+888` anonymous numbers, OSINT dorks | Offline only |
| `[8]` `pass` | Password breach audit | Have I Been Pwned k-Anonymity check (5-hex SHA-1 prefix + `Add-Padding: true`), entropy & keyboard walks | k-Anonymity |
| `[9]` `token` | Token & key decoder | JWT (`alg:none` alerts), AWS `AKIA` → Account ID, Discord snowflake → date, GitHub CRC32, Telegram, SSH & PEM | Offline only |
| `[b]` `bin` | Bank card BIN lookup | First 6–8 digits: card network, issuer bank, country, debit/credit/prepaid/virtual risk hints, Luhn check | Proxied or direct |
| `[i]` `ioc` | Threat intelligence | CVEs (CVSS, EPSS, CISA KEV), malware hashes (MalwareBazaar / NSRL), BGP ASNs, MAC OUI vendors | Proxied or direct |
| `[f]` `file` | File forensics | Hashes, Shannon entropy, ELF / PE / Mach-O (single & universal fat) headers/imports/sections, PDF/EXIF/OOXML metadata, embedded URLs/IPs/secrets | Offline only |
| `[o]` `opsec` | Operator self-check | Local SOCKS5h/Tor listeners, exit IP & ASN, DoH reachability, OS vs exit timezone mismatch, API-key env warnings | Proxied / local probes |
| `[0]` `auto` | Auto-detector | Classifies the target or IOC automatically and dispatches the matching module | Depends on target |

### Pivots, history, and dossier export

- **Cross-module pivots (`p`)**: after any report renders, Sonde extracts actionable indicators (domains, IPs, emails, handles, hashes, ASNs). Press `p` to jump straight into a follow-up scan on any pivot.
- **Session history (`h`)**: every completed report in the current session stays browsable via `h` (from the report viewer or by typing `h` on the home prompt).
- **Export (`s` / `S`)**: press `s` to save the current report or `S` to save the full session dossier as both `.txt` and `.json` (`0600` permissions). Output files are named `sonde_<module>_<timestamp>.txt/.json` and `sonde_dossier_<timestamp>.txt/.json` inside the resolved export directory (`$SONDE_EXPORT_DIR` → `$XDG_DOWNLOAD_DIR` → `user-dirs.dirs` → existing `~/Downloads` or `~/downloads` → `.`).

## TUI controls

<details>
<summary><b>Home screen</b></summary>

| Key / Input | Action |
| :--- | :--- |
| Module key (`1`–`9`, `0`, `b`, `i`, `f`, `o`) or name + `Enter` | Open the selected module |
| Any target (domain, IP, `@nick`, email, wallet, CVE, file path) + `Enter` | Auto-detect and launch the matching module immediately |
| `h` / `history` / `dossier` + `Enter` | Open session history |
| `q` / `quit` / `exit` + `Enter` | Exit Sonde |
| `Esc` | Clear prompt, or exit if empty |
| `Left` / `Right` / `Home` / `End` / `Ctrl+U` / `Ctrl+W` | Edit input buffer |

</details>

<details>
<summary><b>Module input &amp; report viewer</b></summary>

| Key | Action |
| :--- | :--- |
| `Tab` / `Shift+Tab` | Toggle focus between target input and report viewer |
| `Up` / `Down` or `k` / `j` | Scroll report (or move cursor in pivots / history) |
| `PgUp` / `PgDn` / `Space` | Scroll one page |
| `Home` / `g` and `End` / `G` | Jump to top or bottom of report |
| `/` then `Enter` | Search within the rendered report (`Esc` cancels) |
| `n` | Jump to next search match |
| `p` | Open extracted cross-module pivots (`Enter` runs pivot, `p`/`q`/`Esc` closes) |
| `h` | Open session history (`Enter` opens report, `h`/`q`/`Esc` closes) |
| `s` | Save current report (`.txt` + `.json`) |
| `S` | Save full session dossier (`.txt` + `.json`) |
| `i` or `Enter` | Focus the target input line |
| `m` or `Esc` | Return to the home screen (or cancel an active scan) |
| `q` | Quit Sonde (when focused on report viewer) |

</details>

<details>
<summary><b>Global shortcuts</b></summary>

| Key | Action |
| :--- | :--- |
| `Ctrl+T` | Cycle tunnel contour (detected proxy → Tor → `--direct`) |
| `Ctrl+R` | Toggle password masking in the `pass` module |
| `Ctrl+C` | Cancel the running scan, or exit when idle |
| `Ctrl+D` | Exit Sonde immediately |

</details>

## CLI flags and environment variables

### Flags

```text
Network & anonymity routing (proxy-first by default, direct fallback if no proxy is running):
  -x, --proxy URL          Explicit proxy tunnel (socks5h://127.0.0.1:9050, http://...; fails closed if unreachable)
      --tor                Require an active local Tor node (127.0.0.1:9050 / 9150; fails closed)
      --strict             Fail closed if no SOCKS5h/Tor tunnel is detected (also SONDE_STRICT=1)
      --direct             Force direct connection (skip local proxy auto-detection)
      --no-exit-check      Skip initial exit IP verification in the site module

Module and export options:
      --tui                Force interactive TUI mode
      --self               Check your current external IP (ip module)
  -f, --file FILE          Batch-check targets from a file (one per line)
  -6, --ipv6               Prefer IPv6 (AAAA) when resolving domains in the ip module
      --passive            100% passive mode in the ip module (no direct TLS/HTTP/SSH probe)
  -p, --port PORT          Direct TLS probe port in the ip module (default: 443)
      --max-subdomains N   Limit displayed subdomains in site (default: 50, 0 = all)
      --max-domains N      Limit reverse DNS domains in ip (default: 25, 0 = all)
      --no-ct              Disable Certificate Transparency queries in site
      --no-sub-probe       Disable subdomain liveness probing in site
      --raw-headers        Show full raw HTTP headers table in site
      --no-clear           Do not clear the terminal after the progress screen finishes
  -t, --timeout SEC        Network operation timeout in seconds (default: 9)
      --json FILE          Save structured JSON report ('-' writes raw JSON to stdout)
  -o, --out FILE           Save plain-text report to a file
      --color              Enable ANSI color accents instead of strict monochrome
      --no-color           Disable all ANSI formatting (plain ASCII/Unicode text)
  -v, --version            Show version and platform
  -h, --help               Show this help message
```

### Environment variables

| Variable | Purpose |
| :--- | :--- |
| `ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY` (and lowercase variants) | Fallback proxy URLs checked in order before loopback port probing |
| `SONDE_STRICT` | Set to `1`, `true`, or `yes` to enforce fail-closed blocking when no proxy/Tor tunnel is detected |
| `SONDE_EXPORT_DIR` | Override directory for `s` / `S` TUI report exports (created with `0700` if missing) |
| `XDG_DOWNLOAD_DIR` | Secondary export directory fallback (used only if it already exists) |
| `XDG_CONFIG_HOME` | Location of `user-dirs.dirs` when resolving the system download directory |
| `ABUSEIPDB_API_KEY` | Optional AbuseIPDB lookup in the `ip` module (`opsec` warns when set, since API keys correlate requests) |
| `GITHUB_TOKEN` | Checked by `opsec` to warn if a personal GitHub token is present in the environment |
| `NO_COLOR` | Any non-empty value disables ANSI formatting by default |
| `COLUMNS` | Override detected terminal column width for CLI output |
| `TZ` | Timezone hint checked first during system timezone detection |

## Build from source

Requires **Go 1.24+** (standard library only — zero external modules).

```sh
git clone https://github.com/x0arch/sonde.git
cd sonde
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sonde .
```

Run the test suite with the race detector:

```sh
go test -race -v ./...
```

Cross-compile static binaries for all supported platforms:

```sh
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sonde-linux-amd64 .
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/sonde-linux-arm64 .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/sonde-darwin-arm64 .
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sonde-darwin-amd64 .
CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sonde-freebsd-amd64 .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sonde-windows-amd64.exe .
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/sonde-windows-arm64.exe .
```

## License

[MIT](LICENSE)

## IPv4 honeypot activity and IP lists

For public IPv4 lookups Sonde downloads four complete feeds via the configured network route. These four providers do not receive the target address. Other IP checks may send it to external services. Sonde refreshes files under `sonde/feeds` in the OS user cache on demand after one hour. Stale data is flagged. Matches do not change the risk score.

[NetAPI](https://netapi.com/compromised-ips/) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) provides the event type, time and sensor count extracted from its 48-hour feed. [James Brine](https://jamesbrine.com.au/csv) provides the latest reported web attack or exploit attempt. [SERPRO](https://s3.i02.estaleiro.serpro.gov.br/blocklist/blocklist.txt) and [Blocklist.de](https://www.blocklist.de/en/export.html) supply list membership only.

Sonde checks dates in the files separately from the one-hour cache. It flags IPsum updates older than 72 hours, Spamhaus DROP updates older than 7 days and Feodo's latest online date older than 30 days. These warnings do not change the risk score. If the newest event in the entire NetAPI or James Brine feed is outside its window (48 hours or 7 UTC calendar days respectively), the JSON status is `old_events`. These matches are shown separately from fresh matches. For undated lists, freshness refers only to the local download.

## File hashes and online checks

`file` computes MD5, SHA-1, SHA-256 and entropy over the full file offline. The embedded string search uses the first 4 MiB. Running `ioc` on a digest sends the digest to [CIRCL](https://www.circl.lu/services/hashlookup/). The file stays local. Sonde also checks the [LOLDrivers malicious driver list](https://github.com/magicsword-io/LOLDrivers/tree/main/detections/hashes) locally after downloading the list for that algorithm. It caches the list for 24 hours.

Set `ABUSECH_AUTH_KEY` to enable [MalwareBazaar](https://bazaar.abuse.ch/api/) and [ThreatFox](https://threatfox.abuse.ch/api/). They receive the digest and account key. ThreatFox supports MD5 and SHA-256 for this lookup. JSON includes a status for each provider in `hash_sources`. A CIRCL match identifies a known file. Neither that match nor a missing malware record establishes safety.
