package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/x0arch/sonde/internal/engine"
	"github.com/x0arch/sonde/internal/modules"
	"github.com/x0arch/sonde/internal/netx"
	"github.com/x0arch/sonde/internal/tui"
	"github.com/x0arch/sonde/internal/ui"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const sondeVersion = "1.0.2"

type cliConfig struct {
	ForceTUI      bool
	Module        string
	Targets       []string
	InputFile     string
	ProxyURL      string
	ForceTor      bool
	AllowDirect   bool
	Strict        bool
	NoExitCheck   bool
	TimeoutSec    float64
	PreferIPv6    bool
	PassiveOnly   bool
	TLSPort       int
	MaxSubdomains int
	MaxDomains    int
	NoCT          bool
	NoSubProbe    bool
	NoClear       bool
	RawHeaders    bool
	JSONOut       string
	TextOut       string
	NoColor       bool
	ColorAccent   bool
	CheckSelf     bool
	ShowVersion   bool
	ShowHelp      bool
}

func printUsage() {
	fmt.Print(`sonde — Standalone terminal OSINT, forensics & security workstation (Go, 0 external deps)

Usage:
  sonde                                    Launch fullscreen monochrome interactive TUI
  sonde <any_target> [options]             Auto-detect target type (AUTO) and render full report
  sonde <module> <target> [options]        Run a specific reconnaissance module

Modules:
  auto      Auto-detect target / IOC type (default)
  site      Anonymous web perimeter audit (DoH, RDAP, TLS/X.509, CT, WAF/CDN, paths, JS bundles, OWASP)
  ip        Network & antifraud IP intel (BGP, RPKI, PeeringDB, 7 GeoIP, 12 DNSBL, Shodan, threat feeds)
  nick      Username OSINT (215+ platforms via SOCKS5h/Tor, Soft-404 filter, bio, dates, correlation graph)
  email     Email OSINT (service bindings, Gravatar, OpenPGP/Proton, GitHub commits, breaches, relays)
  git       GitHub / GitLab profile or repo recon (commit emails, .keys/.gpg, .patch TZ, sleep window)
  wallet    Crypto address intel BTC / ETH / TON / TRON / SOL (balance, age, tokens, OFAC/mixers/scam labels)
  phone     Offline phone number breakdown (E.164, DEF/ABC carriers & regions, +888, OSINT dorks)
  pass      Password audit: HIBP breach check (k-Anonymity: only 5 SHA-1 hex chars sent) + strength
  token     Offline token & key forensics (JWT, AWS AKIA->AccountID, Discord->Date, GitHub CRC32, SSH, PEM)
  bin       Bank card antifraud check by BIN (first 6-8 digits: issuer, country, debit/credit/prepaid/virtual)
  ioc       Threat Intel: CVEs (CVSS + EPSS + CISA KEV), malware hashes (MalwareBazaar / NSRL), ASN, MAC
  file      Offline file forensics (ELF/PE/Mach-O/PDF/EXIF/OOXML, packer entropy, embedded URLs/IPs/secrets)
  opsec     Operator anonymity self-check (local SOCKS5h/Tor ports, exit IP, DoH, and timezone)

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
      --passive            100% passive mode in the ip module (no direct TLS/HTTP/SSH probe to target)
  -p, --port PORT          Direct TLS probe port in the ip module (default: 443)
      --max-subdomains N   Limit displayed subdomains in site (default: 50, 0 = all)
      --max-domains N      Limit reverse DNS domains in ip (default: 25, 0 = all)
      --no-ct              Disable Certificate Transparency queries in site
      --no-sub-probe       Disable subdomain liveness probing in site
      --raw-headers        Show full raw HTTP headers table in site
      --no-clear           Do not clear the terminal after the progress screen finishes
  -t, --timeout SEC        Network operation timeout in seconds (default: 9)
      --json FILE          Save structured JSON report ('-' to write raw JSON to stdout)
  -o, --out FILE           Save plain-text report to a file
      --color              Enable ANSI color accents instead of strict Desktop-Mono monochrome
      --no-color           Disable all ANSI formatting (plain ASCII/Unicode text)
  -v, --version            Show version and platform
  -h, --help               Show this help message
`)
}

func isStrictEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("SONDE_STRICT")))
	return v == "1" || v == "true" || v == "yes"
}

func parseCLI(args []string) (cliConfig, error) {
	cfg := cliConfig{
		TimeoutSec:    9.0,
		TLSPort:       443,
		MaxSubdomains: 50,
		MaxDomains:    25,
		NoColor:       os.Getenv("NO_COLOR") != "",
		Strict:        isStrictEnv(),
	}

	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		nextVal := func(flag string) (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires an argument", flag)
			}
			i++
			return args[i], nil
		}
		if strings.HasPrefix(a, "--proxy=") {
			cfg.ProxyURL = strings.TrimPrefix(a, "--proxy=")
			continue
		}
		if strings.HasPrefix(a, "--json=") {
			cfg.JSONOut = strings.TrimPrefix(a, "--json=")
			continue
		}
		if strings.HasPrefix(a, "--out=") {
			cfg.TextOut = strings.TrimPrefix(a, "--out=")
			continue
		}
		if strings.HasPrefix(a, "--timeout=") {
			v, err := strconv.ParseFloat(strings.TrimPrefix(a, "--timeout="), 64)
			if err != nil || v <= 0 {
				return cfg, fmt.Errorf("invalid timeout in %s", a)
			}
			cfg.TimeoutSec = v
			continue
		}

		switch a {
		case "-h", "--help", "help":
			cfg.ShowHelp = true
		case "-v", "--version", "version":
			cfg.ShowVersion = true
		case "--tui", "tui", "ui":
			cfg.ForceTUI = true
		case "-x", "--proxy":
			v, err := nextVal(a)
			if err != nil {
				return cfg, err
			}
			cfg.ProxyURL = v
		case "--tor":
			cfg.ForceTor = true
		case "--direct":
			cfg.AllowDirect = true
		case "--strict", "--fail-closed":
			cfg.Strict = true
		case "--no-exit-check":
			cfg.NoExitCheck = true
		case "--self":
			cfg.CheckSelf = true
		case "-f", "--file":
			v, err := nextVal(a)
			if err != nil {
				return cfg, err
			}
			cfg.InputFile = v
		case "-6", "--ipv6":
			cfg.PreferIPv6 = true
		case "--passive", "--no-tls":
			cfg.PassiveOnly = true
		case "-p", "--port":
			v, err := nextVal(a)
			if err != nil {
				return cfg, err
			}
			p, err := strconv.Atoi(v)
			if err != nil || p < 1 || p > 65535 {
				return cfg, fmt.Errorf("invalid port '%s'", v)
			}
			cfg.TLSPort = p
		case "--max-subdomains":
			v, err := nextVal(a)
			if err != nil {
				return cfg, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return cfg, fmt.Errorf("invalid subdomain limit '%s'", v)
			}
			cfg.MaxSubdomains = n
		case "-m", "--max-domains":
			v, err := nextVal(a)
			if err != nil {
				return cfg, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return cfg, fmt.Errorf("invalid domain limit '%s'", v)
			}
			cfg.MaxDomains = n
		case "--no-ct":
			cfg.NoCT = true
		case "--no-sub-probe":
			cfg.NoSubProbe = true
		case "--raw-headers":
			cfg.RawHeaders = true
		case "--no-clear":
			cfg.NoClear = true
		case "-t", "--timeout":
			v, err := nextVal(a)
			if err != nil {
				return cfg, err
			}
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || f <= 0 {
				return cfg, fmt.Errorf("invalid timeout '%s'", v)
			}
			cfg.TimeoutSec = f
		case "--json":
			v, err := nextVal(a)
			if err != nil {
				return cfg, err
			}
			cfg.JSONOut = v
		case "-o", "--out":
			v, err := nextVal(a)
			if err != nil {
				return cfg, err
			}
			cfg.TextOut = v
		case "--no-color":
			cfg.NoColor = true
		case "--color":
			cfg.ColorAccent = true
		default:
			if strings.HasPrefix(a, "-") && len(a) > 1 && (a[1] < '0' || a[1] > '9') {
				return cfg, fmt.Errorf("unknown flag '%s' (use --help)", a)
			}
			positional = append(positional, a)
		}
	}

	if cfg.CheckSelf {
		cfg.Module = "ip"
		cfg.Targets = append(cfg.Targets, "me")
	}

	if len(positional) > 0 {
		if spec, ok := engine.FindModuleSpec(positional[0]); ok {
			cfg.Module = spec.ID
			cfg.Targets = append(cfg.Targets, positional[1:]...)
		} else {
			if cfg.Module == "" {
				cfg.Module = "auto"
			}
			cfg.Targets = append(cfg.Targets, positional...)
		}
	}

	if cfg.InputFile != "" {
		raw, err := os.ReadFile(cfg.InputFile)
		if err != nil {
			return cfg, fmt.Errorf("failed to read targets file '%s': %w", cfg.InputFile, err)
		}
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			cfg.Targets = append(cfg.Targets, ln)
		}
	}

	return cfg, nil
}

func main() {
	consoleVTOK := ui.InitPlatformConsole()

	cfg, err := parseCLI(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Argument error: %v\n", err)
		os.Exit(2)
	}
	if cfg.ShowVersion {
		fmt.Printf("sonde %s (%s/%s)\n", sondeVersion, runtime.GOOS, runtime.GOARCH)
		return
	}
	if cfg.ShowHelp {
		printUsage()
		return
	}
	if !consoleVTOK && !cfg.ColorAccent {
		cfg.NoColor = true
	}
	ui.GlobalColorAccent = cfg.ColorAccent

	timeout := time.Duration(cfg.TimeoutSec * float64(time.Second))
	if timeout < 2*time.Second {
		timeout = 2 * time.Second
	}

	// Launch interactive monochrome TUI when no arguments are given (or --tui / tui is passed).
	if cfg.ForceTUI || (cfg.Module == "" && len(cfg.Targets) == 0 && cfg.InputFile == "") {
		// Enforce tunnel resolution only when --tor, --proxy, or --strict was explicitly requested.
		var proxy *netx.ProxyConfig
		if cfg.ForceTor || cfg.ProxyURL != "" || (cfg.Strict && !cfg.AllowDirect) {
			p, perr := netx.ResolveAnonymityTunnel(cfg.ForceTor, cfg.ProxyURL, cfg.AllowDirect, cfg.Strict)
			if perr != nil {
				st := ui.Styler{NoColor: cfg.NoColor}
				ui.RenderErrorPanel(os.Stderr, st, "ANONYMITY TUNNEL INITIALIZATION ERROR", perr.Error())
				os.Exit(2)
			}
			proxy = p
		} else if !cfg.AllowDirect {
			proxy, _ = netx.ResolveAnonymityTunnel(false, "", false, false)
		}
		if err := tui.RunInteractiveTUI(proxy, cfg.AllowDirect, cfg.Strict, timeout, cfg.NoColor); err != nil {
			fmt.Fprintf(os.Stderr, "TUI error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if len(cfg.Targets) == 0 {
		switch cfg.Module {
		case "opsec":
			cfg.Targets = []string{"self"}
		case "ip":
			cfg.Targets = []string{"me"}
		case "pass":
			if ui.IsTTY(os.Stdin) {
				fmt.Fprint(os.Stderr, "Enter password to check (Enter): ")
				sc := bufio.NewScanner(os.Stdin)
				if sc.Scan() {
					cfg.Targets = []string{sc.Text()}
				}
			}
		default:
			fmt.Fprintf(os.Stderr, "Module '%s' requires a target argument (see sonde --help)\n", cfg.Module)
			os.Exit(2)
		}
	}

	needNetwork := false
	for _, t := range cfg.Targets {
		effMod := cfg.Module
		if effMod == "" || effMod == "auto" {
			effMod, _, _ = engine.DetectTargetModule(t)
		}
		if spec, ok := engine.FindModuleSpec(effMod); !ok || !spec.OfflineOnly {
			needNetwork = true
			break
		}
	}

	var proxy *netx.ProxyConfig
	if needNetwork {
		p, perr := netx.ResolveAnonymityTunnel(cfg.ForceTor, cfg.ProxyURL, cfg.AllowDirect, cfg.Strict)
		if perr != nil {
			if cfg.JSONOut == "-" {
				_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"error": perr.Error()})
			} else {
				st := ui.Styler{NoColor: cfg.NoColor}
				ui.RenderErrorPanel(os.Stderr, st, "OPSEC BLOCKED (FAIL-CLOSED ANONYMITY GUARD)", perr.Error())
			}
			os.Exit(2)
		}
		proxy = p
	}

	ctx, stopSig := signal.NotifyContext(context.Background(), ui.ShutdownSignals()...)
	defer stopSig()

	jsonStdout := cfg.JSONOut == "-"
	singleInteractive := len(cfg.Targets) == 1 && !jsonStdout && ui.IsTTY(os.Stdout)

	var allJSON []any
	var allText strings.Builder
	exitCode := 0

	for _, rawT := range cfg.Targets {
		if ctx.Err() != nil {
			fmt.Fprintln(os.Stderr, "\nAborted by operator.")
			os.Exit(130)
		}

		effMod := cfg.Module
		effTgt := rawT
		if effMod == "" || effMod == "auto" {
			effMod, effTgt, _ = engine.DetectTargetModule(rawT)
		}
		spec, ok := engine.FindModuleSpec(effMod)
		if !ok {
			fmt.Fprintf(os.Stderr, "Unknown module: %s\n", effMod)
			os.Exit(2)
		}

		tunDesc := "Direct (--direct)"
		if spec.OfflineOnly {
			tunDesc = "100% Offline"
		} else if proxy != nil {
			tunDesc = proxy.DisplayURL()
		}

		dispTgt := effTgt
		if spec.SecretInput {
			dispTgt = modules.MaskSecretString(effTgt)
		}

		var prog *ui.ProgressUI
		if singleInteractive && !spec.OfflineOnly {
			phases := engine.BuildProgressPhasesForModule(spec.ID)
			prog = ui.NewCustomProgressUI(os.Stdout, true, cfg.NoColor, spec.Title+" SONDE", dispTgt, tunDesc, phases)
			prog.Start()
		} else if !jsonStdout && !spec.OfflineOnly {
			fmt.Fprintf(os.Stderr, "\r\x1b[2K⟳ [%s] %s (%s)...", spec.Title, dispTgt, tunDesc)
		}

		res, runErr := engine.ExecuteModule(ctx, engine.ExecutionOptions{
			Module:        spec.ID,
			Target:        effTgt,
			Proxy:         proxy,
			Timeout:       timeout,
			NoColor:       cfg.NoColor,
			PreferIPv6:    cfg.PreferIPv6,
			PassiveOnly:   cfg.PassiveOnly,
			TLSPort:       cfg.TLSPort,
			MaxSubdomains: cfg.MaxSubdomains,
			MaxDomains:    cfg.MaxDomains,
			NoCT:          cfg.NoCT,
			NoSubProbe:    cfg.NoSubProbe,
			NoExitCheck:   cfg.NoExitCheck,
			RawHeaders:    cfg.RawHeaders,
		}, prog)

		if runErr != nil {
			if prog != nil {
				prog.Stop(false)
			} else if !jsonStdout {
				fmt.Fprint(os.Stderr, "\r\x1b[2K")
			}
			if errors.Is(ctx.Err(), context.Canceled) {
				fmt.Fprintln(os.Stderr, "\nAborted by operator.")
				os.Exit(130)
			}
			exitCode = 1
			if jsonStdout {
				allJSON = append(allJSON, map[string]any{"target": dispTgt, "module": spec.ID, "error": runErr.Error()})
			} else {
				st := ui.Styler{NoColor: cfg.NoColor}
				ui.RenderErrorPanel(os.Stderr, st, "MODULE ERROR "+spec.Title, runErr.Error())
			}
			continue
		}

		allJSON = append(allJSON, res.JSONPayload)
		if cfg.TextOut != "" {
			allText.WriteString(res.RenderedText)
		}

		if prog != nil {
			prog.Stop(true)
			outBytes := []byte(res.RenderedANSI)
			if cfg.JSONOut != "" && !jsonStdout {
				outBytes = append(outBytes, []byte(fmt.Sprintf("JSON report saved: %s\n\n", cfg.JSONOut))...)
			}
			prog.FlushFinalOutput(outBytes, !cfg.NoClear)
		} else if !jsonStdout {
			fmt.Fprint(os.Stderr, "\r\x1b[2K")
			fmt.Print(res.RenderedANSI)
		}
	}

	if cfg.JSONOut != "" {
		var toMarshal any = allJSON
		if len(allJSON) == 1 {
			toMarshal = allJSON[0]
		}
		rawBytes, merr := json.MarshalIndent(toMarshal, "", "  ")
		if merr != nil {
			fmt.Fprintf(os.Stderr, "JSON serialization error: %v\n", merr)
			os.Exit(1)
		}
		rawBytes = append(rawBytes, '\n')
		if jsonStdout {
			_, _ = os.Stdout.Write(rawBytes)
		} else {
			if werr := os.WriteFile(cfg.JSONOut, rawBytes, 0o600); werr != nil {
				fmt.Fprintf(os.Stderr, "Failed to write JSON '%s': %v\n", cfg.JSONOut, werr)
				os.Exit(1)
			}
		}
	}

	if cfg.TextOut != "" {
		if werr := os.WriteFile(cfg.TextOut, []byte(allText.String()), 0o600); werr != nil {
			fmt.Fprintf(os.Stderr, "Failed to write text report '%s': %v\n", cfg.TextOut, werr)
			os.Exit(1)
		}
		if !jsonStdout {
			fmt.Fprintf(os.Stderr, "✓ Text report saved: %s\n", cfg.TextOut)
		}
	}

	os.Exit(exitCode)
}
