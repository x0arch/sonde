package netx

import (
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type VPNExitStatus struct {
	Active      bool
	ViaProxy    bool
	SystemIface string
	CountryCode string
	CountryText string
	Checking    bool
}

func (v VPNExitStatus) FormatLine() string {
	state := "off"
	if v.Active {
		state = "on"
	}
	if v.CountryText != "" {
		return state + " · " + v.CountryText
	}
	if v.Checking {
		return state + " · resolving country…"
	}
	return state
}

func (v VPNExitStatus) FormatCompact() string {
	state := "VPN: off"
	if v.Active {
		state = "VPN: on"
	}
	if v.CountryCode != "" {
		return state + " · " + v.CountryCode
	}
	return state
}

func hasUnicastIP(iface net.Interface) bool {
	addrs, err := iface.Addrs()
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		return true
	}
	return false
}

func detectLinuxSysfsVPN() (bool, string) {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return false, ""
	}
	for _, ent := range entries {
		name := ent.Name()
		low := strings.ToLower(name)
		if low == "lo" || strings.HasPrefix(low, "docker") || strings.HasPrefix(low, "br-") ||
			strings.HasPrefix(low, "veth") || strings.HasPrefix(low, "virbr") || strings.HasPrefix(low, "wlan") ||
			strings.HasPrefix(low, "eth") || strings.HasPrefix(low, "en") || strings.HasPrefix(low, "wl") {
			continue
		}

		flagsRaw, ferr := os.ReadFile("/sys/class/net/" + name + "/flags")
		if ferr != nil {
			continue
		}
		fStr := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(flagsRaw)), "0x"))
		fVal, perr := strconv.ParseUint(fStr, 16, 32)
		if perr != nil || (fVal&0x1) == 0 { // IFF_UP == 0x1
			continue
		}

		isVPN := false
		if _, stErr := os.Stat("/sys/class/net/" + name + "/tun_flags"); stErr == nil {
			isVPN = true
		}
		if !isVPN {
			if uev, uerr := os.ReadFile("/sys/class/net/" + name + "/uevent"); uerr == nil {
				if strings.Contains(strings.ToLower(string(uev)), "devtype=wireguard") {
					isVPN = true
				}
			}
		}
		if !isVPN {
			for _, pref := range []string{"tun", "tap", "wg", "utun", "meta", "nekoray", "sing", "clash", "mihomo", "proton", "mullvad", "nordlynx", "tailscale", "warp"} {
				if strings.HasPrefix(low, pref) {
					isVPN = true
					break
				}
			}
		}
		if !isVPN {
			continue
		}

		if netIf, ierr := net.InterfaceByName(name); ierr == nil && hasUnicastIP(*netIf) {
			return true, name
		}
	}
	return false, ""
}

func isVPNInterfaceName(low string) bool {
	switch runtime.GOOS {
	case "darwin":
		for _, pref := range []string{"utun", "ppp", "ipsec", "wg"} {
			if strings.HasPrefix(low, pref) {
				return true
			}
		}
		return false
	case "windows":
		if strings.Contains(low, "teredo") || strings.Contains(low, "isatap") {
			return false
		}
		for _, sub := range []string{"wireguard", "wintun", "tap", "tun", "proton", "mullvad", "tailscale", "warp", "sing", "clash", "mihomo", "nekoray"} {
			if strings.Contains(low, sub) {
				return true
			}
		}
		return false
	case "freebsd", "openbsd", "netbsd":
		for _, pref := range []string{"tun", "tap", "wg"} {
			if strings.HasPrefix(low, pref) {
				return true
			}
		}
		return false
	default:
		if low == "lo" || strings.HasPrefix(low, "docker") || strings.HasPrefix(low, "br-") ||
			strings.HasPrefix(low, "veth") || strings.HasPrefix(low, "virbr") || strings.HasPrefix(low, "wlan") ||
			strings.HasPrefix(low, "eth") || strings.HasPrefix(low, "en") || strings.HasPrefix(low, "wl") {
			return false
		}
		for _, pref := range []string{"tun", "tap", "wg", "utun", "meta", "nekoray", "sing", "clash", "mihomo", "proton", "mullvad", "nordlynx", "tailscale", "warp"} {
			if strings.HasPrefix(low, pref) {
				return true
			}
		}
		return false
	}
}

// DetectSystemVPNInterface checks for an active TUN/WireGuard/VPN interface across Linux, macOS, Windows, and BSD.
func DetectSystemVPNInterface() (bool, string) {
	if runtime.GOOS == "linux" {
		if ok, name := detectLinuxSysfsVPN(); ok {
			return true, name
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return false, ""
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		low := strings.ToLower(iface.Name)
		if !isVPNInterfaceName(low) {
			continue
		}
		if hasUnicastIP(iface) {
			return true, iface.Name
		}
	}
	return false, ""
}

var isoCountryNamesEN = map[string]string{
	"FI": "Finland",
	"NL": "Netherlands",
	"DE": "Germany",
	"SE": "Sweden",
	"NO": "Norway",
	"DK": "Denmark",
	"IS": "Iceland",
	"EE": "Estonia",
	"LV": "Latvia",
	"LT": "Lithuania",
	"PL": "Poland",
	"CZ": "Czechia",
	"SK": "Slovakia",
	"AT": "Austria",
	"CH": "Switzerland",
	"FR": "France",
	"GB": "United Kingdom",
	"UK": "United Kingdom",
	"IE": "Ireland",
	"LU": "Luxembourg",
	"BE": "Belgium",
	"ES": "Spain",
	"PT": "Portugal",
	"IT": "Italy",
	"RO": "Romania",
	"BG": "Bulgaria",
	"HU": "Hungary",
	"GR": "Greece",
	"CY": "Cyprus",
	"MT": "Malta",
	"MD": "Moldova",
	"RS": "Serbia",
	"AL": "Albania",
	"TR": "Turkey",
	"IL": "Israel",
	"AE": "UAE",
	"RU": "Russia",
	"BY": "Belarus",
	"UA": "Ukraine",
	"KZ": "Kazakhstan",
	"UZ": "Uzbekistan",
	"KG": "Kyrgyzstan",
	"AM": "Armenia",
	"GE": "Georgia",
	"AZ": "Azerbaijan",
	"US": "United States",
	"CA": "Canada",
	"MX": "Mexico",
	"BR": "Brazil",
	"AR": "Argentina",
	"CL": "Chile",
	"SG": "Singapore",
	"JP": "Japan",
	"KR": "South Korea",
	"HK": "Hong Kong",
	"TW": "Taiwan",
	"IN": "India",
	"ID": "Indonesia",
	"TH": "Thailand",
	"VN": "Vietnam",
	"MY": "Malaysia",
	"AU": "Australia",
	"NZ": "New Zealand",
	"ZA": "South Africa",
}

func FormatCountryCodeEN(code string) string {
	cc := strings.ToUpper(strings.TrimSpace(code))
	if cc == "" || cc == "XX" || cc == "T1" {
		if cc == "T1" {
			return "Tor Exit (T1)"
		}
		return ""
	}
	if name, ok := isoCountryNamesEN[cc]; ok {
		return name + " (" + cc + ")"
	}
	return cc
}

// ProbeVPNExitStatus detects VPN/tunnel state and exit IP country.
// Strictly enforces fail-closed OPSEC: if neither proxy nor system TUN is active and allowDirect == false,
// no external requests are sent.
func ProbeVPNExitStatus(ctx context.Context, proxy *ProxyConfig, allowDirect bool) VPNExitStatus {
	sysActive, sysIface := DetectSystemVPNInterface()
	st := VPNExitStatus{
		Active:      proxy != nil || sysActive,
		ViaProxy:    proxy != nil,
		SystemIface: sysIface,
	}
	if !st.Active && !allowDirect {
		return st
	}

	client := NewHTTPClient(proxy, 3500*time.Millisecond, false, true)
	defer client.CloseIdleConnections()

	// 1. Fast Cloudflare trace request (returns loc=XX in one lightweight GET)
	for _, traceURL := range []string{"https://1.1.1.1/cdn-cgi/trace", "https://cloudflare.com/cdn-cgi/trace"} {
		cctx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
		code, body, _, err := FetchBytes(cctx, client, traceURL, map[string]string{"User-Agent": CurlUA}, 4096)
		cancel()
		if err == nil && code == 200 {
			for _, ln := range strings.Split(string(body), "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(ln), "=")
				if ok && k == "loc" {
					cc := strings.ToUpper(strings.TrimSpace(v))
					if len(cc) == 2 {
						st.CountryCode = cc
						st.CountryText = FormatCountryCodeEN(cc)
						return st
					}
				}
			}
		}
	}

	// 2. Fallback to api.country.is
	var countryResp struct {
		Country string `json:"country"`
	}
	cctx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
	_, err := FetchJSON(cctx, client, "https://api.country.is/", nil, &countryResp, 200)
	cancel()
	if err == nil && len(strings.TrimSpace(countryResp.Country)) == 2 {
		cc := strings.ToUpper(strings.TrimSpace(countryResp.Country))
		st.CountryCode = cc
		st.CountryText = FormatCountryCodeEN(cc)
	}
	return st
}
