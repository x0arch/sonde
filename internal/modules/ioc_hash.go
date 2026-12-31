package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/x0arch/sonde/internal/netx"
)

func hashFailure(status int, err error) string {
	if status != 0 && status != http.StatusOK {
		return fmt.Sprintf("HTTP %d", status)
	}
	if err != nil {
		return "network_error"
	}
	return "invalid_response"
}

// Both abuse.ch APIs may put a message instead of an array in data on a miss.
func hashQueryStatus(data []byte, miss string, out any) string {
	var response struct {
		QueryStatus string          `json:"query_status"`
		Data        json.RawMessage `json:"data"`
	}
	if json.Unmarshal(data, &response) != nil {
		return "invalid_response"
	}
	if response.QueryStatus == miss {
		if len(response.Data) == 0 || response.Data[0] == '"' || string(response.Data) == "null" {
			return "no_match"
		}
		var empty []json.RawMessage
		if json.Unmarshal(response.Data, &empty) == nil && len(empty) == 0 {
			return "no_match"
		}
	}
	if response.QueryStatus == "ok" && json.Unmarshal(response.Data, out) == nil {
		return "ok"
	}
	return "invalid_response"
}

// Use file digests, not Authenticode digests. Download the complete list for
// the algorithm, never a URL containing the user's digest.
func driverHashStatus(ctx context.Context, client *http.Client, algo, digest string) string {
	const limit = 1 << 20
	valid := map[string]func(string) bool{"md5": reMD5.MatchString, "sha1": reSHA1.MatchString, "sha256": reSHA256.MatchString}[algo]
	check := func(data []byte) string {
		if len(data) > limit {
			return ""
		}
		hashes := strings.Fields(string(data))
		if len(hashes) == 0 {
			return ""
		}
		status := "no_match"
		for _, h := range hashes {
			if !valid(h) {
				return ""
			}
			if strings.EqualFold(h, digest) {
				status = "match"
			}
		}
		return status
	}
	path := ""
	if dir, err := os.UserCacheDir(); err == nil {
		path = filepath.Join(dir, "sonde", "feeds", "loldrivers."+algo)
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Size() <= limit && time.Since(fi.ModTime()) >= 0 && time.Since(fi.ModTime()) < 24*time.Hour {
			if data, err := os.ReadFile(path); err == nil {
				if status := check(data); status != "" {
					return status
				}
			}
		}
	}
	const base = "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/detections/hashes/samples_malicious."
	code, data, _, err := netx.FetchBytes(ctx, client, base+algo, nil, limit+1)
	if err != nil || code != 200 {
		return hashFailure(code, err)
	}
	status := check(data)
	if status == "" {
		return "invalid_response"
	}
	saveFeed(path, data)
	return status
}

func checkHash(ctx context.Context, client *http.Client, algo, hash, key string, rep *IOCReport, put func(string, string)) {
	var wg sync.WaitGroup
	var circl map[string]any
	var circlStatus, driverStatus, mbStatus, tfStatus string
	wg.Add(2)
	go func() {
		defer wg.Done()
		code, data, _, err := netx.FetchBytes(ctx, client, "https://hashlookup.circl.lu/lookup/"+algo+"/"+hash, nil, 2<<20)
		if err != nil {
			circlStatus = "network_error"
			return
		}
		if code != 200 && code != 404 {
			circlStatus = hashFailure(code, nil)
			return
		}
		circlStatus = "invalid_response"
		if json.Unmarshal(data, &circl) != nil {
			return
		}
		if code == 404 {
			if query, _ := circl["query"].(string); strings.EqualFold(query, hash) {
				circlStatus = "no_match"
			}
			return
		}
		field := map[string]string{"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[algo]
		if got, _ := circl[field].(string); strings.EqualFold(got, hash) {
			circlStatus = "match"
		}
	}()
	go func() { defer wg.Done(); driverStatus = driverHashStatus(ctx, client, algo, hash) }()

	var mbRows []struct {
		MD5          string   `json:"md5_hash"`
		SHA1         string   `json:"sha1_hash"`
		SHA256       string   `json:"sha256_hash"`
		FileName     string   `json:"file_name"`
		FileType     string   `json:"file_type"`
		FileSize     int64    `json:"file_size"`
		Signature    string   `json:"signature"`
		FirstSeen    string   `json:"first_seen"`
		LastSeen     string   `json:"last_seen"`
		Tags         []string `json:"tags"`
		Intelligence struct {
			ClamAV []string `json:"clamav"`
		} `json:"intelligence"`
	}

	var tfRows []struct {
		IOC          string `json:"ioc"`
		ThreatType   string `json:"threat_type"`
		MalwarePrint string `json:"malware_printable"`
		Confidence   int    `json:"confidence_level"`
		FirstSeen    string `json:"first_seen"`
	}

	mbStatus, tfStatus = "key_required", "key_required"
	if algo == "sha1" {
		tfStatus = "unsupported"
	}
	if key != "" {
		// Restrict Auth-Key to the two fixed abuse.ch endpoints.
		auth := *client
		auth.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		headers := map[string]string{"Auth-Key": key}
		wg.Add(1)
		go func() {
			defer wg.Done()
			form := "query=get_info&hash=" + url.QueryEscape(hash)
			code, data, _, err := netx.PostBytes(ctx, &auth, "https://mb-api.abuse.ch/api/v1/", "application/x-www-form-urlencoded", []byte(form), headers, 2<<20)
			mbStatus = hashFailure(code, err)
			if err != nil || code != 200 {
				return
			}
			result := hashQueryStatus(data, "hash_not_found", &mbRows)
			if result == "no_match" {
				mbStatus = result
				return
			}
			if result == "ok" && len(mbRows) > 0 {
				d := mbRows[0]
				got := map[string]string{"md5": d.MD5, "sha1": d.SHA1, "sha256": d.SHA256}[algo]
				if strings.EqualFold(got, hash) {
					mbStatus = "match"
				}
			}
		}()
		if algo != "sha1" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				body, _ := json.Marshal(map[string]string{"query": "search_hash", "hash": hash})
				code, data, _, err := netx.PostBytes(ctx, &auth, "https://threatfox-api.abuse.ch/api/v1/", "application/json", body, headers, 2<<20)
				tfStatus = hashFailure(code, err)
				if err != nil || code != 200 {
					return
				}
				result := hashQueryStatus(data, "no_result", &tfRows)
				if result == "no_match" {
					tfStatus = result
					return
				}
				if result == "ok" && len(tfRows) > 0 && tfRows[0].IOC != "" {
					tfStatus = "match"
				}
			}()
		}
	}
	wg.Wait()
	rep.HashSources = map[string]string{"CIRCL": circlStatus, "LOLDrivers": driverStatus, "MalwareBazaar": mbStatus, "ThreatFox": tfStatus}
	checked, applicable := 0, 0
	for _, name := range []string{"CIRCL", "LOLDrivers", "MalwareBazaar", "ThreatFox"} {
		status := rep.HashSources[name]
		if status != "unsupported" {
			applicable++
		}
		switch status {
		case "match":
			checked++
			status = "Match"
		case "no_match":
			checked++
			status = "No match"
		case "key_required":
			status = "Requires ABUSECH_AUTH_KEY"
		case "unsupported":
			status = "SHA-1 unsupported"
		case "network_error":
			status = "Network error"
		case "invalid_response":
			status = "Invalid response"
		}
		put(name, status)
	}
	put("Sources checked", fmt.Sprintf("%d/%d", checked, applicable))
	if mbStatus == "match" {
		d := mbRows[0]
		rep.Verdict = "CRITICAL"
		rep.Headline = fmt.Sprintf("MALWARE CONFIRMED: %s (%s)", firstNonEmpty(d.Signature, "Malicious Payload"), firstNonEmpty(d.FileType, "unknown type"))
		put("Malware Family (Bazaar)", firstNonEmpty(d.Signature, "Detected Malware"))
		put("Sample Name / Format", fmt.Sprintf("%s (%s, %d bytes)", d.FileName, d.FileType, d.FileSize))
		put("First Seen (UTC)", d.FirstSeen)
		put("Sample SHA-256", d.SHA256)
		if len(d.Intelligence.ClamAV) > 0 {
			put("ClamAV Signatures", strings.Join(d.Intelligence.ClamAV, ", "))
		}
		rep.Tags = appendUniqueStr(rep.Tags, d.Tags...)
	}

	if tfStatus == "match" {
		if rep.Headline == "" {
			rep.Headline = "ThreatFox links this hash to known indicators"
		}
		rep.Verdict = "CRITICAL"
		var iocs []string
		for _, it := range tfRows {
			iocs = appendUniqueStr(iocs, fmt.Sprintf("%s [%s, conf:%d%%]", it.IOC, it.MalwarePrint, it.Confidence))
		}
		put("Related C2 / IOC (ThreatFox)", strings.Join(iocs, "\n"))
	}

	if driverStatus == "match" {
		if rep.Verdict != "CRITICAL" {
			rep.Headline = "Listed as a malicious driver by LOLDrivers"
		}
		rep.Verdict = "CRITICAL"
	}
	if circlStatus == "match" {
		fn, _ := circl["FileName"].(string)
		prod := ""
		if p, ok := circl["ProductCode"].(map[string]any); ok {
			prod, _ = p["ProductName"].(string)
		}
		put("CIRCL file", strings.TrimSpace(fn+" "+prod))
		if tr, ok := circl["hashlookup:trust"].(float64); ok {
			put("CIRCL Trust Index", fmt.Sprintf("%.0f / 100", tr))
		}
		if rep.Headline == "" {
			rep.Headline = "Known to CIRCL. File safety is unverified."
		}
	}
	if rep.Headline == "" {
		switch {
		case checked == 0:
			rep.Verdict = "UNKNOWN"
			rep.Headline = "No sources available. Hash not verified."
		case checked < applicable:
			rep.Headline = "Partial check. No matches in responding sources."
		default:
			rep.Headline = "No matches in the checked sources. Safety is unverified."
		}
	}
}
