package modules

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/x0arch/sonde/internal/netx"
)

const activityLimit = 16 << 20

type ActivityObservation struct {
	Activity string `json:"activity,omitempty"`
	LastSeen string `json:"last_seen,omitempty"`
	Sensors  int    `json:"sensors,omitempty"`
}

type ActivityResult struct {
	LatestEvent string               `json:"latest_feed_event,omitempty"`
	Source      string               `json:"source"`
	URL         string               `json:"url"`
	Error       string               `json:"error,omitempty"`
	Status      string               `json:"status"`
	CachedAt    string               `json:"cached_at,omitempty"`
	Match       *ActivityObservation `json:"match,omitempty"`
}

type activityIndex map[netip.Addr]ActivityObservation

type activityFeed struct {
	name, url, file        string
	once                   sync.Once
	gate                   chan struct{}
	failure                string
	index                  activityIndex
	updated, retry, latest time.Time
}

// Share the parsed public lists across batch targets. No lookup history is stored.
var activityFeeds = []*activityFeed{
	{name: "NetAPI", file: "netapi.csv", url: "https://netapi.com/api2/?method=compromised&dataset_type=ip&format=csv"},
	{name: "James Brine", file: "brine.csv", url: "https://jamesbrine.com.au/csv"},
	{name: "SERPRO", file: "serpro.txt", url: "https://s3.i02.estaleiro.serpro.gov.br/blocklist/blocklist.txt"},
	{name: "Blocklist.de", file: "blocklist.txt", url: "https://lists.blocklist.de/lists/all.txt"},
}

var activityLabel = regexp.MustCompile(`^[a-zA-Z0-9._ -]{1,100}$`)

func parseActivity(file string, data []byte) (activityIndex, time.Time) {
	var latest time.Time
	// nil means invalid input. A valid Brine feed may contain only excluded events.
	idx := make(activityIndex)
	if len(data) > activityLimit {
		return nil, time.Time{}
	}
	if strings.HasSuffix(file, ".txt") {
		s := bufio.NewScanner(bytes.NewReader(data))
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			a, err := netip.ParseAddr(line)
			if err != nil {
				return nil, time.Time{}
			}
			if a.Is4() {
				idx[a] = ActivityObservation{}
			}
		}
		if s.Err() != nil || len(idx) == 0 {
			return nil, time.Time{}
		}
		return idx, latest
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.TrimLeadingSpace = true
	r.ReuseRecord = true
	h, err := r.Read()
	if err != nil {
		return nil, time.Time{}
	}
	if file == "netapi.csv" {
		if len(h) != 10 || h[0] != "ip" || h[2] != "last_seen" || h[4] != "top_threat" || h[9] != "sensors" {
			return nil, time.Time{}
		}
	} else if len(h) != 3 || h[0] != "ipv4" || h[1] != "activity" || h[2] != "date" {
		return nil, time.Time{}
	}

	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, time.Time{}
		}
		a, err := netip.ParseAddr(row[0])
		if err != nil || !a.Is4() {
			return nil, time.Time{}
		}

		obs := ActivityObservation{LastSeen: row[2]}
		if file == "netapi.csv" {
			sensors, err := strconv.Atoi(row[9])
			if err != nil || sensors < 1 {
				return nil, time.Time{}
			}
			seen, err := time.Parse(time.RFC3339, row[2])
			if err != nil {
				return nil, time.Time{}
			}
			if seen.After(latest) {
				latest = seen
			}
			obs.Sensors = sensors
			obs.Activity = row[4]
		} else {
			seen, err := time.Parse(time.DateOnly, row[2])
			if err != nil || row[1] == "" {
				return nil, time.Time{}
			}
			// Date the full file before filtering out less specific events.
			if seen.After(latest) {
				latest = seen
			}
			// Ignore generic scans, anonymous proxies and Tor membership.
			for _, tag := range strings.Split(row[1], "; ") {
				if tag == "web attack" {
					obs.Activity = tag
				}
				if strings.HasSuffix(tag, " exploit attempt") {
					obs.Activity = tag
					break
				}
			}
			prev := idx[a]
			if obs.Activity == "" || prev.LastSeen > row[2] || (prev.LastSeen == row[2] && prev.Activity != "web attack") {
				continue
			}
		}
		if !activityLabel.MatchString(obs.Activity) {
			return nil, time.Time{}
		}
		idx[a] = obs
	}
	if latest.IsZero() {
		return nil, time.Time{}
	}
	return idx, latest
}

func saveFeed(path string, data []byte) {
	if path == "" || os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".feed-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if f.Close() == nil && err == nil {
		_ = os.Rename(f.Name(), path)
	}
}

func (f *activityFeed) lookup(ctx context.Context, client *http.Client, addr netip.Addr, dir string) ActivityResult {
	result := ActivityResult{Source: f.name, URL: f.url, Status: "unavailable"}
	if f.file == "netapi.csv" {
		result.URL = "https://netapi.com/compromised-ips/"
	}
	// A cancelled batch item must not wait for another item's network timeout.
	f.once.Do(func() { f.gate = make(chan struct{}, 1) })
	select {
	case f.gate <- struct{}{}:
		defer func() { <-f.gate }()
	case <-ctx.Done():
		result.Error = "cancelled"
		return result
	}
	if ctx.Err() != nil {
		result.Error = "cancelled"
		return result
	}
	now := time.Now()
	path := ""
	if dir != "" {
		path = filepath.Join(dir, f.file)
		if now.Sub(f.updated) >= time.Hour {
			if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() <= activityLimit && info.ModTime().After(f.updated) && !info.ModTime().After(now) {
				if data, err := os.ReadFile(path); err == nil {
					if idx, latest := parseActivity(f.file, data); idx != nil {
						f.latest = latest
						f.index, f.updated = idx, info.ModTime()
						f.failure = ""
					}
				}
			}
		}
	}
	if now.Sub(f.updated) >= time.Hour && now.After(f.retry) {
		status, data, _, err := netx.FetchBytes(ctx, client, f.url, nil, activityLimit+1)
		switch {
		case ctx.Err() != nil:
			result.Error = "cancelled"
		case err != nil:
			f.failure = "network"
		case status != http.StatusOK:
			f.failure = fmt.Sprintf("HTTP %d", status)
		case len(data) > activityLimit:
			f.failure = "too_large"
		default:
			if idx, latest := parseActivity(f.file, data); idx != nil {
				f.latest = latest
				f.index, f.updated = idx, time.Now()
				f.failure = ""
				saveFeed(path, data)
			} else {
				f.failure = "invalid_feed"
			}
		}
		if f.failure != "" && ctx.Err() == nil {
			f.retry = time.Now().Add(time.Minute)
		}
	}
	if result.Error == "" {
		result.Error = f.failure
	}
	if f.index == nil {
		return result
	}
	result.CachedAt = f.updated.UTC().Format(time.RFC3339)
	result.Status = "fresh"
	if !f.latest.IsZero() {
		if f.file == "brine.csv" {
			result.LatestEvent = f.latest.Format(time.DateOnly)
			if time.Since(f.latest) >= 7*24*time.Hour {
				result.Status = "old_events"
			}
		} else {
			result.LatestEvent = f.latest.UTC().Format(time.RFC3339)
			if time.Since(f.latest) > 48*time.Hour {
				result.Status = "old_events"
			}
		}
	}
	if time.Since(f.updated) >= time.Hour {
		result.Status = "stale"
	}
	if obs, ok := f.index[addr]; ok {
		result.Match = &obs
	}
	return result
}

func collectActivity(ctx context.Context, client *http.Client, addr netip.Addr) []ActivityResult {
	dir, err := os.UserCacheDir()
	if err == nil {
		dir = filepath.Join(dir, "sonde", "feeds")
	}
	results := make([]ActivityResult, len(activityFeeds))
	var wg sync.WaitGroup
	for i, f := range activityFeeds {
		wg.Add(1)
		go func() { defer wg.Done(); results[i] = f.lookup(ctx, client, addr, dir) }()
	}
	wg.Wait()
	return results
}

func renderActivity(w io.Writer, st Styler, results []ActivityResult, keyW, width int) {
	if len(results) == 0 {
		return
	}
	printSectionHeader(w, st, "04a", "Honeypot activity & IP lists", width)
	var rows []kvPair
	hits, available := 0, 0
	for _, r := range results {
		value := st.Dim("No match")
		if r.Status == "unavailable" {
			value = st.Dim("Unavailable")
		} else {
			if r.Status == "fresh" {
				available++
			}
			if m := r.Match; m != nil {
				label := m.Activity
				if label == "" {
					label = "Listed"
				}
				value = st.Yellow(label)
				if m.LastSeen != "" {
					seen := m.LastSeen
					if t, err := time.Parse(time.RFC3339, seen); err == nil {
						seen = t.UTC().Format("2006-01-02 15:04 UTC")
						if age := time.Since(t); age >= 0 {
							seen += fmt.Sprintf(" (%dh %02dm ago)", int(age.Hours()), int(age.Minutes())%60)
						}
					}
					value += "  ·  " + seen
				}
				if m.Sensors > 0 {
					value += fmt.Sprintf("  ·  sensors: %d", m.Sensors)
				}
				if r.Status == "fresh" {
					hits++
				}
			}
			if r.Status == "old_events" {
				value = st.Yellow("Old data, last feed event") + " (" + r.LatestEvent + ")  ·  " + value
			}
			if r.Status == "stale" {
				value = st.Yellow("Stale cache") + " (" + r.CachedAt + ")  ·  " + value
			}
		}
		if r.Error != "" {
			reason := r.Error
			switch reason {
			case "network":
				reason = "network error"
			case "cancelled":
				reason = "request cancelled"
			case "invalid_feed":
				reason = "invalid or empty feed"
			case "too_large":
				reason = "size limit exceeded"
			}
			value += "  ·  " + st.Dim(reason)
		}
		rows = append(rows, kvPair{r.Source, value})
	}
	summary := fmt.Sprintf("Fresh sources: %d/%d  ·  Fresh matches: %d  ·  No effect on risk score", available, len(results), hits)
	rows = append(rows, kvPair{"Summary", st.Dim(summary)})
	if results[0].Source == "NetAPI" && results[0].Match != nil {
		rows = append(rows, kvPair{"NetAPI (CC BY 4.0)", st.Dim(results[0].URL)})
	}
	printKV(w, st, rows, keyW, width)
}
