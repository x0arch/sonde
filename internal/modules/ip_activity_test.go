package modules

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func activityRows(file string, data []byte) activityIndex {
	idx, _ := parseActivity(file, data)
	return idx
}

type activityTransport func(*http.Request) (*http.Response, error)

func (fn activityTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestActivityCache(t *testing.T) {
	dir := t.TempDir()
	addr := netip.MustParseAddr("192.0.2.1")
	url := "https://example.org/feed"
	feed := func() *activityFeed { return &activityFeed{url: url, file: "blocklist.txt"} }
	calls := 0
	data := "192.0.2.1\n"
	client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != url || r.Method != "GET" || r.Body != nil {
			t.Fatal("unexpected request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	for i := 0; i < 2; i++ {
		r := feed().lookup(context.Background(), client, addr, dir)
		if r.Status != "fresh" || r.Match == nil || calls != 1 {
			t.Fatal(r, calls)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	path := filepath.Join(dir, "blocklist.txt")
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	data = "<html>bad response</html>"
	r := feed().lookup(context.Background(), client, addr, dir)
	if r.Status != "stale" || r.Match == nil || calls != 2 {
		t.Fatal(r, calls)
	}
	data = "192.0.2.2\n"
	r = feed().lookup(context.Background(), client, addr, dir)
	if r.Status != "fresh" || r.Match != nil || calls != 3 {
		t.Fatal(r, calls)
	}
}

func TestActivityReport(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	n := activityRows("netapi.csv", []byte("ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors\n192.0.2.1,,2026-12-30T09:00:00Z,B,ssh-bruteforce,,,1,\"a,b\",3\n"))[a]
	j := activityRows("brine.csv", []byte("ipv4, activity, date\n192.0.2.1, port scan, 2026-12-31\n192.0.2.1, web attack, 2026-12-30\n192.0.2.1, web attack, 2026-12-29\n"))[a]
	if n.Sensors != 3 || j.LastSeen != "2026-12-30" {
		t.Fatal(n, j)
	}
	target := ResolvedTarget{IP: a.String()}
	raw := &RawIntelBundle{StartedAt: time.Now()}
	before := BuildIPReport(target, raw, nil)
	raw.Activity = []ActivityResult{{Source: "NetAPI", Status: "fresh", Match: &n}, {Source: "James Brine", Status: "fresh", Match: &j}}
	after := BuildIPReport(target, raw, nil)
	var buf bytes.Buffer
	RenderIPReport(&buf, after, true, 10)
	if before.Verdict.RiskScore != after.Verdict.RiskScore || !strings.Contains(buf.String(), "ssh-bruteforce") || !strings.Contains(buf.String(), "web attack") {
		t.Fatal("activity report or score")
	}
}

func TestActivityMalformedCSV(t *testing.T) {
	for _, input := range []string{
		"\"ipv4,activity,date\"\n192.0.2.1\n",
		"ipv4,activity,date\n192.0.2.1,web attack,2026-01-02\n192.0.2.2,bad\n",
		"ipv4,activity,date\n192.0.2.1,web attack,2026-02-31\n",
		"ipv4,activity,date\n192.0.2.1,\x1b[2J exploit attempt,2026-01-01\n",
	} {
		if len(activityRows("brine.csv", []byte(input))) != 0 {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestActivityCancelledRefresh(t *testing.T) {
	f := &activityFeed{url: "https://example.org/feed", file: "blocklist.txt"}
	a := netip.MustParseAddr("192.0.2.1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
		if r.Context().Err() != nil {
			t.Error("request started after cancellation")
		}
		if ctx.Err() == nil {
			cancel()
			return nil, context.Canceled
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(a.String()))}, nil
	})}
	f.lookup(ctx, client, a, "")
	if r := f.lookup(context.Background(), client, a, ""); r.Match == nil {
		t.Fatal("cancelled request suppressed next refresh")
	}
}

func TestActivityFailures(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		code         int
		data, reason string
	}{
		{503, "192.0.2.1", "HTTP 503"}, {429, "", "HTTP 429"}, {200, "", "invalid_feed"}, {200, "<html>", "invalid_feed"}, {0, "", "network"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			f := &activityFeed{url: "https://example.org/feed", file: "blocklist.txt"}
			calls := 0
			client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if tc.code == 0 {
					return nil, io.ErrUnexpectedEOF
				}
				return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.data))}, nil
			})}
			for i := 0; i < 2; i++ {
				r := f.lookup(context.Background(), client, a, "")
				if r.Status != "unavailable" || r.Match != nil || r.Error != tc.reason || calls != 1 {
					t.Fatal(r, calls)
				}
			}
		})
	}
}

func TestActivityConcurrent(t *testing.T) {
	f := &activityFeed{url: "https://example.org/feed", file: "blocklist.txt"}
	a := netip.MustParseAddr("192.0.2.1")
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(a.String()))}, nil
	})}
	results := make(chan ActivityResult, 16)
	for i := 0; i < cap(results); i++ {
		go func() { results <- f.lookup(context.Background(), client, a, "") }()
	}
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan ActivityResult, 1)
	go func() { done <- f.lookup(ctx, client, a, "") }()
	select {
	case r := <-done:
		if r.Error != "cancelled" {
			t.Error(r)
		}
	case <-time.After(2 * time.Second):
		t.Error("cancelled lookup blocked")
	}
	close(release)
	for i := 0; i < cap(results); i++ {
		if r := <-results; r.Match == nil || r.Status != "fresh" {
			t.Fatal(r)
		}
	}
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}

func TestActivityInput(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	idx := activityRows("blocklist.txt", []byte("# comment\r\n192.0.2.1\r\n192.0.2.1\n2001:db8::1\n"))
	if _, ok := idx[a]; !ok || len(idx) != 1 {
		t.Fatal(idx)
	}
	if len(activityRows("serpro.txt", make([]byte, activityLimit+1))) != 0 {
		t.Fatal("oversized feed")
	}
	const header = "ipv4,activity,date\n"
	const web = "192.0.2.1,web attack,2026-01-01\n"
	const specific = "192.0.2.1,port scan; CVE-2026-1234 exploit attempt,2026-01-01\n"
	for _, rows := range []string{web + specific, specific + web} {
		if activityRows("brine.csv", []byte(header+rows))[a].Activity != "CVE-2026-1234 exploit attempt" {
			t.Error("lost specific label")
		}
	}
}

func TestActivityOfflineReport(t *testing.T) {
	// Only the four list URLs can succeed. No request leaves this process.
	dir := t.TempDir()
	t.Setenv("ABUSEIPDB_API_KEY", "")
	t.Setenv("XDG_CACHE_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("LocalAppData", dir)
	original := activityFeeds
	defer func() { activityFeeds = original }()
	target := ResolvedTarget{IP: "192.0.2.1", Version: "IPv4"}
	for _, online := range []bool{false, true} {
		activityFeeds = nil
		replies := map[string]string{}
		for _, f := range original {
			activityFeeds = append(activityFeeds, &activityFeed{name: f.name, file: f.file, url: f.url})
			switch f.file {
			case "netapi.csv":
				replies[f.url] = "ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors\n192.0.2.1,," + time.Now().UTC().Format(time.RFC3339) + ",B,ssh-bruteforce,,,1,org,3\n"
			case "brine.csv":
				replies[f.url] = "ipv4,activity,date\n192.0.2.1,web attack," + time.Now().UTC().Format(time.DateOnly) + "\n"
			default:
				replies[f.url] = "192.0.2.1\n"
			}
		}
		var calls atomic.Int32
		client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
			if body, ok := replies[r.URL.String()]; ok {
				calls.Add(1)
				if r.Method != "GET" || r.Body != nil || strings.Contains(r.URL.String(), target.IP) {
					t.Error("unexpected feed request")
				}
				if online {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
				}
			}
			return nil, io.ErrUnexpectedEOF
		})}
		raw := CollectAllIntel(context.Background(), target, client, nil, NewFeedCache(), time.Second, true, 443)
		rep := BuildIPReport(target, raw, nil)
		want := 0
		if online {
			want = 4
		}
		if calls.Load() != 4 || rep.SourcesStat.OK != want || rep.SourcesStat.Queried != len(rep.SourcesStat.Failed)+want {
			t.Errorf("online=%v calls=%d succeeded=%d/%d want %d", online, calls.Load(), rep.SourcesStat.OK, rep.SourcesStat.Queried, want)
		}
		if rep.Verdict.TrustGrade != "N/A" || !rep.Verdict.RiskUnavailable {
			t.Errorf("offline trust grade %q", rep.Verdict.TrustGrade)
		}
		var out bytes.Buffer
		RenderIPReport(&out, rep, true, 10)
		if strings.Contains(out.String(), "Clean (") || strings.Contains(out.String(), "Чисто (") {
			t.Error("unavailable source reported clean")
		}
		payload, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Reputation struct {
				Feeds struct {
					Activity []ActivityResult `json:"activity"`
				} `json:"threat_feeds"`
			} `json:"reputation_and_threats"`
		}
		if err = json.Unmarshal(payload, &doc); err != nil || len(doc.Reputation.Feeds.Activity) != 4 {
			t.Fatal("missing activity in JSON", err)
		}
		for _, r := range doc.Reputation.Feeds.Activity {
			if online != (r.Match != nil) || online != (r.Status == "fresh") {
				t.Error(r.Source, r.Status)
			}
		}
	}
}

func TestActivityValidEmptyFilter(t *testing.T) {
	f := &activityFeed{url: "https://example.org/feed", file: "brine.csv"}
	a := netip.MustParseAddr("192.0.2.1")
	f.index = activityIndex{a: {Activity: "web attack"}}
	f.updated = time.Now().Add(-2 * time.Hour)
	data := "ipv4,activity,date\n192.0.2.1,port scan," + time.Now().UTC().Format(time.DateOnly) + "\n"
	client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	r := f.lookup(context.Background(), client, a, "")
	if r.Status != "fresh" || r.Match != nil {
		t.Errorf("obsolete match retained, status=%s", r.Status)
	}
}

func TestActivityPartialReport(t *testing.T) {
	raw := &RawIntelBundle{StartedAt: time.Now(), Queried: 4, Errors: map[string]string{"Feodo": "offline"}, IPsumLoaded: true, DropLoaded: true, CINSLoaded: true}
	target := ResolvedTarget{IP: "192.0.2.1"}
	before := BuildIPReport(target, raw, nil)
	raw.Activity = []ActivityResult{
		{Source: "NetAPI", Status: "stale", Match: &ActivityObservation{Activity: "web attack"}},
		{Source: "James Brine", Status: "fresh", Match: &ActivityObservation{Activity: "web attack"}},
		{Source: "SERPRO", Status: "unavailable"},
		{Source: "Blocklist.de", Status: "fresh"},
	}
	rep := BuildIPReport(target, raw, nil)
	if rep.SourcesStat.Queried != 8 || rep.SourcesStat.OK != 5 || strings.Join(rep.SourcesStat.Failed, ",") != "Feodo,NetAPI,SERPRO" {
		t.Fatal(rep.SourcesStat)
	}
	if rep.Verdict.RiskUnavailable || rep.Verdict.RiskScore != before.Verdict.RiskScore || rep.Verdict.TrustGrade != before.Verdict.TrustGrade {
		t.Fatal("activity changed risk")
	}
	var buf bytes.Buffer
	RenderIPReport(&buf, rep, true, 10)
	for _, want := range []string{"Unavailable: Feodo", "Fresh matches: 1", "Stale cache"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestActivityRejectPartialCSV(t *testing.T) {
	for file, data := range map[string]string{
		"netapi.csv": "ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors\n192.0.2.1,,2026-12-30T09:00:00Z,B,ssh-bruteforce,,,1,org,3\n192.0.2.2,,bad-date,B,ssh-bruteforce,,,1,org,1\n",
		"brine.csv":  "ipv4,activity,date\n192.0.2.1,web attack,2026-12-30\ninvalid,web attack,2026-12-31\n",
	} {
		if activityRows(file, []byte(data)) != nil {
			t.Errorf("%s would replace good cache with partial data", file)
		}
	}
}

func TestActivityOldEventsSurviveCacheReload(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	dir := t.TempDir()
	const old = "2001-02-03T04:05:06Z"
	const data = "ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors\n192.0.2.1,," + old + ",B,ssh-bruteforce,,,1,org,3\n"
	calls := 0
	client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	for i := 0; i < 2; i++ {
		f := &activityFeed{name: "NetAPI", file: "netapi.csv", url: "https://example.org/list"}
		r := f.lookup(context.Background(), client, addr, dir)
		if r.Status != "old_events" || r.LatestEvent != old || r.CachedAt == "" || r.Match == nil || calls != 1 {
			t.Fatal(r, calls)
		}
		var buf bytes.Buffer
		renderActivity(&buf, Styler{NoColor: true}, []ActivityResult{r}, 25, 140)
		if !strings.Contains(buf.String(), "0/1") || !strings.Contains(buf.String(), old) {
			t.Fatal("old data counted as fresh or date missing")
		}
	}
}

func TestActivityDateBeforeFiltering(t *testing.T) {
	data := "ipv4,activity,date\n192.0.2.1,port scan,2026-01-30\n192.0.2.2,web attack,2026-01-02\n"
	idx, latest := parseActivity("brine.csv", []byte(data))
	if len(idx) != 1 || latest.Format(time.DateOnly) != "2026-01-30" {
		t.Fatal(len(idx), latest)
	}
}

func TestFeedDates(t *testing.T) {
	fc := NewFeedCache()
	addr := netip.MustParseAddr("192.0.2.1")
	client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
		var data string
		switch r.URL.Host {
		case "raw.githubusercontent.com":
			data = "# Last update: Thu, 31 Dec 2026 03:00:04 +0100\n192.0.2.2 1\n"
		case "www.spamhaus.org":
			data = "; Last-Modified: Sun, 27 Dec 2026 13:18:09 GMT\n192.0.2.0/24 ; test\n"
		case "feodotracker.abuse.ch":
			data = `[{"ip_address":"192.0.2.2","last_online":"2026-03-12"},{"ip_address":"192.0.2.1","last_online":"2026-03-01"},{"ip_address":"192.0.2.3","last_online":"unknown"}]`
		default:
			t.Fatalf("unexpected URL %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	ctx := context.Background()
	fc.CheckIPsum(ctx, client, addr.String())
	fc.CheckSpamhausDROP(ctx, client, addr)
	fc.CheckFeodo(ctx, client, addr.String())
	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)
	dates := fc.dates(now)
	if len(dates) != 3 || dates[0].LastUpdate != "2026-12-31T02:00:04Z" || dates[0].Old || dates[1].Old || !dates[2].Old || dates[2].LastEvent != "2026-03-12" {
		t.Fatal(dates)
	}
	for _, d := range fc.dates(now.Add(8 * 24 * time.Hour)) {
		if !d.Old {
			t.Fatal(d)
		}
	}
	raw := &RawIntelBundle{StartedAt: now, IPsumLoaded: true, FeodoLoaded: true, DropLoaded: true, CINSLoaded: true}
	target := ResolvedTarget{IP: addr.String()}
	before := BuildIPReport(target, raw, nil)
	raw.FeedDates = dates
	rep := BuildIPReport(target, raw, nil)
	var buf bytes.Buffer
	RenderIPReport(&buf, rep, true, 10)
	if rep.Verdict.RiskScore != before.Verdict.RiskScore || !strings.Contains(buf.String(), "2026-03-12") {
		t.Fatal("missing warning or risk changed")
	}
}
