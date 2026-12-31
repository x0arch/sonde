package modules

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWholeFileHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt([]byte("x"), 64<<20)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, e := InspectLocalFileContext(ctx, path); !errors.Is(e, context.Canceled) || r.SHA256 != "" {
		t.Fatal("cancelled scan returned digest")
	}
	r, err := InspectLocalFileForensics(path)
	if err != nil {
		t.Fatal(err)
	}
	// Reference digests from coreutils, 64 MiB of zeros followed by a single x.
	if r.MD5 != "c7b2b3fdb637303b2074c35ab1a3682a" || r.SHA1 != "4b9b4c8208c80d55c2ac64c85114474f04fff790" || r.SHA256 != "15f2858f9e022a4134f1cc04217049bc383b0feac1d9f0e3f9279e9b645c5b11" || !slices.Contains(r.Pivots, "ioc:"+r.SHA256) || r.StringSampleBytes != 4<<20 {
		t.Fatal("wrong whole-file digest, sample size or pivot")
	}
}

func TestHashSources(t *testing.T) {
	digest := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	for _, tc := range []struct{ name, key, circl, driver, mb, tf, verdict string }{
		{"offline", "", "network_error", "network_error", "key_required", "key_required", "UNKNOWN"},
		{"untrusted", "", "match", "no_match", "key_required", "key_required", "INFO"},
		{"driver", "", "no_match", "match", "key_required", "key_required", "CRITICAL"},
		{"threatfox", "mock", "match", "no_match", "no_match", "match", "CRITICAL"},
		{"bazaar", "mock", "no_match", "no_match", "match", "no_match", "CRITICAL"},
		{"none", "mock", "no_match", "no_match", "no_match", "no_match", "INFO"},
		{"broken", "mock", "invalid_response", "invalid_response", "HTTP 401", "invalid_response", "UNKNOWN"},
		{"redirect", "mock", "no_match", "no_match", "HTTP 307", "no_match", "INFO"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("XDG_CACHE_HOME", dir)
			t.Setenv("HOME", dir)
			t.Setenv("LocalAppData", dir)
			var requests atomic.Int32
			client := &http.Client{Transport: activityTransport(func(r *http.Request) (*http.Response, error) {
				requests.Add(1)
				if tc.name == "offline" {
					return nil, io.ErrUnexpectedEOF
				}
				code, body := 200, ""
				headers := http.Header{}
				auth := r.Header.Get("Auth-Key")
				switch r.URL.Host {
				case "hashlookup.circl.lu":
					if auth != "" {
						t.Error("unexpected CIRCL auth")
					}
					if tc.circl == "match" {
						body = `{"SHA-256":"` + digest + `","FileName":"test"}`
					} else if tc.circl == "no_match" {
						code = 404
						body = `{"message":"Non existing SHA-256","query":"` + digest + `"}`
					} else {
						body = `{"error":"malformed"}`
					}
				case "raw.githubusercontent.com":
					if auth != "" || strings.Contains(r.URL.String(), digest) || r.Method != "GET" {
						t.Error("unexpected list request")
					}
					body = other
					if tc.driver == "match" {
						body = digest
					} else if tc.driver == "invalid_response" {
						body = "<html>"
					}
				case "mb-api.abuse.ch":
					if auth != "mock" {
						t.Error("missing mock key")
					}
					switch tc.mb {
					case "match":
						body = `{"query_status":"ok","data":[{"sha256_hash":"` + digest + `","signature":"example"}]}`
					case "HTTP 401":
						code = 401
					case "HTTP 307":
						code = 307
						headers.Set("Location", "https://example.org/redir")
					default:
						body = `{"query_status":"hash_not_found"}`
					}
				case "threatfox-api.abuse.ch":
					if auth != "mock" {
						t.Error("missing mock key")
					}
					switch tc.tf {
					case "match":
						body = `{"query_status":"ok","data":[{"ioc":"example.invalid"}]}`
					case "invalid_response":
						body = `{"query_status":"ok","data":[]}`
					default:
						body = `{"query_status":"no_result","data":"No results"}`
					}
				default:
					t.Error("unexpected outbound request")
					return nil, io.ErrUnexpectedEOF
				}
				return &http.Response{StatusCode: code, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			rep := IOCReport{Verdict: "INFO"}
			checkHash(context.Background(), client, "sha256", digest, tc.key, &rep, func(string, string) {})
			s := rep.HashSources
			if s["CIRCL"] != tc.circl || s["LOLDrivers"] != tc.driver || s["MalwareBazaar"] != tc.mb || s["ThreatFox"] != tc.tf || rep.Verdict != tc.verdict || rep.Headline == "" {
				t.Fatal(s, rep.Verdict, rep.Headline)
			}
			if raw, err := json.Marshal(rep); err != nil || strings.Contains(string(raw), "mock") {
				t.Fatal("invalid or sensitive report")
			}
			expected := int32(2)
			if tc.key != "" {
				expected = 4
			}
			if tc.name == "driver" && driverHashStatus(context.Background(), client, "sha256", digest) != "match" {
				t.Fatal("cache missed")
			}
			if requests.Load() != expected {
				t.Fatal(requests.Load())
			}
		})
	}
}
