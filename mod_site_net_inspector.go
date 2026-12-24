package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TracedFetchResult holds an HTTP request result with per-phase telemetry (similar to DevTools Network -> Timing).
type TracedFetchResult struct {
	Resp   *http.Response
	Body   []byte
	Timing NetTimingBreakdown
	Err    error
}

// DoTracedGET performs a GET request measuring TCP/Tunnel, TLS, TTFB, and Content Download phases.
// Does not override Accept-Encoding manually so Go net/http negotiates and transparently decompresses gzip.
func DoTracedGET(ctx context.Context, client *http.Client, targetURL string, maxBodyBytes int64) TracedFetchResult {
	var res TracedFetchResult
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		res.Err = err
		return res
	}
	applyDefaultHeaders(req)

	var (
		tStart     = time.Now()
		dialStart  time.Time
		dialDone   time.Time
		tlsStart   time.Time
		tlsDone    time.Time
		wroteReq   time.Time
		firstByte  time.Time
		reusedConn bool
		mu         sync.Mutex
	)

	trace := &httptrace.ClientTrace{
		GetConn: func(hostPort string) {
			mu.Lock()
			if dialStart.IsZero() {
				dialStart = time.Now()
			}
			mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			reusedConn = info.Reused
			if dialDone.IsZero() {
				dialDone = time.Now()
			}
			mu.Unlock()
		},
		TLSHandshakeStart: func() {
			mu.Lock()
			tlsStart = time.Now()
			mu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			mu.Lock()
			tlsDone = time.Now()
			mu.Unlock()
		},
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			mu.Lock()
			wroteReq = time.Now()
			mu.Unlock()
		},
		GotFirstResponseByte: func() {
			mu.Lock()
			firstByte = time.Now()
			mu.Unlock()
		},
	}

	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))
	resp, err := client.Do(req)
	if err != nil {
		res.Err = err
		return res
	}
	res.Resp = resp

	tDLStart := time.Now()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	_ = resp.Body.Close()
	tEnd := time.Now()
	res.Body = body

	mu.Lock()
	defer mu.Unlock()

	var tcpDur, tlsDur, ttfbDur time.Duration
	if !reusedConn {
		if !tlsStart.IsZero() && !tlsDone.IsZero() && tlsDone.After(tlsStart) {
			tlsDur = tlsDone.Sub(tlsStart)
		}
		if !dialStart.IsZero() {
			if !tlsStart.IsZero() && tlsStart.After(dialStart) {
				tcpDur = tlsStart.Sub(dialStart)
			} else if !dialDone.IsZero() && dialDone.After(dialStart) {
				tcpDur = dialDone.Sub(dialStart)
				if tcpDur > tlsDur {
					tcpDur -= tlsDur
				}
			}
		}
	}

	if !wroteReq.IsZero() && !firstByte.IsZero() && firstByte.After(wroteReq) {
		ttfbDur = firstByte.Sub(wroteReq)
	} else if !firstByte.IsZero() && firstByte.After(tStart) {
		rem := firstByte.Sub(tStart) - tcpDur - tlsDur
		if rem > 0 {
			ttfbDur = rem
		}
	}
	dlDur := tEnd.Sub(tDLStart)
	totalDur := tEnd.Sub(tStart)

	sizeBytes := len(body)
	if clStr := strings.TrimSpace(resp.Header.Get("Content-Length")); clStr != "" {
		if cl, err := strconv.Atoi(clStr); err == nil && cl > sizeBytes {
			sizeBytes = cl
		}
	}

	enc := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
	if enc == "" && resp.Uncompressed {
		enc = "gzip"
	}

	res.Timing = NetTimingBreakdown{
		ReusedConn:      reusedConn,
		ConnectMS:       roundMS(tcpDur),
		TLSMS:           roundMS(tlsDur),
		TTFBMS:          roundMS(ttfbDur),
		DownloadMS:      roundMS(dlDur),
		TotalMS:         roundMS(totalDur),
		ContentEncoding: enc,
		TransferBytes:   sizeBytes,
	}
	return res
}

// ---------------------------------------------------------------------------
// Page subresource collection (Network Waterfall) and client-side code analysis (JS Reverse Engineering)
// ---------------------------------------------------------------------------

type rawWaterfallTarget struct {
	URL          string
	ResourceType string // doc | script | style | manifest | font | iframe | media
	Initiator    string
	IsFirstParty bool
}

func shortenResourceLabel(u *url.URL, selfHost string) (host, shortPath string) {
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	p := u.Path
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + truncateStr(u.RawQuery, 24)
	}
	if host == selfHost {
		return host, truncateEllipsis(p, 38)
	}
	// For external resources show host + filename tail
	base := path.Base(u.Path)
	if base == "" || base == "." || base == "/" {
		return host, truncateEllipsis(host+p, 38)
	}
	return host, truncateEllipsis(host+"/…/"+base, 38)
}

func detectCacheHitHeader(h http.Header) bool {
	for _, k := range []string{"Cf-Cache-Status", "X-Cache", "X-Cache-Status", "X-Proxy-Cache"} {
		v := strings.ToUpper(h.Get(k))
		if strings.Contains(v, "HIT") {
			return true
		}
	}
	if age, err := strconv.Atoi(strings.TrimSpace(h.Get("Age"))); err == nil && age > 0 {
		return true
	}
	return false
}

// BuildNetworkInspectorAndJSReverse inspects all page network resources (like browser DevTools Network tab),
// downloads local JS modules, checks for leaked Source Maps (.js.map), and reconstructs the client API protocol.
func BuildNetworkInspectorAndJSReverse(
	ctx context.Context,
	proxy *ProxyConfig,
	timeout time.Duration,
	finalDocURL string,
	docResp *http.Response,
	docBody []byte,
	docTiming NetTimingBreakdown,
	subresources []rawWaterfallTarget,
	inlineJSBlob string,
	forms []string,
	onProgress func(done, total int),
) (netRep NetworkInspectorReport, extractedJSRoutes []string, jsModulesScanned int) {
	netRep = NetworkInspectorReport{
		DocTiming:         docTiming,
		BytesByType:       map[string]int{"doc": 0, "script": 0, "style": 0, "media": 0, "other": 0},
		Waterfall:         []WaterfallEntry{},
		APICalls:          []ReconstructedAPICall{},
		CustomHeaders:     []string{},
		AuthMechanisms:    []string{},
		ClientStorageKeys: []string{},
		RealtimeProtocols: []string{},
		GraphQLOperations: []string{},
		SourceMaps:        []SourceMapFinding{},
	}

	docU, err := url.Parse(finalDocURL)
	if err != nil {
		return netRep, nil, 0
	}
	selfHost := strings.TrimSuffix(strings.ToLower(docU.Hostname()), ".")

	// Entry #1 in Network Waterfall — main HTML document
	docCT := "text/html"
	docProto := "HTTP/1.1"
	docStatus := 200
	docCached := false
	if docResp != nil {
		if rawCT := strings.TrimSpace(strings.Split(docResp.Header.Get("Content-Type"), ";")[0]); rawCT != "" {
			docCT = rawCT
		}
		docProto = strings.ToLower(docResp.Proto)
		docStatus = docResp.StatusCode
		docCached = detectCacheHitHeader(docResp.Header)
	}
	docHost, docShort := shortenResourceLabel(docU, selfHost)
	docSize := docTiming.TransferBytes
	if docSize <= 0 {
		docSize = len(docBody)
	}
	firstEntry := WaterfallEntry{
		Index:         1,
		ResourceType:  "doc",
		Method:        "GET",
		URL:           finalDocURL,
		Host:          docHost,
		ShortPath:     docShort,
		StatusCode:    docStatus,
		Protocol:      docProto,
		MimeType:      docCT,
		Encoding:      docTiming.ContentEncoding,
		SizeBytes:     docSize,
		StartOffsetMS: 0,
		DurationMS:    docTiming.TotalMS,
		TTFBMS:        docTiming.TTFBMS,
		Cached:        docCached,
		Initiator:     "navigation",
	}

	// Download only local JS modules (up to 10) to analyze API calls, storage, and Source Maps.
	var targets []rawWaterfallTarget
	seenU := map[string]bool{finalDocURL: true}
	for _, sr := range subresources {
		if !sr.IsFirstParty || sr.ResourceType != "script" || seenU[sr.URL] {
			continue
		}
		seenU[sr.URL] = true
		targets = append(targets, sr)
		if len(targets) >= 10 {
			break
		}
	}

	subTimeout := timeout
	if subTimeout > 5*time.Second {
		subTimeout = 5 * time.Second
	}
	client := NewHTTPClient(proxy, subTimeout, true, true)
	defer client.CloseIdleConnections()

	cascadeOrigin := time.Now()
	docOffsetBase := docTiming.TotalMS

	subEntries := make([]*WaterfallEntry, len(targets))
	type jsBundleCode struct {
		Name      string
		ScriptURL string
		Code      string
		HeaderMap string
	}
	var (
		jsMu       sync.Mutex
		jsPayloads []jsBundleCode
		doneCount  int32
		wg         sync.WaitGroup
		sem        = make(chan struct{}, 6)
	)

	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t rawWaterfallTarget) {
			defer wg.Done()
			sem <- struct{}{}
			startOff := docOffsetBase + roundMS(time.Since(cascadeOrigin))
			defer func() {
				<-sem
				d := int(atomic.AddInt32(&doneCount, 1))
				if onProgress != nil {
					onProgress(d, len(targets))
				}
			}()

			// For 1st-party JS read up to 300 KB (for API reverse engineering and SourceMap checks);
			// for third-party resources and media read up to 32 KB (saving traffic while capturing headers/timings).
			readLimit := int64(32_768)
			if t.ResourceType == "script" && t.IsFirstParty && !isVendorScriptURL(t.URL) {
				readLimit = 300_000
			}

			tr := DoTracedGET(ctx, client, t.URL, readLimit)
			uParsed, _ := url.Parse(t.URL)
			hName, sPath := selfHost, t.URL
			if uParsed != nil {
				hName, sPath = shortenResourceLabel(uParsed, selfHost)
			}

			if tr.Err != nil || tr.Resp == nil {
				subEntries[idx] = &WaterfallEntry{
					Index:         idx + 2,
					ResourceType:  t.ResourceType,
					Method:        "GET",
					URL:           t.URL,
					Host:          hName,
					ShortPath:     sPath,
					StatusCode:    0,
					Protocol:      "—",
					MimeType:      "connection error",
					StartOffsetMS: startOff,
					DurationMS:    0,
					Initiator:     t.Initiator,
				}
				return
			}

			ct := strings.TrimSpace(strings.Split(tr.Resp.Header.Get("Content-Type"), ";")[0])
			subEntries[idx] = &WaterfallEntry{
				Index:         idx + 2,
				ResourceType:  t.ResourceType,
				Method:        "GET",
				URL:           t.URL,
				Host:          hName,
				ShortPath:     sPath,
				StatusCode:    tr.Resp.StatusCode,
				Protocol:      strings.ToLower(tr.Resp.Proto),
				MimeType:      orDash(ct),
				Encoding:      tr.Timing.ContentEncoding,
				SizeBytes:     tr.Timing.TransferBytes,
				StartOffsetMS: startOff,
				DurationMS:    tr.Timing.TotalMS,
				TTFBMS:        tr.Timing.TTFBMS,
				Cached:        detectCacheHitHeader(tr.Resp.Header),
				Initiator:     t.Initiator,
			}

			if t.ResourceType == "script" && t.IsFirstParty && tr.Resp.StatusCode == 200 && len(tr.Body) > 0 && !isVendorScriptURL(t.URL) {
				modName := "script.js"
				if uParsed != nil && path.Base(uParsed.Path) != "" && path.Base(uParsed.Path) != "/" {
					modName = path.Base(uParsed.Path)
				}
				hdrMap := tr.Resp.Header.Get("SourceMap")
				if hdrMap == "" {
					hdrMap = tr.Resp.Header.Get("X-SourceMap")
				}
				jsMu.Lock()
				jsPayloads = append(jsPayloads, jsBundleCode{
					Name:      modName,
					ScriptURL: t.URL,
					Code:      string(tr.Body),
					HeaderMap: strings.TrimSpace(hdrMap),
				})
				jsMu.Unlock()
			}
		}(i, tgt)
	}
	wg.Wait()

	// Assemble full Waterfall list and size breakdown by type
	netRep.Waterfall = append(netRep.Waterfall, firstEntry)
	maxEndMS := firstEntry.DurationMS
	addTypeBytes := func(rt string, sz int) {
		netRep.TotalBytes += sz
		switch rt {
		case "doc":
			netRep.BytesByType["doc"] += sz
		case "script":
			netRep.BytesByType["script"] += sz
		case "style":
			netRep.BytesByType["style"] += sz
		case "media":
			netRep.BytesByType["media"] += sz
		default:
			netRep.BytesByType["other"] += sz
		}
	}
	addTypeBytes("doc", firstEntry.SizeBytes)

	for _, se := range subEntries {
		if se == nil {
			continue
		}
		se.Index = len(netRep.Waterfall) + 1
		netRep.Waterfall = append(netRep.Waterfall, *se)
		addTypeBytes(se.ResourceType, se.SizeBytes)
		if end := se.StartOffsetMS + se.DurationMS; end > maxEndMS {
			maxEndMS = end
		}
	}
	netRep.TotalRequests = len(netRep.Waterfall)
	netRep.CascadeDurationMS = roundMS(time.Duration(maxEndMS * float64(time.Millisecond)))
	if netRep.CascadeDurationMS < docTiming.TotalMS {
		netRep.CascadeDurationMS = docTiming.TotalMS
	}

	// -----------------------------------------------------------------------
	// Reverse-engineer client networking layer (JS modules + inline scripts + Source Maps)
	// -----------------------------------------------------------------------
	jsModulesScanned = len(jsPayloads)
	routeSet := map[string]bool{}

	type codeSource struct {
		Module    string
		ScriptURL string
		Code      string
		HeaderMap string
	}
	var allSources []codeSource
	if strings.TrimSpace(inlineJSBlob) != "" {
		allSources = append(allSources, codeSource{
			Module: "inline-dom",
			Code:   inlineJSBlob,
		})
	}
	for _, jp := range jsPayloads {
		allSources = append(allSources, codeSource{
			Module:    jp.Name,
			ScriptURL: jp.ScriptURL,
			Code:      jp.Code,
			HeaderMap: jp.HeaderMap,
		})
	}

	seenCalls := map[string]bool{}
	seenExactEndpoint := map[string]bool{}
	headerSet := map[string]bool{}
	authSet := map[string]bool{}
	storageSet := map[string]bool{}
	protoSet := map[string]bool{}
	gqlSet := map[string]bool{}

	addCall := func(transport, method, rawEndpoint, module, paramsHint string) {
		ep := normalizeEndpointForReverse(rawEndpoint, docU, selfHost)
		if ep == "" {
			return
		}
		if transport == "JS-Endpoint" && seenExactEndpoint[ep] {
			return
		}
		key := method + "|" + ep
		if seenCalls[key] {
			return
		}
		seenCalls[key] = true
		if transport != "JS-Endpoint" {
			seenExactEndpoint[ep] = true
		}
		netRep.APICalls = append(netRep.APICalls, ReconstructedAPICall{
			Transport:    transport,
			Method:       method,
			Endpoint:     truncateEllipsis(ep, 48),
			SourceModule: module,
			ParamsHint:   truncateEllipsis(paramsHint, 42),
		})
		// If it is an internal site route, also pass it to section [04] for HTTP status probing
		if strings.HasPrefix(ep, "/") {
			if cleanP := cleanExtractedJSPath(ep); cleanP != "" {
				routeSet[cleanP] = true
			}
		}
	}

	// HTML forms are also part of client network traffic
	for _, f := range forms {
		parts := strings.SplitN(f, " ", 2)
		if len(parts) == 2 {
			addCall("HTML-Form", parts[0], parts[1], "document.forms", "form submission")
		}
	}

	for _, src := range allSources {
		code := src.Code
		if len(code) > 300_000 {
			code = code[:300_000]
		}
		for _, r := range extractRoutesFromJSCode(code) {
			routeSet[r] = true
		}
		reverseEngineerJSModule(
			code,
			src.Module,
			addCall,
			headerSet,
			authSet,
			storageSet,
			protoSet,
			gqlSet,
		)

		// Check presence and accessibility of Source Map (.js.map)
		if src.ScriptURL != "" {
			if smURL := detectSourceMapURL(src.ScriptURL, code, src.HeaderMap); smURL != "" {
				smFind := verifySourceMapAccess(ctx, client, src.Module, smURL)
				netRep.SourceMaps = append(netRep.SourceMaps, smFind)
			}
		}
	}

	netRep.CustomHeaders = sortedKeys(headerSet, 12)
	netRep.AuthMechanisms = sortedKeys(authSet, 10)
	netRep.ClientStorageKeys = sortedKeys(storageSet, 14)
	netRep.RealtimeProtocols = sortedKeys(protoSet, 10)
	netRep.GraphQLOperations = sortedKeys(gqlSet, 12)

	for r := range routeSet {
		extractedJSRoutes = append(extractedJSRoutes, r)
	}
	sort.Strings(extractedJSRoutes)
	return netRep, extractedJSRoutes, jsModulesScanned
}

var (
	// 1. Fetch API: fetch("/api/...", { method: "POST", ... })
	reRevFetch = regexp.MustCompile("(?is)\\bfetch\\s*\\(\\s*[\"'`]([^\"'`\\s]{2,110})[\"'`](?:\\s*,\\s*\\{([^}]{0,320})\\})?")
	reRevMeth  = regexp.MustCompile(`(?i)\b(?:method|type)\s*:\s*["'](GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)["']`)
	// 2. Axios: axios.post("/api/...", {...})
	reRevAxios = regexp.MustCompile("(?i)\\baxios\\.(get|post|put|delete|patch)\\s*\\(\\s*[\"'`]([^\"'`\\s]{2,110})[\"'`]")
	// 3. jQuery shorthand calls: $.get("get.php?p=...", ...), $.post("login.php", ...)
	reRevJQShort = regexp.MustCompile("(?i)\\$\\.(get|post|getJSON)\\s*\\(\\s*[\"'`]([^\"'`\\s]{2,110})[\"'`]")
	// 4. jQuery / Axios config object: $.ajax({ url: "...", type: "POST", data: {...} })
	reRevAjaxObj = regexp.MustCompile("(?is)(?:\\$\\.ajax|axios)\\s*\\(\\s*\\{([^}]{4,380})\\}")
	reRevObjURL  = regexp.MustCompile("(?i)\\burl\\s*:\\s*[\"'`]([^\"'`\\s]{2,110})[\"'`]")
	reRevObjData = regexp.MustCompile(`(?is)\b(?:data|body|params)\s*:\s*\{([^}]{1,140})\}`)
	// 5. XMLHttpRequest: .open("POST", "/api/...", ...)
	reRevXHR = regexp.MustCompile("(?i)\\.open\\s*\\(\\s*[\"'](GET|POST|PUT|DELETE|PATCH)[\"']\\s*,\\s*[\"'`]([^\"'`\\s]{2,110})[\"'`]")
	// 6. WebSocket / EventSource / Beacon
	reRevWS     = regexp.MustCompile("(?i)\\bnew\\s+WebSocket\\s*\\(\\s*[\"'`]([^\"'`\\s]{2,110})[\"'`]")
	reRevSSE    = regexp.MustCompile("(?i)\\bnew\\s+EventSource\\s*\\(\\s*[\"'`]([^\"'`\\s]{2,110})[\"'`]")
	reRevBeacon = regexp.MustCompile("(?i)\\bnavigator\\.sendBeacon\\s*\\(\\s*[\"'`]([^\"'`\\s]{2,110})[\"'`]")
	// 7. Server-side scripts with query templates in strings (e.g. "get.php?p=" + ...)
	reRevScriptQuery = regexp.MustCompile("[\"'`](/?[a-zA-Z0-9_\\-/]{1,48}\\.(?:php|asp|aspx|jsp)\\?[a-zA-Z0-9_=&\\-]{1,60})[\"'`]")

	// Headers, storage, tokens, GraphQL
	reRevHeaderKey  = regexp.MustCompile(`(?i)["'](Authorization|X-CSRF-Token|X-XSRF-Token|X-API-Key|X-Auth-Token|X-Requested-With|X-[A-Za-z0-9\-]{3,28})["']\s*:`)
	reRevSetHdr     = regexp.MustCompile(`(?i)\.setRequestHeader\s*\(\s*["']([A-Za-z0-9\-]{3,32})["']`)
	reRevStorage    = regexp.MustCompile(`\b(localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\s*\(\s*["']([a-zA-Z0-9._\-:]{1,36})["']`)
	reRevIndexedDB  = regexp.MustCompile(`\bindexedDB\.open\s*\(\s*["']([a-zA-Z0-9._\-:]{1,36})["']`)
	reRevGraphQLOp  = regexp.MustCompile(`\b(query|mutation|subscription)\s+([A-Z][A-Za-z0-9_]{2,36})\s*[\(\{]`)
	reRevObjKeyName = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]{1,24})\s*:`)
	reRevSourceMap  = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s*'"]+)`)
)

func extractQueryOrObjParams(rawURL, objChunk string) string {
	var params []string
	seen := map[string]bool{}

	if qIdx := strings.IndexByte(rawURL, '?'); qIdx >= 0 && qIdx+1 < len(rawURL) {
		qPart := rawURL[qIdx+1:]
		for _, pair := range strings.Split(qPart, "&") {
			k := strings.TrimSpace(strings.SplitN(pair, "=", 2)[0])
			k = strings.Trim(k, "${}")
			if k != "" && !seen[k] {
				seen[k] = true
				params = append(params, k)
			}
		}
	}
	if objChunk != "" {
		if dm := reRevObjData.FindStringSubmatch(objChunk); len(dm) > 1 {
			for _, km := range reRevObjKeyName.FindAllStringSubmatch(dm[1], 6) {
				k := km[1]
				if !seen[k] {
					seen[k] = true
					params = append(params, k)
				}
			}
		}
	}
	if len(params) == 0 {
		return "—"
	}
	if len(params) > 5 {
		params = params[:5]
	}
	return "params: " + strings.Join(params, ", ")
}

func normalizeEndpointForReverse(raw string, docU *url.URL, selfHost string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "blob:") || strings.HasPrefix(raw, "javascript:") {
		return ""
	}
	// Replace ES6 ${var} interpolations with a readable {param} placeholder
	reInterp := regexp.MustCompile(`\$\{[^}]+\}`)
	cleaned := reInterp.ReplaceAllString(raw, "{param}")

	baseOnly := strings.SplitN(cleaned, "?", 2)[0]
	if isStaticAssetPath(baseOnly) {
		return ""
	}

	if strings.HasPrefix(cleaned, "http://") || strings.HasPrefix(cleaned, "https://") || strings.HasPrefix(cleaned, "ws://") || strings.HasPrefix(cleaned, "wss://") {
		u, err := url.Parse(strings.ReplaceAll(cleaned, "{param}", "param"))
		if err != nil {
			return cleaned
		}
		if strings.EqualFold(u.Hostname(), selfHost) {
			p := u.Path
			if p == "" {
				p = "/"
			}
			if u.RawQuery != "" {
				p += "?" + u.RawQuery
			}
			return strings.ReplaceAll(p, "param", "{param}")
		}
		return cleaned
	}

	if !strings.HasPrefix(cleaned, "/") {
		if docU != nil {
			dir := path.Dir(docU.Path)
			if dir == "." || dir == "/" {
				cleaned = "/" + cleaned
			} else {
				cleaned = strings.TrimRight(dir, "/") + "/" + cleaned
			}
		} else {
			cleaned = "/" + cleaned
		}
	}
	return cleaned
}

func reverseEngineerJSModule(
	code, module string,
	addCall func(transport, method, rawEndpoint, module, paramsHint string),
	headerSet, authSet, storageSet, protoSet, gqlSet map[string]bool,
) {
	// 1. Fetch
	for _, m := range reRevFetch.FindAllStringSubmatch(code, 60) {
		u := m[1]
		opts := ""
		if len(m) > 2 {
			opts = m[2]
		}
		meth := "GET"
		if mm := reRevMeth.FindStringSubmatch(opts); len(mm) > 1 {
			meth = strings.ToUpper(mm[1])
		}
		addCall("Fetch API", meth, u, module, extractQueryOrObjParams(u, opts))
	}

	// 2. Axios
	for _, m := range reRevAxios.FindAllStringSubmatch(code, 60) {
		addCall("Axios", strings.ToUpper(m[1]), m[2], module, extractQueryOrObjParams(m[2], ""))
	}

	// 3. jQuery $.get / $.post / $.getJSON
	for _, m := range reRevJQShort.FindAllStringSubmatch(code, 60) {
		fn := strings.ToLower(m[1])
		meth := "GET"
		if fn == "post" {
			meth = "POST"
		}
		tr := "jQuery." + m[1]
		addCall(tr, meth, m[2], module, extractQueryOrObjParams(m[2], ""))
	}

	// 4. $.ajax({...}) / axios({...})
	for _, m := range reRevAjaxObj.FindAllStringSubmatch(code, 60) {
		obj := m[1]
		um := reRevObjURL.FindStringSubmatch(obj)
		if len(um) < 2 {
			continue
		}
		meth := "GET"
		if mm := reRevMeth.FindStringSubmatch(obj); len(mm) > 1 {
			meth = strings.ToUpper(mm[1])
		}
		addCall("AJAX Config", meth, um[1], module, extractQueryOrObjParams(um[1], obj))
	}

	// 5. XMLHttpRequest.open
	for _, m := range reRevXHR.FindAllStringSubmatch(code, 60) {
		addCall("XMLHttpRequest", strings.ToUpper(m[1]), m[2], module, extractQueryOrObjParams(m[2], ""))
	}

	// 6. WebSocket / SSE / Beacon
	for _, m := range reRevWS.FindAllStringSubmatch(code, 20) {
		protoSet["WebSocket ("+truncateEllipsis(m[1], 36)+")"] = true
		addCall("WebSocket", "WS", m[1], module, "bidirectional socket")
	}
	for _, m := range reRevSSE.FindAllStringSubmatch(code, 20) {
		protoSet["Server-Sent Events (EventSource)"] = true
		addCall("EventSource", "SSE", m[1], module, "server-sent events stream")
	}
	for _, m := range reRevBeacon.FindAllStringSubmatch(code, 20) {
		addCall("SendBeacon", "POST", m[1], module, "background telemetry")
	}

	// 7. String-based calls to server handlers with query parameters ("get.php?p=" + ...)
	for _, m := range reRevScriptQuery.FindAllStringSubmatch(code, 40) {
		addCall("JS-Endpoint", "GET/POST", m[1], module, extractQueryOrObjParams(m[1], ""))
	}

	// 8. Non-standard HTTP headers
	for _, m := range reRevHeaderKey.FindAllStringSubmatch(code, 40) {
		h := m[1]
		if !strings.EqualFold(h, "X-UA-Compatible") {
			headerSet[h] = true
		}
	}
	for _, m := range reRevSetHdr.FindAllStringSubmatch(code, 40) {
		h := m[1]
		low := strings.ToLower(h)
		if low != "content-type" && low != "accept" {
			headerSet[h] = true
		}
	}

	// 9. Client-side authentication mechanisms
	lowCode := strings.ToLower(code)
	if strings.Contains(code, "Bearer ") || strings.Contains(lowCode, "`bearer ${") {
		authSet["Bearer Token (Authorization Header)"] = true
	}
	if strings.Contains(lowCode, "csrf-token") || strings.Contains(lowCode, "x-xsrf-token") || strings.Contains(lowCode, "csrf_token") {
		authSet["CSRF / XSRF Token Protection"] = true
	}
	if strings.Contains(lowCode, "x-api-key") || strings.Contains(lowCode, "apikey") {
		authSet["API Key Authentication"] = true
	}
	if strings.Contains(lowCode, "jwt-decode") || strings.Contains(lowCode, "accesstoken") || strings.Contains(lowCode, "refreshtoken") {
		authSet["Access / Refresh Token (JWT)"] = true
	}
	if strings.Contains(code, "credentials: 'include'") || strings.Contains(code, `credentials:"include"`) || strings.Contains(code, "withCredentials:!0") || strings.Contains(code, "withCredentials: true") {
		authSet["Cross-Origin Cookie Credentials (withCredentials)"] = true
	}

	// 10. Client-side state storage (localStorage / sessionStorage / IndexedDB / document.cookie)
	for _, m := range reRevStorage.FindAllStringSubmatch(code, 40) {
		storageSet[fmt.Sprintf("%s[\"%s\"]", m[1], m[2])] = true
	}
	for _, m := range reRevIndexedDB.FindAllStringSubmatch(code, 15) {
		storageSet[fmt.Sprintf("IndexedDB[\"%s\"]", m[1])] = true
	}
	if strings.Contains(code, "document.cookie") {
		storageSet["document.cookie (JS-accessible)"] = true
	}

	// 11. Realtime and RPC protocols
	if strings.Contains(lowCode, "socket.io") || strings.Contains(code, "io.connect(") {
		protoSet["Socket.IO Realtime Engine"] = true
	}
	if strings.Contains(code, "RTCPeerConnection") {
		protoSet["WebRTC (RTCPeerConnection)"] = true
	}
	if strings.Contains(lowCode, "application/grpc-web") {
		protoSet["gRPC-Web"] = true
	}
	if strings.Contains(lowCode, "__apollo_client__") || strings.Contains(lowCode, "operationname") {
		protoSet["GraphQL Client"] = true
	}
	for _, gm := range reRevGraphQLOp.FindAllStringSubmatch(code, 25) {
		protoSet["GraphQL Client"] = true
		gqlSet[gm[1]+" "+gm[2]] = true
	}
}

func detectSourceMapURL(scriptURL, code, headerMap string) string {
	rawMap := headerMap
	if rawMap == "" {
		tail := code
		if len(tail) > 1024 {
			tail = tail[len(tail)-1024:]
		}
		if m := reRevSourceMap.FindStringSubmatch(tail); len(m) > 1 {
			rawMap = strings.TrimSpace(m[1])
		}
	}
	if rawMap == "" || strings.HasPrefix(strings.ToLower(rawMap), "data:") {
		return ""
	}
	baseU, err1 := url.Parse(scriptURL)
	relU, err2 := url.Parse(rawMap)
	if err1 != nil || err2 != nil {
		return ""
	}
	return baseU.ResolveReference(relU).String()
}

func verifySourceMapAccess(ctx context.Context, client *http.Client, module, mapURL string) SourceMapFinding {
	f := SourceMapFinding{
		Module: module,
		MapURL: mapURL,
	}
	tr := DoTracedGET(ctx, client, mapURL, 2048)
	if tr.Err != nil || tr.Resp == nil {
		return f
	}
	f.StatusCode = tr.Resp.StatusCode
	trimmed := strings.TrimSpace(string(tr.Body))
	if tr.Resp.StatusCode == 200 && strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"version"`) {
		f.Accessible = true
		f.SizeBytes = tr.Timing.TransferBytes
	}
	return f
}

func sortedKeys(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
