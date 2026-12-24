package main

type AnonymityStatus struct {
	AnonymousMode bool   `json:"anonymous_mode"`
	TunnelURL     string `json:"tunnel_url"`
	TunnelLabel   string `json:"tunnel_label"`
	DNSMode       string `json:"dns_mode"`
	ExitIPMasked  string `json:"exit_ip_masked,omitempty"`
	IsTorExit     *bool  `json:"is_tor_exit,omitempty"`
}

type DnsReport struct {
	Records         map[string][]string `json:"records"`
	PTR             map[string]string   `json:"ptr"`
	DNSSECValidated bool                `json:"dnssec_validated"`
	DNSSECKeys      bool                `json:"dnssec_keys"`
	SPF             string              `json:"spf,omitempty"`
	SPFStatus       string              `json:"spf_status"`
	DMARC           string              `json:"dmarc,omitempty"`
	DMARCStatus     string              `json:"dmarc_status"`
	CAA             []string            `json:"caa"`
}

type IpIntel struct {
	IP           string `json:"ip"`
	Version      int    `json:"version"`
	PTR          string `json:"ptr,omitempty"`
	NetworkName  string `json:"network_name,omitempty"`
	CIDR         string `json:"cidr,omitempty"`
	Country      string `json:"country,omitempty"`
	Organization string `json:"organization,omitempty"`
	Handle       string `json:"handle,omitempty"`
}

type TlsReport struct {
	Available      bool     `json:"available"`
	Trusted        bool     `json:"trusted"`
	TrustError     string   `json:"trust_error,omitempty"`
	Protocol       string   `json:"protocol,omitempty"`
	ALPN           string   `json:"alpn,omitempty"`
	CipherName     string   `json:"cipher_name,omitempty"`
	CipherBits     int      `json:"cipher_bits,omitempty"`
	ForwardSecrecy bool     `json:"forward_secrecy"`
	Subject        string   `json:"subject,omitempty"`
	Issuer         string   `json:"issuer,omitempty"`
	SerialHex      string   `json:"serial_hex,omitempty"`
	PubKeyType     string   `json:"pubkey_type,omitempty"`
	PubKeyBits     int      `json:"pubkey_bits,omitempty"`
	SigAlgorithm   string   `json:"sig_algorithm,omitempty"`
	NotBefore      string   `json:"not_before,omitempty"`
	NotAfter       string   `json:"not_after,omitempty"`
	DaysRemaining  *int     `json:"days_remaining,omitempty"`
	HasSCT         bool     `json:"has_sct"`
	SANCount       int      `json:"san_count"`
	SANAll         []string `json:"san_all"`
}

type SubdomainEntry struct {
	Subdomain    string   `json:"subdomain"`
	Sources      []string `json:"sources"`
	CTActive     *bool    `json:"ct_active,omitempty"`
	CTValidUntil string   `json:"ct_valid_until,omitempty"`
	Probed       bool     `json:"probed"`
	Reachable    bool     `json:"reachable"`
	ProbeState   string   `json:"probe_state,omitempty"` // LIVE | RESTRICTED | REDIRECT | HTTP_ERROR | TLS_ERROR | PRIVATE_IP | NO_DNS | DOWN | SKIPPED
	StatusCode   int      `json:"status_code,omitempty"`
	LatencyMS    float64  `json:"latency_ms,omitempty"`
	FinalURL     string   `json:"final_url,omitempty"`
	PageTitle    string   `json:"page_title,omitempty"`
	ProbeDetail  string   `json:"probe_detail,omitempty"`
}

type SubdomainReport struct {
	BaseDomain    string           `json:"base_domain"`
	CTProvider    string           `json:"ct_provider,omitempty"`
	WildcardCerts []string         `json:"wildcard_certs"`
	TotalFound    int              `json:"total_found"`
	ActiveCTCount int              `json:"active_ct_count"`
	ProbedCount   int              `json:"probed_count"`
	LiveCount     int              `json:"live_count"`
	Entries       []SubdomainEntry `json:"entries"`
}

type RedirectHop struct {
	URL        string  `json:"url"`
	StatusCode int     `json:"status_code"`
	LatencyMS  float64 `json:"latency_ms"`
	Server     string  `json:"server,omitempty"`
	Via        string  `json:"via,omitempty"`
	Location   string  `json:"location,omitempty"`
}

type ExternalDomainEntry struct {
	Domain       string   `json:"domain"`
	Category     string   `json:"category"`
	UsageTypes   []string `json:"usage_types"`
	RefCount     int      `json:"ref_count"`
	SRIProtected bool     `json:"sri_protected"`
	SampleURL    string   `json:"sample_url"`
}

// DiscoveredPathEntry describes a discovered or responding site path/handler after '/'.
type DiscoveredPathEntry struct {
	Path        string   `json:"path"`
	Category    string   `json:"category"`
	Sources     []string `json:"sources"`
	StatusCode  int      `json:"status_code"`
	State       string   `json:"state"` // OK | REDIRECT | AUTH | ERROR | UNPROBED
	ContentType string   `json:"content_type,omitempty"`
	SizeBytes   int      `json:"size_bytes,omitempty"`
	Summary     string   `json:"summary"`
}

type PathSectionEntry struct {
	Prefix     string   `json:"prefix"`
	Sources    []string `json:"sources"`
	URLCount   int      `json:"url_count"`
	SamplePath string   `json:"sample_path"`
}

type SecurityTxtInfo struct {
	Present  bool     `json:"present"`
	Contacts []string `json:"contacts,omitempty"`
	Expires  string   `json:"expires,omitempty"`
}

type SitePathMap struct {
	CatalogChecked   int                   `json:"catalog_checked"`
	JSBundlesScanned int                   `json:"js_bundles_scanned"`
	ActivePathsFound int                   `json:"active_paths_found"`
	DiscoveredPaths  []DiscoveredPathEntry `json:"discovered_paths"`
	RobotsStatus     *int                  `json:"robots_status,omitempty"`
	RobotsDisallow   []string              `json:"robots_disallow"`
	RobotsAllow      []string              `json:"robots_allow"`
	SitemapsDeclared []string              `json:"sitemaps_declared"`
	SitemapStatus    *int                  `json:"sitemap_status,omitempty"`
	SitemapURLsCount int                   `json:"sitemap_urls_count"`
	SecurityTxt      SecurityTxtInfo       `json:"security_txt"`
	Forms            []string              `json:"forms"`
	Sections         []PathSectionEntry    `json:"sections"`
}

type ServerForensics struct {
	PrimaryServer     string   `json:"primary_server,omitempty"`
	ServerFamily      string   `json:"server_family,omitempty"`
	ExactVersion      string   `json:"exact_version,omitempty"`
	VersionNote       string   `json:"version_note,omitempty"`
	HopBanners        []string `json:"hop_banners"`
	ErrorPageBanner   string   `json:"error_page_banner,omitempty"`
	ETagRaw           string   `json:"etag_raw,omitempty"`
	ETagAnalysis      string   `json:"etag_analysis,omitempty"`
	CacheLayers       []string `json:"cache_layers"`
	ProxyGatewayHints []string `json:"proxy_gateway_hints"`
}

type CookieAudit struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HttpOnly bool   `json:"httponly"`
	SameSite string `json:"samesite,omitempty"`
	Status   string `json:"status"`
}

type HeaderCheck struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // OK | WARN | FAIL | INFO
	Value      string `json:"value"`
	Note       string `json:"note"`
	ScoreDelta int    `json:"score_delta"`
}

type ProtectionHit struct {
	Provider string `json:"provider"`
	Role     string `json:"role"`
	Evidence string `json:"evidence"`
}

type SourceMapFinding struct {
	Module     string `json:"module"`
	MapURL     string `json:"map_url"`
	StatusCode int    `json:"status_code"`
	Accessible bool   `json:"accessible"`
	SizeBytes  int    `json:"size_bytes,omitempty"`
}

type NetTimingBreakdown struct {
	ReusedConn      bool    `json:"reused_conn"`
	ConnectMS       float64 `json:"connect_ms"`
	TLSMS           float64 `json:"tls_ms"`
	TTFBMS          float64 `json:"ttfb_ms"`
	DownloadMS      float64 `json:"download_ms"`
	TotalMS         float64 `json:"total_ms"`
	ContentEncoding string  `json:"content_encoding,omitempty"`
	TransferBytes   int     `json:"transfer_bytes"`
}

type WaterfallEntry struct {
	Index         int     `json:"index"`
	ResourceType  string  `json:"resource_type"`
	Method        string  `json:"method"`
	URL           string  `json:"url"`
	Host          string  `json:"host"`
	ShortPath     string  `json:"short_path"`
	StatusCode    int     `json:"status_code"`
	Protocol      string  `json:"protocol"`
	MimeType      string  `json:"mime_type"`
	Encoding      string  `json:"encoding,omitempty"`
	SizeBytes     int     `json:"size_bytes"`
	StartOffsetMS float64 `json:"start_offset_ms"`
	DurationMS    float64 `json:"duration_ms"`
	TTFBMS        float64 `json:"ttfb_ms"`
	Cached        bool    `json:"cached"`
	Initiator     string  `json:"initiator"`
}

type ReconstructedAPICall struct {
	Transport    string `json:"transport"`
	Method       string `json:"method"`
	Endpoint     string `json:"endpoint"`
	SourceModule string `json:"source_module"`
	ParamsHint   string `json:"params_hint,omitempty"`
}

type NetworkInspectorReport struct {
	DocTiming         NetTimingBreakdown     `json:"doc_timing"`
	TotalRequests     int                    `json:"total_requests"`
	TotalBytes        int                    `json:"total_bytes"`
	BytesByType       map[string]int         `json:"bytes_by_type"`
	CascadeDurationMS float64                `json:"cascade_duration_ms"`
	Waterfall         []WaterfallEntry       `json:"waterfall"`
	APICalls          []ReconstructedAPICall `json:"api_calls"`
	CustomHeaders     []string               `json:"custom_headers"`
	AuthMechanisms    []string               `json:"auth_mechanisms"`
	ClientStorageKeys []string               `json:"client_storage_keys"`
	RealtimeProtocols []string               `json:"realtime_protocols"`
	GraphQLOperations []string               `json:"graphql_operations"`
	SourceMaps        []SourceMapFinding     `json:"source_maps"`
}

type HttpReport struct {
	Reachable            bool                   `json:"reachable"`
	Error                string                 `json:"error,omitempty"`
	FinalURL             string                 `json:"final_url,omitempty"`
	StatusCode           int                    `json:"status_code,omitempty"`
	HTTPVersion          string                 `json:"http_version,omitempty"`
	TotalLatencyMS       float64                `json:"total_latency_ms"`
	HTTPSEnforced        bool                   `json:"https_enforced"`
	HTTP3Advertised      bool                   `json:"http3_advertised"`
	PageTitle            string                 `json:"page_title,omitempty"`
	Redirects            []RedirectHop          `json:"redirects"`
	RawHeaders           map[string]string      `json:"raw_headers"`
	ServerForensics      ServerForensics        `json:"server_forensics"`
	StackSignals         []string               `json:"stack_signals"`
	ProtectionDetected   []ProtectionHit        `json:"protection_detected"`
	PathMap              SitePathMap            `json:"path_map"`
	NetworkInspector     NetworkInspectorReport `json:"network_inspector"`
	ExternalDomains      []ExternalDomainEntry  `json:"external_domains"`
	ExternalLinksDomains []string               `json:"external_links_domains"`
	FirstPartySubdomains []string               `json:"first_party_subdomains"`
	ScriptsWithoutSRI    int                    `json:"scripts_without_sri"`
	ScriptsWithSRI       int                    `json:"scripts_with_sri"`
	HeaderChecks         []HeaderCheck          `json:"header_checks"`
	Cookies              []CookieAudit          `json:"cookies"`
}

type FullAuditReport struct {
	TargetInput     string          `json:"target_input"`
	Hostname        string          `json:"hostname"`
	BaseDomain      string          `json:"base_domain"`
	Port            int             `json:"port"`
	TimestampUTC    string          `json:"timestamp_utc"`
	Anonymity       AnonymityStatus `json:"anonymity"`
	Score           int             `json:"score"`
	Grade           string          `json:"grade"`
	DNS             DnsReport       `json:"dns"`
	IPIntel         []IpIntel       `json:"ip_intel"`
	TLS             TlsReport       `json:"tls"`
	Subdomains      SubdomainReport `json:"subdomains"`
	HTTP            HttpReport      `json:"http"`
	Recommendations []string        `json:"recommendations"`
}
