package modules

import "time"

type IPCheckReport struct {
	TimestampUTC string            `json:"timestamp_utc"`
	DurationMs   int64             `json:"duration_ms"`
	TunnelMode   string            `json:"tunnel_mode"`
	Target       ResolvedTarget    `json:"target"`
	Verdict      VerdictSection    `json:"verdict"`
	Network      NetworkSection    `json:"network_and_bgp"`
	Geo          GeoSection        `json:"geolocation"`
	Time         TimeSection       `json:"timezone_and_clock"`
	Reputation   ReputationSection `json:"reputation_and_threats"`
	Domains      DomainsSection    `json:"domains_and_surface"`
	SourcesStat  SourcesSummary    `json:"sources_telemetry"`
}

type VerdictSection struct {
	RiskUnavailable bool              `json:"risk_unavailable,omitempty"`
	RiskScore       int               `json:"risk_score"`
	TrustGrade      string            `json:"trust_grade"`
	RiskLevel       string            `json:"risk_level"`
	UsageType       string            `json:"usage_type"`
	Summary         string            `json:"summary"`
	Reasons         []string          `json:"reasons"`
	SiteVisibility  VisibilityProfile `json:"site_visibility"`
}

type VisibilityProfile struct {
	CloudflareSearch string `json:"cloudflare_and_search"`
	StreamingMedia   string `json:"streaming_and_media"`
	BankingAntifraud string `json:"banking_and_payments"`
	AccountSignups   string `json:"account_registrations"`
	EmailDeliverable string `json:"email_deliverability"`
	GeoConsistency   string `json:"geo_consistency"`
}

type NetworkSection struct {
	ISP                  string            `json:"isp,omitempty"`
	Organization         string            `json:"organization,omitempty"`
	Company              string            `json:"company,omitempty"`
	ASN                  string            `json:"asn,omitempty"`
	ASNNumber            int               `json:"asn_number,omitempty"`
	ASName               string            `json:"as_name,omitempty"`
	OperatorDomain       string            `json:"operator_domain,omitempty"`
	RIR                  string            `json:"rir,omitempty"`
	RIRRegisteredCountry string            `json:"rir_registered_country,omitempty"`
	AllocationDate       string            `json:"allocation_date,omitempty"`
	ASNAllocationDate    string            `json:"asn_allocation_date,omitempty"`
	BGPPrefix            string            `json:"bgp_prefix,omitempty"`
	RDAPCIDR             string            `json:"rdap_cidr,omitempty"`
	RDAPHandle           string            `json:"rdap_handle,omitempty"`
	RDAPNetname          string            `json:"rdap_netname,omitempty"`
	RDAPType             string            `json:"rdap_type,omitempty"`
	IPRange              string            `json:"ip_range,omitempty"`
	RDAPRegistrationDate string            `json:"rdap_registration_date,omitempty"`
	RDAPLastChangedDate  string            `json:"rdap_last_changed_date,omitempty"`
	AbuseContacts        []string          `json:"abuse_contacts,omitempty"`
	RPKIStatus           string            `json:"rpki_status,omitempty"`
	RPKIMaxLength        int               `json:"rpki_max_length,omitempty"`
	BGPNeighbours        *BGPNeighbours    `json:"bgp_neighbours,omitempty"`
	PeeringDB            *PeeringDBProfile `json:"peeringdb,omitempty"`
	DevicesOnIP          *int              `json:"devices_on_ip,omitempty"`
	DevicesOnSubnet      *int              `json:"devices_on_subnet,omitempty"`
}

type BGPNeighbours struct {
	TotalUnique  int          `json:"total_unique"`
	Upstreams    int          `json:"upstreams_left"`
	Downstreams  int          `json:"downstreams_right"`
	Uncertain    int          `json:"peers_uncertain"`
	TopUpstreams []BGPPeerASN `json:"top_upstreams,omitempty"`
}

type BGPPeerASN struct {
	ASN     int `json:"asn"`
	Power   int `json:"power"`
	V4Peers int `json:"v4_peers"`
	V6Peers int `json:"v6_peers"`
}

type PeeringDBProfile struct {
	Name          string `json:"name,omitempty"`
	AKA           string `json:"aka,omitempty"`
	Website       string `json:"website,omitempty"`
	InfoType      string `json:"info_type,omitempty"`
	InfoTraffic   string `json:"info_traffic,omitempty"`
	InfoRatio     string `json:"info_ratio,omitempty"`
	InfoScope     string `json:"info_scope,omitempty"`
	IRRASSet      string `json:"irr_as_set,omitempty"`
	LookingGlass  string `json:"looking_glass,omitempty"`
	PrefixesV4    int    `json:"prefixes_v4,omitempty"`
	PrefixesV6    int    `json:"prefixes_v6,omitempty"`
	IXCount       int    `json:"ixp_count"`
	FacilityCount int    `json:"facility_count"`
	Notes         string `json:"notes,omitempty"`
}

type GeoSourceEntry struct {
	Source      string  `json:"source"`
	CountryCode string  `json:"country_code,omitempty"`
	Country     string  `json:"country,omitempty"`
	Region      string  `json:"region,omitempty"`
	City        string  `json:"city,omitempty"`
	Latitude    float64 `json:"lat,omitempty"`
	Longitude   float64 `json:"lon,omitempty"`
}

type GeoSection struct {
	Continent       string           `json:"continent,omitempty"`
	ContinentCode   string           `json:"continent_code,omitempty"`
	Country         string           `json:"country,omitempty"`
	CountryCode     string           `json:"country_code,omitempty"`
	Flag            string           `json:"flag,omitempty"`
	Capital         string           `json:"capital,omitempty"`
	IsEU            *bool            `json:"is_eu,omitempty"`
	Region          string           `json:"region,omitempty"`
	RegionCode      string           `json:"region_code,omitempty"`
	City            string           `json:"city,omitempty"`
	District        string           `json:"district,omitempty"`
	Postal          string           `json:"postal,omitempty"`
	Latitude        *float64         `json:"latitude,omitempty"`
	Longitude       *float64         `json:"longitude,omitempty"`
	CallingCode     string           `json:"calling_code,omitempty"`
	Currency        string           `json:"currency,omitempty"`
	Languages       []string         `json:"languages,omitempty"`
	Borders         string           `json:"borders,omitempty"`
	CountryMismatch bool             `json:"country_mismatch"`
	UniqueCountries []string         `json:"unique_countries,omitempty"`
	UniqueCities    []string         `json:"unique_cities,omitempty"`
	Sources         []GeoSourceEntry `json:"sources"`
}

type TimeSection struct {
	Timezone        string `json:"timezone,omitempty"`
	LocalTime       string `json:"local_time,omitempty"`
	UTCOffset       string `json:"utc_offset,omitempty"`
	OffsetSeconds   *int   `json:"offset_seconds,omitempty"`
	Abbreviation    string `json:"abbreviation,omitempty"`
	IsDST           *bool  `json:"is_dst,omitempty"`
	SystemTimezone  string `json:"system_timezone,omitempty"`
	SystemUTCOffset string `json:"system_utc_offset,omitempty"`
	SystemOffsetSec int    `json:"system_offset_seconds"`
	MatchesSystemTZ *bool  `json:"matches_system_tz,omitempty"`
	ExactNameMatch  bool   `json:"exact_name_match"`
}

type ReputationSection struct {
	Flags          TrafficFlags     `json:"flags"`
	ProxyDetectors []string         `json:"proxy_detectors,omitempty"`
	Scamalytics    *ScamalyticsInfo `json:"scamalytics,omitempty"`
	ProxyCheck     *ProxyCheckInfo  `json:"proxycheck,omitempty"`
	GreyNoise      *GreyNoiseInfo   `json:"greynoise,omitempty"`
	StopForumSpam  *StopForumInfo   `json:"stopforumspam,omitempty"`
	AbuseIPDB      *AbuseIPDBInfo   `json:"abuseipdb,omitempty"`
	TorNode        *TorNodeDetails  `json:"tor_node,omitempty"`
	ThreatFeeds    ThreatFeedsInfo  `json:"threat_feeds"`
	DNSBL          DNSBLSummary     `json:"dnsbl"`
}

type TrafficFlags struct {
	VPNOrProxy        bool `json:"vpn_or_proxy"`
	HostingDatacenter bool `json:"hosting_datacenter"`
	TorExit           bool `json:"tor_exit"`
	TorRelay          bool `json:"tor_relay"`
	Mobile            bool `json:"mobile"`
	KnownGoodRIOT     bool `json:"known_good_riot"`
	BotnetC2          bool `json:"botnet_c2"`
	SpamhausDROP      bool `json:"spamhaus_drop"`
}

type ScamalyticsInfo struct {
	Score             int             `json:"score"`
	Risk              string          `json:"risk,omitempty"`
	ExternalBlacklist bool            `json:"external_blacklist"`
	Flags             map[string]bool `json:"flags,omitempty"`
}

type ProxyCheckInfo struct {
	Proxy         bool           `json:"proxy"`
	Type          string         `json:"type,omitempty"`
	Risk          int            `json:"risk"`
	Operator      string         `json:"operator,omitempty"`
	AttackHistory map[string]int `json:"attack_history,omitempty"`
}

type GreyNoiseInfo struct {
	Noise          bool   `json:"noise"`
	RIOT           bool   `json:"riot"`
	Classification string `json:"classification,omitempty"`
	Name           string `json:"name,omitempty"`
	LastSeen       string `json:"last_seen,omitempty"`
	Link           string `json:"link,omitempty"`
}

type StopForumInfo struct {
	Appears    bool    `json:"appears"`
	Frequency  int     `json:"frequency"`
	Confidence float64 `json:"confidence"`
	LastSeen   string  `json:"last_seen,omitempty"`
	TorExit    bool    `json:"tor_exit"`
}

type AbuseIPDBInfo struct {
	ConfidenceScore int    `json:"confidence_score"`
	TotalReports    int    `json:"total_reports"`
	DistinctUsers   int    `json:"distinct_users"`
	UsageType       string `json:"usage_type,omitempty"`
	LastReportedAt  string `json:"last_reported_at,omitempty"`
}

type TorNodeDetails struct {
	InBulkExitList      bool     `json:"in_bulk_exit_list"`
	Nickname            string   `json:"nickname,omitempty"`
	Fingerprint         string   `json:"fingerprint,omitempty"`
	Running             bool     `json:"running"`
	Flags               []string `json:"flags,omitempty"`
	FirstSeen           string   `json:"first_seen,omitempty"`
	LastSeen            string   `json:"last_seen,omitempty"`
	AdvertisedBandwidth int64    `json:"advertised_bandwidth_bps,omitempty"`
	ORAddresses         []string `json:"or_addresses,omitempty"`
	Contact             string   `json:"contact,omitempty"`
	Platform            string   `json:"platform,omitempty"`
}

type FeedDate struct {
	Source     string `json:"source"`
	LastUpdate string `json:"last_update,omitempty"`
	LastEvent  string `json:"last_event,omitempty"`
	Old        bool   `json:"old"`
}

type ThreatFeedsInfo struct {
	Dates            []FeedDate       `json:"dates,omitempty"`
	Unavailable      []string         `json:"unavailable,omitempty"`
	IPsumCount       int              `json:"ipsum_blacklist_count"`
	SpamhausDROP     bool             `json:"spamhaus_drop"`
	SpamhausDROPSBL  string           `json:"spamhaus_drop_sbl,omitempty"`
	SpamhausDROPCIDR string           `json:"spamhaus_drop_cidr,omitempty"`
	FeodoBotnetC2    bool             `json:"feodo_botnet_c2"`
	FeodoMalware     string           `json:"feodo_malware,omitempty"`
	FeodoStatus      string           `json:"feodo_status,omitempty"`
	Activity         []ActivityResult `json:"activity,omitempty"`
	CINSArmyBadguy   bool             `json:"cins_army_malicious"`
	MatchedFeeds     []string         `json:"matched_feeds,omitempty"`
}

type DNSBLHit struct {
	Zone         string   `json:"zone"`
	Label        string   `json:"label"`
	Codes        []string `json:"codes"`
	IsPolicyOnly bool     `json:"is_policy_only"`
	Note         string   `json:"note"`
}

type DNSBLSummary struct {
	TotalZones int        `json:"total_zones"`
	Checked    int        `json:"checked"`
	Clean      int        `json:"clean"`
	Skipped    int        `json:"skipped"`
	Listed     []DNSBLHit `json:"listed,omitempty"`
	PolicyInfo []DNSBLHit `json:"policy_info,omitempty"`
}

type DomainsSection struct {
	PTRRecords       []string       `json:"ptr_records,omitempty"`
	FCrDNSVerified   *bool          `json:"fcrdns_verified,omitempty"`
	FCrDNSResolvedIP []string       `json:"fcrdns_resolved_ips,omitempty"`
	TLSProbe         *TLSProbeInfo  `json:"tls_probe,omitempty"`
	HTTPProbe        *HTTPProbeInfo `json:"http_probe,omitempty"`
	SSHBanner        string         `json:"ssh_banner,omitempty"`
	PassiveDNSTotal  int            `json:"passive_dns_total"`
	RapidDNSTotal    int            `json:"rapiddns_total"`
	URLScanTotal     int            `json:"urlscan_total"`
	URLScanSites     []URLScanEntry `json:"urlscan_sites,omitempty"`
	CombinedDomains  []string       `json:"domains,omitempty"`
	Shodan           *ShodanInfo    `json:"shodan_internetdb,omitempty"`
}

type TLSProbeInfo struct {
	Port          int      `json:"port"`
	Connected     bool     `json:"connected"`
	TLSVersion    string   `json:"tls_version,omitempty"`
	CipherSuite   string   `json:"cipher_suite,omitempty"`
	ALPN          string   `json:"alpn,omitempty"`
	SubjectCN     string   `json:"subject_cn,omitempty"`
	SANs          []string `json:"sans,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	PublicKeyAlgo string   `json:"public_key_algo,omitempty"`
	NotBefore     string   `json:"not_before,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
	DaysRemaining int      `json:"days_remaining,omitempty"`
	SelfSigned    bool     `json:"self_signed"`
	Expired       bool     `json:"expired"`
	SHA256        string   `json:"sha256_fingerprint,omitempty"`
	Error         string   `json:"error,omitempty"`
}

type HTTPProbeInfo struct {
	Scheme      string `json:"scheme,omitempty"`
	Port        int    `json:"port,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	Status      string `json:"status,omitempty"`
	Server      string `json:"server,omitempty"`
	PoweredBy   string `json:"powered_by,omitempty"`
	Title       string `json:"title,omitempty"`
	Location    string `json:"redirect_location,omitempty"`
	CFRay       string `json:"cf_ray,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Error       string `json:"error,omitempty"`
}

type URLScanEntry struct {
	Domain string `json:"domain"`
	URL    string `json:"url,omitempty"`
	Title  string `json:"title,omitempty"`
	Server string `json:"server,omitempty"`
	Status string `json:"status,omitempty"`
	SeenAt string `json:"seen_at,omitempty"`
}

type ShodanInfo struct {
	Ports     []int    `json:"ports,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	CPEs      []string `json:"cpes,omitempty"`
	Vulns     []string `json:"vulns,omitempty"`
}

type SourcesSummary struct {
	Queried int      `json:"queried"`
	OK      int      `json:"succeeded"`
	Failed  []string `json:"failed_or_skipped,omitempty"`
}

// Raw collector container
type RawIntelBundle struct {
	FeedDates []FeedDate
	Queried   int
	StartedAt time.Time

	IPAPI       *rawIPAPI
	IPWho       *rawIPWho
	IPAPIIS     *rawIPAPIIS
	ProxyCheck  *rawProxyCheckItem
	IPInfo      *rawIPInfo
	FreeIPAPI   *rawFreeIPAPI
	MaxMindRIPE *rawMaxMindRIPE

	RDAP           map[string]any
	RIPENetInfo    *rawRIPENetInfo
	RIPERPKI       *rawRIPERPKI
	RIPEAbuse      *rawRIPEAbuse
	RIPENeighbours *rawRIPENeighbours
	CymruOrigin    *rawCymruOrigin
	CymruASN       *rawCymruASN
	PeeringDB      *PeeringDBProfile

	Scamalytics   *ScamalyticsInfo
	GreyNoise     *rawGreyNoise
	StopForumSpam *rawStopForumSpam
	AbuseIPDB     *AbuseIPDBInfo
	TorBulkHit    bool
	TorBulkLoaded bool
	Onionoo       *TorNodeDetails

	IPsumCount   int
	IPsumLoaded  bool
	DropHit      bool
	DropSBL      string
	DropCIDR     string
	DropLoaded   bool
	FeodoHit     bool
	FeodoMalware string
	FeodoStatus  string
	FeodoLoaded  bool
	CINSHit      bool
	CINSLoaded   bool
	Activity     []ActivityResult

	DNSBL    DNSBLSummary
	PTRs     []string
	FCrDNSOk *bool
	FCrDNSIP []string

	RapidDNS *rawRapidDNS
	URLScan  *rawURLScan
	Shodan   *ShodanInfo

	TLSProbe  *TLSProbeInfo
	HTTPProbe *HTTPProbeInfo
	SSHBanner string

	Errors map[string]string
}
