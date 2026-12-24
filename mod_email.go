package main

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// EMAIL OSINT — Deep email identity recon (person, linked accounts,
// Gravatar, OpenPGP, GitHub commits, data breaches, privacy relays)
// ---------------------------------------------------------------------------

type EmailServiceHit struct {
	Service    string `json:"service"`
	Registered bool   `json:"registered"`
	Confidence string `json:"confidence"` // CONFIRMED, LIKELY
	Handle     string `json:"handle,omitempty"`
	Detail     string `json:"detail,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
	ProfileURL string `json:"profile_url,omitempty"`
}

type PGPKeyEntry struct {
	Server      string   `json:"server"`
	KeyID       string   `json:"key_id"`
	Algo        string   `json:"algorithm,omitempty"`
	CreatedDate string   `json:"created_date,omitempty"`
	ExpiresDate string   `json:"expires_date,omitempty"`
	Revoked     bool     `json:"revoked,omitempty"`
	UserIDs     []string `json:"user_ids,omitempty"`
}

type GitHubEmailExposure struct {
	TotalCommits int      `json:"total_commits"`
	Logins       []string `json:"github_logins,omitempty"`
	AuthorNames  []string `json:"author_names,omitempty"`
	Repos        []string `json:"sample_repos,omitempty"`
	FirstSeen    string   `json:"first_seen,omitempty"`
	LastSeen     string   `json:"last_seen,omitempty"`
}

type GravatarIntel struct {
	Found         bool     `json:"found"`
	MD5Hash       string   `json:"md5_hash"`
	SHA256Hash    string   `json:"sha256_hash"`
	AvatarSHA256  string   `json:"avatar_image_sha256,omitempty"`
	DisplayName   string   `json:"display_name,omitempty"`
	FullName      string   `json:"full_name,omitempty"`
	Location      string   `json:"location,omitempty"`
	Bio           string   `json:"bio,omitempty"`
	ProfileURL    string   `json:"profile_url,omitempty"`
	LinkedHandles []string `json:"linked_accounts,omitempty"`
	Websites      []string `json:"websites,omitempty"`
	Wallets       []string `json:"crypto_wallets,omitempty"`
}

type EmailDomainPosture struct {
	Domain       string   `json:"domain"`
	Provider     string   `json:"mail_provider"`
	IsFreeMail   bool     `json:"is_freemail"`
	IsDisposable bool     `json:"is_disposable"`
	IsPrivacyRel bool     `json:"is_privacy_relay"`
	HasMX        bool     `json:"has_mx"`
	MXHosts      []string `json:"mx_hosts,omitempty"`
	SPFPolicy    string   `json:"spf_policy,omitempty"`
	DMARCPolicy  string   `json:"dmarc_policy,omitempty"`
}

type EmailReport struct {
	InputEmail      string              `json:"input_email"`
	CanonicalEmail  string              `json:"canonical_email"`
	LocalPart       string              `json:"local_part"`
	BaseHandleGuess string              `json:"base_handle_guess,omitempty"`
	BirthYearGuess  string              `json:"birth_year_guess,omitempty"`
	TimestampUTC    string              `json:"timestamp_utc"`
	DurationMS      int64               `json:"duration_ms"`
	TunnelMode      string              `json:"tunnel_mode"`
	RiskFlags       []string            `json:"identity_flags,omitempty"`
	DomainPosture   EmailDomainPosture  `json:"domain_posture"`
	Gravatar        GravatarIntel       `json:"gravatar"`
	PGPKeys         []PGPKeyEntry       `json:"pgp_keys,omitempty"`
	GitHubExposure  GitHubEmailExposure `json:"github_exposure"`
	Services        []EmailServiceHit   `json:"registered_services"`
	Breaches        []string            `json:"known_breaches,omitempty"`
	DiscoveredNames []string            `json:"discovered_names,omitempty"`
	AltEmails       []string            `json:"alt_emails_from_keys,omitempty"`
	Pivots          []string            `json:"suggested_pivots,omitempty"`
}

var reStrictEmail = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,24}$`)
var reBirthYearInLocal = regexp.MustCompile(`(?:^|[^0-9])(19[5-9][0-9]|200[0-9])(?:$|[^0-9])`)

var disposableDomainsSet = func() map[string]bool {
	list := []string{
		"10minutemail.com", "10minutemail.net", "10minutemail.org", "20minutemail.com",
		"guerrillamail.com", "guerrillamail.net", "guerrillamail.org", "guerrillamail.biz",
		"guerrillamail.de", "guerrillamailblock.com", "sharklasers.com", "grr.la", "pokemail.net",
		"spam4.me", "yopmail.com", "yopmail.fr", "yopmail.net", "cool.fr.nf", "jetable.fr.nf",
		"courriel.fr.nf", "moncourrier.fr.nf", "mailinator.com", "mailinator2.com", "trashmail.com",
		"trashmail.net", "trashmail.org", "trashmail.me", "trashmail.de", "temp-mail.org",
		"temp-mail.io", "temp-mail.ru", "tempmail.com", "tempmail.net", "tempmail.org",
		"tempmail.plus", "tempmailo.com", "tempail.com", "throwawaymail.com", "dispostable.com",
		"mailnesia.com", "maildrop.cc", "getnada.com", "nada.email", "abyssmail.com",
		"boximail.com", "clrmail.com", "dropmail.me", "10mail.org", "yomail.info",
		"emltmp.com", "mohmal.com", "mohmal.im", "mohmal.in", "fakeinbox.com",
		"fakemailgenerator.com", "armyspy.com", "cuvox.de", "dayrep.com", "einrot.com",
		"fleckens.hu", "gustr.com", "jourrapide.com", "rhyta.com", "superrito.com",
		"teleworm.us", "mailcatch.com", "mintemail.com", "mytemp.email", "harakirimail.com",
		"incognitomail.org", "incognitomail.com", "spamgourmet.com", "burnermail.io",
		"emailondeck.com", "inboxkitten.com", "mailsac.com", "moakt.com", "moakt.ws",
		"tmail.ws", "tmpmail.org", "tmpmail.net", "disposablemail.com", "generator.email",
		"emailfake.com", "crazymailing.com", "33mail.com", "mailtemp.info", "linshiyouxiang.net",
		"internxt.com", "luxusmail.org", "onesecmail.com", "1secmail.com", "1secmail.org",
		"1secmail.net", "wwjmp.com", "esiix.com", "xojxe.com", "yoggm.com", "icznn.com",
		"ezztt.com", "vjuum.com", "laafd.com", "txcct.com", "dpptd.com", "rteet.com",
		"oosln.com", "udinnews.com", "kuku.lu", "sute.jp", "forspam.net", "spambog.com",
		"spambog.ru", "spambog.de", "0-mail.com", "0815.ru", "0clickemail.com",
		"2prong.com", "4warding.com", "6url.com", "amilegit.com", "anonbox.net",
		"anonymbox.com", "binkmail.com", "bobmail.info", "bofthew.com", "brefmail.com",
		"bsnow.net", "bugmenot.com", "bumpymail.com", "casualdx.com", "centermail.com",
		"chogmail.com", "choicemail1.com", "cool.fr.nf", "correo.blogos.net", "cosmorph.com",
		"courrieltemporaire.com", "cubiclink.com", "curryworld.de", "cust.in", "dacoolest.com",
		"dandikmail.com", "deadaddress.com", "despam.it", "devnullmail.com", "dfgh.net",
		"digitalsanctuary.com", "discard.email", "discardmail.com", "discardmail.de",
		"dodgeit.com", "dodgit.com", "dontreg.com", "dontsendmespam.de", "dump-email.info",
		"dumpyemail.com", "e4ward.com", "email60.com", "emailias.com", "emailinfive.com",
		"emailmiser.com", "emailsensei.com", "emailtemporario.com.br", "emailwarden.com",
		"ephemail.net", "explodemail.com", "fastacura.com", "filzmail.com", "fizmail.com",
		"frapmail.com", "front14.org", "fux0ringduh.com", "garliclife.com", "get1mail.com",
		"get2mail.fr", "getairmail.com", "getonemail.com", "girlsundertheinfluence.com",
		"gishpuppy.com", "great-host.in", "greensloth.com", "gsrv.co.uk", "haltospam.com",
		"hatespam.org", "hidemail.de", "hochsitze.com", "hotpop.com", "hulapla.de",
		"ieatspam.eu", "ihateyoualot.info", "imails.info", "inboxalias.com", "inboxclean.com",
		"insorg-mail.info", "ipoo.org", "irish2me.com", "jetable.com", "jetable.net",
		"jetable.org", "jnxjn.com", "junk1e.com", "kasmail.com", "kaspop.com",
		"keepmymail.com", "killmail.com", "killmail.net", "klzlk.com", "kulturbetrieb.info",
		"kurzepost.de", "letthemeatspam.com", "lhsdv.com", "lifebyfood.com", "link2mail.net",
		"litedrop.com", "lol.ovpn.to", "lookugly.com", "lopl.co.cc", "lortemail.dk",
		"lr78.com", "maboard.com", "mail-temporaire.fr", "mail.by", "mail2rss.org",
		"mail333.com", "mail4trash.com", "mailbidon.com", "mailblocks.com", "mailde.de",
		"maileater.com", "mailexpire.com", "mailfreeonline.com", "mailin8r.com",
		"mailinater.com", "mailismagic.com", "mailme.ir", "mailme.lv", "mailmetrash.com",
		"mailmoat.com", "mailnator.com", "mailnull.com", "mailshell.com", "mailsiphon.com",
		"mailslite.com", "mailzilla.com", "mbx.cc", "mega.zik.dj", "meinspamschutz.de",
		"meltmail.com", "messagebeamer.de", "mierdamail.com", "moburl.com", "monemail.fr.nf",
		"msa.minsmail.com", "mt2015.com", "mypartyclip.de", "myphantomemail.com",
		"mytrashmail.com", "neomailbox.com", "nepwk.com", "nervmich.net", "nervtmich.net",
		"netmails.com", "netzidiot.de", "neverbox.com", "no-spam.ws", "nobulk.com",
		"noclickemail.com", "nogmailspam.info", "nomail.xl.cx", "nomail2me.com",
		"nomorespamemails.com", "nospam.ze.tc", "nospam4.us", "nospamfor.us", "nowmymail.com",
		"objectmail.com", "obobbo.com", "oneoffemail.com", "onewaymail.com", "oopi.org",
		"ordinaryamerican.net", "otherinbox.com", "ourklips.com", "outlawspam.com",
		"ovpn.to", "owlpic.com", "pancakemail.com", "pimpedupmyspace.com", "pjjkp.com",
		"politikerclub.de", "poofy.org", "pookmail.com", "privacy.net", "proxymail.eu",
		"prtnx.com", "punkass.com", "putthisinyourspamdatabase.com", "quickinbox.com",
		"rcpt.at", "recode.me", "recursor.net", "regbypass.com", "rmqkr.net",
		"rppkn.com", "rtrtr.com", "s0ny.net", "safe-mail.net", "safersignup.de",
		"safetymail.info", "safetypost.de", "sandelf.de", "saynotospams.com",
		"selfdestructingmail.com", "sendspamhere.com", "shiftmail.com", "shitmail.me",
		"shortmail.net", "sibmail.com", "skeefmail.com", "slaskpost.se", "slopsbox.com",
		"smellfear.com", "snakemail.com", "sneakemail.com", "sofimail.com", "sofort-mail.de",
		"sogetthis.com", "soodonims.com", "spam.la", "spam.su", "spamavert.com",
		"spambob.com", "spambob.net", "spambob.org", "spambox.info", "spambox.us",
		"spamcannon.com", "spamcannon.net", "spamcero.com", "spamcon.org", "spamcorptastic.com",
		"spamcowboy.com", "spamcowboy.net", "spamday.com", "spamex.com", "spamfree24.com",
		"spamfree24.de", "spamfree24.eu", "spamfree24.info", "spamfree24.net", "spamfree24.org",
		"spamhole.com", "spamify.com", "spaminator.de", "spamkill.info", "spaml.com",
		"spaml.de", "spammotel.com", "spamobox.com", "spamoff.de", "spamslicer.com",
		"spamspot.com", "spamthis.co.uk", "spamtrail.com", "speed.1s.fr", "supergreatmail.com",
		"supermailer.jp", "suremail.info", "teewars.org", "teleworm.com", "tempalias.com",
		"tempe-mail.com", "tempemail.biz", "tempemail.co.za", "tempemail.com", "tempemail.net",
		"tempinbox.co.uk", "tempinbox.com", "tempmail2.com", "tempmaildemo.com",
		"tempomail.fr", "temporarily.de", "temporarioemail.com.br", "temporaryemail.net",
		"temporaryforwarding.com", "temporaryinbox.com", "thanksnospam.info", "thankyou2010.com",
		"thisisnotmyrealemail.com", "throwawayemailaddress.com", "tilien.com", "tmailinator.com",
		"tradermail.info", "trash-amil.com", "trash-mail.at", "trash-mail.com", "trash-mail.de",
		"trash2009.com", "trashemail.de", "trashymail.com", "trashymail.net", "trbvm.com",
		"turual.com", "twinmail.de", "tyldd.com", "uggsrock.com", "upliftnow.com",
		"uplipht.com", "venompen.com", "veryrealemail.com", "viditag.com", "viewcastmedia.com",
		"webm4il.info", "wegwerfadresse.de", "wegwerfemail.de", "wegwerfmail.de",
		"wegwerfmail.net", "wegwerfmail.org", "wetrainbayarea.com", "wh4f.org",
		"whyspam.me", "willselfdestruct.com", "winemaven.info", "wronghead.com",
		"wuzup.net", "wuzupmail.net", "xagloo.com", "xemaps.com", "xents.com",
		"xmaily.com", "xoxy.net", "yep.it", "yogamaven.com", "yuurok.com",
		"zehnminutenmail.de", "zippymail.info", "zoaxe.com", "zoemail.org",
	}
	m := make(map[string]bool, len(list))
	for _, d := range list {
		m[d] = true
	}
	return m
}()

var privacyRelayDomains = map[string]string{
	"simplelogin.com":           "SimpleLogin Alias Relay",
	"simplelogin.co":            "SimpleLogin Alias Relay",
	"simplelogin.fr":            "SimpleLogin Alias Relay",
	"slmail.me":                 "SimpleLogin Alias Relay",
	"aleeas.com":                "SimpleLogin Alias Relay",
	"passmail.net":              "Proton Pass Alias Relay",
	"passinbox.com":             "Proton Pass Alias Relay",
	"passfwd.com":               "Proton Pass Alias Relay",
	"addy.io":                   "Addy.io (AnonAddy) Relay",
	"anonaddy.com":              "AnonAddy Relay",
	"anonaddy.me":               "AnonAddy Relay",
	"duck.com":                  "DuckDuckGo Email Protection",
	"mozmail.com":               "Firefox Relay",
	"privaterelay.appleid.com":  "Apple Hide My Email",
	"relay.firefox.com":         "Firefox Relay",
	"erine.email":               "Erine Email Relay",
	"burnermail.io":             "BurnerMail Relay",
	"TrashMail.com":             "TrashMail Forwarding",
	"33mail.com":                "33Mail Alias",
	"cock.li":                   "Cock.li Anonymous Mail",
	"airmail.cc":                "Cock.li Anonymous Mail",
	"420blaze.it":               "Cock.li Anonymous Mail",
	"dnmx.org":                  "DNMX Darknet/Privacy Mail",
	"riseup.net":                "Riseup Privacy Collective",
	"systemli.org":              "Systemli Privacy Mail",
	"autistici.org":             "Autistici Privacy Mail",
	"disroot.org":               "Disroot Privacy Mail",
}

var freeMailProviders = map[string]string{
	"gmail.com":      "Google Gmail",
	"googlemail.com": "Google Gmail",
	"outlook.com":    "Microsoft Outlook",
	"hotmail.com":    "Microsoft Hotmail",
	"live.com":       "Microsoft Live",
	"msn.com":        "Microsoft MSN",
	"icloud.com":     "Apple iCloud",
	"me.com":         "Apple iCloud",
	"mac.com":        "Apple iCloud",
	"yahoo.com":      "Yahoo Mail",
	"ymail.com":      "Yahoo Mail",
	"proton.me":      "ProtonMail (Encrypted)",
	"protonmail.com": "ProtonMail (Encrypted)",
	"protonmail.ch":  "ProtonMail (Encrypted)",
	"pm.me":          "ProtonMail (Encrypted)",
	"tuta.com":       "Tuta (Encrypted)",
	"tutanota.com":   "Tuta (Encrypted)",
	"tutanota.de":    "Tuta (Encrypted)",
	"tutamail.com":   "Tuta (Encrypted)",
	"keemail.me":     "Tuta (Encrypted)",
	"fastmail.com":   "Fastmail",
	"fastmail.fm":    "Fastmail",
	"zohomail.com":   "Zoho Mail",
	"zoho.com":       "Zoho Mail",
	"gmx.com":        "GMX Mail",
	"gmx.de":         "GMX Mail",
	"web.de":         "WEB.DE",
	"yandex.ru":      "Yandex Mail",
	"yandex.com":     "Yandex Mail",
	"yandex.by":      "Yandex Mail",
	"yandex.kz":      "Yandex Mail",
	"ya.ru":          "Yandex Mail",
	"narod.ru":       "Yandex Mail",
	"mail.ru":        "VK Mail.ru",
	"inbox.ru":       "VK Mail.ru",
	"list.ru":        "VK Mail.ru",
	"bk.ru":          "VK Mail.ru",
	"internet.ru":    "VK Mail.ru",
	"xmail.ru":       "VK Mail.ru",
	"rambler.ru":     "Rambler Mail",
	"lenta.ru":       "Rambler Mail",
	"autorambler.ru": "Rambler Mail",
	"myrambler.ru":   "Rambler Mail",
	"ro.ru":          "Rambler Mail",
	"ukr.net":        "UKR.NET",
	"i.ua":           "I.UA",
	"meta.ua":        "Meta.ua",
	"aol.com":        "AOL Mail",
}

func canonicalizeEmail(raw string) (clean, canonical, local, domain, handleGuess, birthYear string, flags []string) {
	clean = strings.ToLower(strings.TrimSpace(raw))
	local, domain, _ = strings.Cut(clean, "@")
	baseLocal := local
	if plusIdx := strings.IndexByte(baseLocal, '+'); plusIdx > 0 {
		tag := baseLocal[plusIdx+1:]
		baseLocal = baseLocal[:plusIdx]
		flags = append(flags, fmt.Sprintf("Sub-addressing (+%s): underlying base mailbox %s@%s", tag, baseLocal, domain))
	}
	canonDomain := domain
	if canonDomain == "googlemail.com" {
		canonDomain = "gmail.com"
	}
	if canonDomain == "ya.ru" || canonDomain == "narod.ru" {
		canonDomain = "yandex.ru"
	}
	if canonDomain == "gmail.com" && strings.Contains(baseLocal, ".") {
		stripped := strings.ReplaceAll(baseLocal, ".", "")
		flags = append(flags, fmt.Sprintf("Gmail dot-aliasing: canonical identifier %s@gmail.com", stripped))
		baseLocal = stripped
	}
	if canonDomain == "yandex.ru" && strings.Contains(baseLocal, ".") {
		// On Yandex, dots and hyphens are interchangeable
		flags = append(flags, "Yandex aliasing: dots and hyphens resolve to the same mailbox ("+strings.ReplaceAll(baseLocal, ".", "-")+"@yandex.ru)")
	}
	canonical = baseLocal + "@" + canonDomain

	if m := reBirthYearInLocal.FindStringSubmatch(local); len(m) > 1 {
		birthYear = m[1]
	}
	// Candidate username from the local part
	h := local
	if plusIdx := strings.IndexByte(h, '+'); plusIdx > 0 {
		h = h[:plusIdx]
	}
	genericLocals := map[string]bool{
		"admin": true, "info": true, "support": true, "sales": true, "contact": true,
		"hello": true, "office": true, "security": true, "abuse": true, "noreply": true,
		"no-reply": true, "mail": true, "billing": true, "hr": true, "press": true,
	}
	if !genericLocals[h] && len(h) >= 3 && len(h) <= 32 {
		handleGuess = h
	}
	return
}

func analyzeEmailDomain(ctx context.Context, client *http.Client, domain string) EmailDomainPosture {
	p := EmailDomainPosture{
		Domain:       domain,
		IsDisposable: disposableDomainsSet[domain],
	}
	if rel, ok := privacyRelayDomains[domain]; ok {
		p.IsPrivacyRel = true
		p.Provider = rel
	}
	if fm, ok := freeMailProviders[domain]; ok {
		p.IsFreeMail = true
		if p.Provider == "" {
			p.Provider = fm
		}
	}

	if res, err := QueryDoH(ctx, client, domain, "MX", nil); err == nil && res != nil {
		for _, ans := range res.Answer {
			if ans.Type == 15 {
				fields := strings.Fields(strings.TrimSuffix(strings.ToLower(ans.Data), "."))
				host := fields[len(fields)-1]
				if host != "" && host != "." && host != "0" {
					p.MXHosts = appendUniqueStr(p.MXHosts, host)
				}
			}
		}
	}
	p.HasMX = len(p.MXHosts) > 0

	if p.Provider == "" && len(p.MXHosts) > 0 {
		joined := strings.Join(p.MXHosts, " ")
		switch {
		case strings.Contains(joined, "google.com") || strings.Contains(joined, "googlemail.com"):
			p.Provider = "Google Workspace (Corporate)"
		case strings.Contains(joined, "protection.outlook.com"):
			p.Provider = "Microsoft 365 / Exchange Online"
		case strings.Contains(joined, "yandex."):
			p.Provider = "Yandex 360 for Business"
		case strings.Contains(joined, "mail.ru") || strings.Contains(joined, "vk.com"):
			p.Provider = "VK WorkMail"
		case strings.Contains(joined, "protonmail.ch"):
			p.Provider = "ProtonMail Custom Domain"
		case strings.Contains(joined, "tutanota.de"):
			p.Provider = "Tuta Custom Domain"
		case strings.Contains(joined, "fastmail.com") || strings.Contains(joined, "messagingengine.com"):
			p.Provider = "Fastmail Custom Domain"
		case strings.Contains(joined, "zoho."):
			p.Provider = "Zoho Mail Custom Domain"
		case strings.Contains(joined, "icloud.com"):
			p.Provider = "Apple iCloud+ Custom Domain"
		case strings.Contains(joined, "route") && strings.Contains(joined, "cloudflare.net"):
			p.Provider = "Cloudflare Email Routing"
		case strings.Contains(joined, "simplelogin.co"):
			p.Provider = "SimpleLogin Custom Alias Domain"
			p.IsPrivacyRel = true
		case strings.Contains(joined, "anonaddy.me") || strings.Contains(joined, "addy.io"):
			p.Provider = "Addy.io Custom Alias Domain"
			p.IsPrivacyRel = true
		case strings.Contains(joined, "mimecast"):
			p.Provider = "Mimecast Secure Gateway"
		case strings.Contains(joined, "pphosted.com"):
			p.Provider = "Proofpoint Enterprise Gateway"
		default:
			p.Provider = "Self-Hosted / Custom MX (" + p.MXHosts[0] + ")"
		}
	}
	if p.Provider == "" {
		p.Provider = "No MX records (domain does not accept mail)"
	}

	if res, err := QueryDoH(ctx, client, domain, "TXT", nil); err == nil && res != nil {
		for _, ans := range res.Answer {
			txt := strings.Trim(ans.Data, `"`)
			if strings.HasPrefix(strings.ToLower(txt), "v=spf1") {
				p.SPFPolicy = truncateEllipsis(txt, 90)
			}
			// Check disposable status via external SPF/MX markers
			if strings.Contains(strings.ToLower(txt), "temp-mail") || strings.Contains(strings.ToLower(txt), "mailinator") {
				p.IsDisposable = true
			}
		}
	}
	if res, err := QueryDoH(ctx, client, "_dmarc."+domain, "TXT", nil); err == nil && res != nil {
		for _, ans := range res.Answer {
			txt := strings.Trim(ans.Data, `"`)
			if strings.HasPrefix(strings.ToLower(txt), "v=dmarc1") {
				p.DMARCPolicy = truncateEllipsis(txt, 90)
			}
		}
	}
	return p
}

func fetchGravatarIntel(ctx context.Context, client *http.Client, email string) GravatarIntel {
	sumMD5 := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email))))
	sumSHA := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	md5Hex := hex.EncodeToString(sumMD5[:])
	shaHex := hex.EncodeToString(sumSHA[:])

	out := GravatarIntel{
		MD5Hash:    md5Hex,
		SHA256Hash: shaHex,
	}

	// 1. Check the avatar directly (d=404 returns 404 when the email has no Gravatar)
	st, imgBytes, _, err := FetchBytes(ctx, client, "https://www.gravatar.com/avatar/"+md5Hex+"?d=404&s=256", nil, 512*1024)
	if err == nil && st == 200 && len(imgBytes) > 64 {
		out.Found = true
		imgHash := sha256.Sum256(imgBytes)
		out.AvatarSHA256 = hex.EncodeToString(imgHash[:16])
	}

	// 2. Gravatar JSON profile
	var prof struct {
		Entry []struct {
			ProfileURL      string `json:"profileUrl"`
			PreferredUser   string `json:"preferredUsername"`
			DisplayName     string `json:"displayName"`
			AboutMe         string `json:"aboutMe"`
			CurrentLocation string `json:"currentLocation"`
			Name            struct {
				Formatted string `json:"formatted"`
			} `json:"name"`
			Accounts []struct {
				Shortname string `json:"shortname"`
				Username  string `json:"username"`
				Display   string `json:"display"`
				URL       string `json:"url"`
			} `json:"accounts"`
			URLs []struct {
				Title string `json:"title"`
				Value string `json:"value"`
			} `json:"urls"`
			Currency []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"currency"`
		} `json:"entry"`
	}
	if st2, err2 := FetchJSON(ctx, client, "https://en.gravatar.com/"+md5Hex+".json", nil, &prof, 200); err2 == nil && st2 == 200 && len(prof.Entry) > 0 {
		e := prof.Entry[0]
		out.Found = true
		out.DisplayName = firstNonEmpty(e.DisplayName, e.PreferredUser)
		out.FullName = strings.TrimSpace(e.Name.Formatted)
		out.Location = strings.TrimSpace(e.CurrentLocation)
		out.Bio = strings.Join(strings.Fields(e.AboutMe), " ")
		out.ProfileURL = e.ProfileURL
		for _, acc := range e.Accounts {
			lbl := firstNonEmpty(acc.Username, acc.Display, acc.URL)
			if lbl != "" {
				out.LinkedHandles = appendUniqueStr(out.LinkedHandles, acc.Shortname+":"+lbl)
			}
		}
		for _, u := range e.URLs {
			if u.Value != "" {
				out.Websites = appendUniqueStr(out.Websites, u.Value)
			}
		}
		for _, c := range e.Currency {
			if c.Value != "" {
				out.Wallets = appendUniqueStr(out.Wallets, c.Type+":"+c.Value)
			}
		}
	}
	return out
}

func parseHKPMachineReadable(serverName, raw string) []PGPKeyEntry {
	var out []PGPKeyEntry
	var cur *PGPKeyEntry
	algoMap := map[string]string{
		"1": "RSA", "17": "DSA", "18": "ECDH", "19": "ECDSA", "22": "Ed25519",
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "pub:") {
			if cur != nil {
				out = append(out, *cur)
			}
			// pub:<keyid>:<algo>:<keylen>:<creationdate>:<expirationdate>:<flags>
			parts := strings.Split(line, ":")
			if len(parts) < 5 {
				cur = nil
				continue
			}
			algo := algoMap[parts[2]]
			if algo == "" {
				algo = "Algo#" + parts[2]
			}
			if parts[3] != "" {
				algo += "-" + parts[3]
			}
			created := ""
			if ts, err := strconv.ParseInt(parts[4], 10, 64); err == nil && ts > 0 {
				created = time.Unix(ts, 0).UTC().Format("2006-01-02")
			}
			expires := ""
			if len(parts) > 5 && parts[5] != "" {
				if ts, err := strconv.ParseInt(parts[5], 10, 64); err == nil && ts > 0 {
					expires = time.Unix(ts, 0).UTC().Format("2006-01-02")
				}
			}
			revoked := len(parts) > 6 && strings.Contains(parts[6], "r")
			cur = &PGPKeyEntry{
				Server:      serverName,
				KeyID:       strings.ToUpper(parts[1]),
				Algo:        algo,
				CreatedDate: created,
				ExpiresDate: expires,
				Revoked:     revoked,
			}
		} else if strings.HasPrefix(line, "uid:") && cur != nil {
			parts := strings.Split(line, ":")
			if len(parts) >= 2 {
				uidDec, err := url.QueryUnescape(parts[1])
				if err != nil {
					uidDec = parts[1]
				}
				uidDec = strings.TrimSpace(uidDec)
				if uidDec != "" {
					cur.UserIDs = appendUniqueStr(cur.UserIDs, uidDec)
				}
			}
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

func fetchPGPKeyservers(ctx context.Context, client *http.Client, email string) []PGPKeyEntry {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		keys []PGPKeyEntry
	)

	// 1. keys.openpgp.org VKS API (owner-verified keys only — zero spam)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		u := "https://keys.openpgp.org/vks/v1/by-email/" + url.PathEscape(email)
		st, body, _, err := FetchBytes(cctx, client, u, nil, 256*1024)
		if err == nil && st == 200 {
			for _, g := range parseArmoredGPGKeys(string(body)) {
				uids := g.UserIDs
				if len(uids) == 0 {
					uids = []string{email + " [VERIFIED VKS]"}
				}
				mu.Lock()
				keys = append(keys, PGPKeyEntry{
					Server:      "keys.openpgp.org [VERIFIED]",
					KeyID:       g.KeyID,
					Algo:        g.Algo,
					CreatedDate: g.CreatedDate,
					UserIDs:     uids,
				})
				mu.Unlock()
			}
		}
	}()

	// 2. api.protonmail.ch (official Proton PGP key directory)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		u := "https://api.protonmail.ch/pks/lookup?op=index&options=mr&search=" + url.QueryEscape(email)
		st, body, _, err := FetchBytes(cctx, client, u, nil, 128*1024)
		if err == nil && st == 200 {
			parsed := parseHKPMachineReadable("api.protonmail.ch [VERIFIED]", string(body))
			if len(parsed) > 0 {
				mu.Lock()
				keys = append(keys, parsed...)
				mu.Unlock()
			}
		}
	}()

	// 3. keyserver.ubuntu.com (filter out unsigned SKS spam: keep only non-revoked keys with an explicit email match in UserID, max 5)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		u := "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&exact=on&search=" + url.QueryEscape(email)
		st, body, _, err := FetchBytes(cctx, client, u, nil, 128*1024)
		if err == nil && st == 200 {
			parsed := parseHKPMachineReadable("keyserver.ubuntu.com", string(body))
			var clean []PGPKeyEntry
			lowMail := strings.ToLower(email)
			for _, k := range parsed {
				if k.Revoked || len(k.UserIDs) == 0 {
					continue
				}
				matched := false
				for _, uid := range k.UserIDs {
					if strings.Contains(strings.ToLower(uid), lowMail) {
						matched = true
						break
					}
				}
				if matched {
					clean = append(clean, k)
				}
			}
			sort.Slice(clean, func(i, j int) bool { return clean[i].CreatedDate > clean[j].CreatedDate })
			if len(clean) > 5 {
				clean = clean[:5]
			}
			if len(clean) > 0 {
				mu.Lock()
				keys = append(keys, clean...)
				mu.Unlock()
			}
		}
	}()

	wg.Wait()
	sort.Slice(keys, func(i, j int) bool {
		vi := strings.Contains(keys[i].Server, "VERIFIED")
		vj := strings.Contains(keys[j].Server, "VERIFIED")
		if vi != vj {
			return vi
		}
		return keys[i].CreatedDate > keys[j].CreatedDate
	})
	return keys
}

func fetchGitHubEmailExposure(ctx context.Context, client *http.Client, email string) GitHubEmailExposure {
	var out GitHubEmailExposure

	// 1. Search commits by author-email
	var commitRes struct {
		TotalCount int `json:"total_count"`
		Items      []struct {
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
			Commit struct {
				Author struct {
					Name string `json:"name"`
					Date string `json:"date"`
				} `json:"author"`
			} `json:"commit"`
			Author struct {
				Login string `json:"login"`
			} `json:"author"`
		} `json:"items"`
	}
	// Omit sort=author-date so GitHub best-match ranks real author repos above spam commits with forged 2060 dates
	u := "https://api.github.com/search/commits?q=author-email:" + url.QueryEscape(email) + "&per_page=20"
	st, err := FetchJSON(ctx, client, u, map[string]string{
		"Accept":     "application/vnd.github.cloak-preview+json",
		"User-Agent": curlUA,
	}, &commitRes, 200)
	if err == nil && st == 200 {
		out.TotalCommits = commitRes.TotalCount
		maxSaneDate := time.Now().UTC().Add(48 * time.Hour).Format("2006-01-02")
		var dates []string
		for _, it := range commitRes.Items {
			// Filter out forged spam commits with far-future dates (e.g., 2060-03-30)
			d10 := ""
			if len(it.Commit.Author.Date) >= 10 {
				d10 = it.Commit.Author.Date[:10]
			}
			if d10 != "" && (d10 > maxSaneDate || d10 < "1995-01-01") {
				continue
			}
			if it.Author.Login != "" {
				out.Logins = appendUniqueStr(out.Logins, it.Author.Login)
			}
			if n := strings.TrimSpace(it.Commit.Author.Name); n != "" {
				out.AuthorNames = appendUniqueStr(out.AuthorNames, n)
			}
			if it.Repository.FullName != "" && len(out.Repos) < 8 {
				out.Repos = appendUniqueStr(out.Repos, it.Repository.FullName)
			}
			if d10 != "" {
				dates = append(dates, d10)
			}
		}
		sort.Strings(dates)
		if len(dates) > 0 {
			out.FirstSeen = dates[0]
			out.LastSeen = dates[len(dates)-1]
		}
	}

	// 2. Search user profile by public email
	var userRes struct {
		TotalCount int `json:"total_count"`
		Items      []struct {
			Login string `json:"login"`
		} `json:"items"`
	}
	u2 := "https://api.github.com/search/users?q=" + url.QueryEscape(email+" in:email")
	if st2, err2 := FetchJSON(ctx, client, u2, map[string]string{
		"Accept":     "application/vnd.github+json",
		"User-Agent": curlUA,
	}, &userRes, 200); err2 == nil && st2 == 200 {
		for _, it := range userRes.Items {
			if it.Login != "" {
				out.Logins = appendUniqueStr(out.Logins, it.Login)
			}
		}
	}
	return out
}

func probeEmailRegistrations(ctx context.Context, client *http.Client, email, domain string) (hits []EmailServiceHit, breaches []string) {
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	addHit := func(h EmailServiceHit) {
		mu.Lock()
		hits = append(hits, h)
		mu.Unlock()
	}

	// 1. Mozilla Firefox Accounts (passive status check, sends no email)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var resp struct {
			Exists bool `json:"exists"`
		}
		st, err := PostJSON(cctx, client, "https://api.accounts.firefox.com/v1/account/status", map[string]string{"email": email}, nil, &resp, 200)
		if err == nil && st == 200 && resp.Exists {
			addHit(EmailServiceHit{
				Service:    "Mozilla / Firefox Account",
				Registered: true,
				Confidence: "CONFIRMED",
				Detail:     "Confirmed registration in Firefox Sync / Mozilla IAM",
			})
		}
	}()

	// 2. WordPress.com / Automattic auth-options (passive, sends no email)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var wp struct {
			Passwordless bool   `json:"passwordless"`
			EmailVerified bool  `json:"email_verified"`
			Error        string `json:"error"`
		}
		st, err := FetchJSON(cctx, client, "https://public-api.wordpress.com/rest/v1.1/users/"+url.PathEscape(email)+"/auth-options", nil, &wp, 200, 404)
		if err == nil && st == 200 && wp.Error == "" {
			det := fmt.Sprintf("email_verified:%v passwordless:%v", wp.EmailVerified, wp.Passwordless)
			addHit(EmailServiceHit{
				Service:    "WordPress.com",
				Registered: true,
				Confidence: "CONFIRMED",
				Detail:     det,
			})
		}
	}()

	// 3. Duolingo Public Lookup (returns username, real name, and signup date)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var duo struct {
			Users []struct {
				Username     string `json:"username"`
				Name         string `json:"name"`
				CreationDate int64  `json:"creationDate"`
				TotalXp      int    `json:"totalXp"`
				LearningLang string `json:"learningLanguage"`
			} `json:"users"`
		}
		st, err := FetchJSON(cctx, client, "https://www.duolingo.com/2017-06-30/users?email="+url.QueryEscape(email), nil, &duo, 200)
		if err == nil && st == 200 && len(duo.Users) > 0 {
			u := duo.Users[0]
			created := ""
			if u.CreationDate > 0 {
				created = time.Unix(u.CreationDate, 0).UTC().Format("2006-01-02")
			}
			det := strings.TrimSpace(fmt.Sprintf("name:%s xp:%d lang:%s", u.Name, u.TotalXp, u.LearningLang))
			addHit(EmailServiceHit{
				Service:    "Duolingo",
				Registered: true,
				Confidence: "CONFIRMED",
				Handle:     u.Username,
				CreatedAt:  created,
				Detail:     det,
				ProfileURL: "https://www.duolingo.com/profile/" + u.Username,
			})
		}
	}()

	// 4. Microsoft / Entra ID / Live Account (GetCredentialType — official SSO discovery, sends no notifications)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		var ms struct {
			Username       string `json:"Username"`
			IfExistsResult int    `json:"IfExistsResult"` // 0 = Exists, 1 = NotExist, 5 = Exists (different IDP), 6 = Exists (Both)
			ThrottleStatus int    `json:"ThrottleStatus"`
		}
		st, err := PostJSON(cctx, client, "https://login.microsoftonline.com/common/GetCredentialType", map[string]any{
			"Username": email,
		}, nil, &ms, 200)
		if err == nil && st == 200 && (ms.IfExistsResult == 0 || ms.IfExistsResult == 5 || ms.IfExistsResult == 6) {
			kind := "Microsoft Personal / Entra ID Account"
			if ms.IfExistsResult == 5 {
				kind = "Federated Corporate SSO (Entra ID)"
			}
			addHit(EmailServiceHit{
				Service:    "Microsoft / Entra ID",
				Registered: true,
				Confidence: "CONFIRMED",
				Detail:     kind,
			})
		}
	}()

	// 5. WebFinger (Mastodon / Fediverse / Nextcloud / Corporate SSO on the email domain)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var wf struct {
			Subject string   `json:"subject"`
			Aliases []string `json:"aliases"`
		}
		u := fmt.Sprintf("https://%s/.well-known/webfinger?resource=%s", domain, url.QueryEscape("acct:"+email))
		st, err := FetchJSON(cctx, client, u, map[string]string{"Accept": "application/jrd+json, application/json"}, &wf, 200)
		if err == nil && st == 200 && wf.Subject != "" {
			prof := ""
			if len(wf.Aliases) > 0 {
				prof = wf.Aliases[0]
			}
			addHit(EmailServiceHit{
				Service:    "WebFinger (" + domain + ")",
				Registered: true,
				Confidence: "CONFIRMED",
				Handle:     wf.Subject,
				ProfileURL: prof,
				Detail:     "Fediverse / Mastodon / Nextcloud / OpenID profile",
			})
		}
	}()

	// 6. Libravatar check (SHA256 / MD5 d=404)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		sum := sha256.Sum256([]byte(email))
		st, body, _, err := FetchBytes(cctx, client, "https://seccdn.libravatar.org/avatar/"+hex.EncodeToString(sum[:])+"?d=404", nil, 128*1024)
		if err == nil && st == 200 && len(body) > 64 {
			addHit(EmailServiceHit{
				Service:    "Libravatar",
				Registered: true,
				Confidence: "CONFIRMED",
				Detail:     "Published federated Libravatar avatar",
			})
		}
	}()

	// 7. GitLab public email search
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var rows []struct {
			Username string `json:"username"`
			Name     string `json:"name"`
			WebURL   string `json:"web_url"`
		}
		st, err := FetchJSON(cctx, client, "https://gitlab.com/api/v4/users?search="+url.QueryEscape(email), nil, &rows, 200)
		if err == nil && st == 200 && len(rows) > 0 {
			r := rows[0]
			addHit(EmailServiceHit{
				Service:    "GitLab",
				Registered: true,
				Confidence: "CONFIRMED",
				Handle:     r.Username,
				Detail:     "name:" + r.Name,
				ProfileURL: r.WebURL,
			})
		}
	}()

	// 8. XposedOrNot Open Breach Intelligence (free public breach OSINT API, no key required)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		st, body, _, err := FetchBytes(cctx, client, "https://api.xposedornot.com/v1/check-email/"+url.PathEscape(email), nil, 128*1024)
		if err == nil && st == 200 {
			// Format: {"breaches":[["Adobe","LinkedIn",...]]}
			var parsed struct {
				Breaches [][]string `json:"breaches"`
			}
			if json.Unmarshal(body, &parsed) == nil && len(parsed.Breaches) > 0 {
				mu.Lock()
				for _, grp := range parsed.Breaches {
					for _, b := range grp {
						breaches = appendUniqueStr(breaches, b)
					}
				}
				mu.Unlock()
			}
		}
	}()

	wg.Wait()
	return hits, breaches
}

func RunEmailOSINT(ctx context.Context, rawEmail string, proxy *ProxyConfig, timeout time.Duration, prog *ProgressUI) (EmailReport, error) {
	t0 := time.Now()
	trimmed := strings.TrimSpace(rawEmail)
	if !reStrictEmail.MatchString(trimmed) {
		return EmailReport{}, fmt.Errorf("invalid email syntax '%s'", rawEmail)
	}

	clean, canon, local, domain, handleGuess, birthYear, flags := canonicalizeEmail(trimmed)
	tunnelDesc := "Direct (--direct)"
	if proxy != nil {
		tunnelDesc = proxy.DisplayURL()
	}

	rep := EmailReport{
		InputEmail:      clean,
		CanonicalEmail:  canon,
		LocalPart:       local,
		BaseHandleGuess: handleGuess,
		BirthYearGuess:  birthYear,
		TimestampUTC:    time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		TunnelMode:      tunnelDesc,
		RiskFlags:       flags,
	}

	client := NewHTTPClient(proxy, maxDuration(timeout, 7*time.Second), false, true)
	defer client.CloseIdleConnections()

	var (
		wg       sync.WaitGroup
		servHits []EmailServiceHit
		breaches []string
	)

	wg.Add(5)
	go func() {
		defer wg.Done()
		if prog != nil {
			prog.UpdatePhase("mx", "checking MX/SPF/DMARC, relays, and disposable domains")
		}
		rep.DomainPosture = analyzeEmailDomain(ctx, client, domain)
		if prog != nil {
			prog.DonePhase("mx", rep.DomainPosture.Provider)
		}
	}()

	go func() {
		defer wg.Done()
		if prog != nil {
			prog.UpdatePhase("grav", "Gravatar avatar + JSON profile")
		}
		rep.Gravatar = fetchGravatarIntel(ctx, client, canon)
		if prog != nil {
			if rep.Gravatar.Found {
				prog.DonePhase("grav", firstNonEmpty(rep.Gravatar.DisplayName, "avatar found"))
			} else {
				prog.DonePhase("grav", "no profile found")
			}
		}
	}()

	go func() {
		defer wg.Done()
		if prog != nil {
			prog.UpdatePhase("pgp", "querying keys.openpgp.org / ubuntu / protonmail")
		}
		rep.PGPKeys = fetchPGPKeyservers(ctx, client, canon)
		if prog != nil {
			prog.DonePhase("pgp", fmt.Sprintf("keys: %d", len(rep.PGPKeys)))
		}
	}()

	go func() {
		defer wg.Done()
		if prog != nil {
			prog.UpdatePhase("gh", "searching GitHub commits and profile")
		}
		rep.GitHubExposure = fetchGitHubEmailExposure(ctx, client, canon)
		if prog != nil {
			prog.DonePhase("gh", fmt.Sprintf("commits: %d, accounts: %d", rep.GitHubExposure.TotalCommits, len(rep.GitHubExposure.Logins)))
		}
	}()

	go func() {
		defer wg.Done()
		if prog != nil {
			prog.UpdatePhase("services", "passive check of linked services and breach databases")
		}
		servHits, breaches = probeEmailRegistrations(ctx, client, canon, domain)
		if prog != nil {
			prog.DonePhase("services", fmt.Sprintf("services: %d, breaches: %d", len(servHits), len(breaches)))
		}
	}()

	wg.Wait()

	// Merge additional services from Gravatar, PGP, and GitHub into the unified Services list
	if rep.Gravatar.Found {
		servHits = append(servHits, EmailServiceHit{
			Service:    "Gravatar",
			Registered: true,
			Confidence: "CONFIRMED",
			Handle:     rep.Gravatar.DisplayName,
			Detail:     firstNonEmpty(rep.Gravatar.FullName, "MD5:"+rep.Gravatar.MD5Hash),
			ProfileURL: rep.Gravatar.ProfileURL,
		})
		if rep.Gravatar.FullName != "" {
			rep.DiscoveredNames = appendUniqueStr(rep.DiscoveredNames, rep.Gravatar.FullName)
		}
		if rep.Gravatar.DisplayName != "" {
			rep.DiscoveredNames = appendUniqueStr(rep.DiscoveredNames, rep.Gravatar.DisplayName)
		}
	}
	if len(rep.GitHubExposure.Logins) > 0 || rep.GitHubExposure.TotalCommits > 0 {
		servHits = append(servHits, EmailServiceHit{
			Service:    "GitHub",
			Registered: true,
			Confidence: "CONFIRMED",
			Handle:     strings.Join(rep.GitHubExposure.Logins, ", "),
			CreatedAt:  rep.GitHubExposure.FirstSeen,
			Detail:     fmt.Sprintf("commits:%d names:%s", rep.GitHubExposure.TotalCommits, strings.Join(rep.GitHubExposure.AuthorNames, ", ")),
		})
		rep.DiscoveredNames = appendUniqueStr(rep.DiscoveredNames, rep.GitHubExposure.AuthorNames...)
	}
	for _, k := range rep.PGPKeys {
		if strings.HasPrefix(k.Server, "api.protonmail.ch") {
			servHits = append(servHits, EmailServiceHit{
				Service:    "ProtonMail (PGP Directory)",
				Registered: true,
				Confidence: "CONFIRMED",
				CreatedAt:  k.CreatedDate,
				Detail:     fmt.Sprintf("Active Proton mailbox (%s, KeyID:%s)", k.Algo, k.KeyID),
			})
		}
		for _, uid := range k.UserIDs {
			// Extract name and alternate emails from UserID like "Ivan Petrov <ivan@corp.com>"
			for _, em := range reEmailInText.FindAllString(uid, 4) {
				low := strings.ToLower(em)
				if low != canon && low != clean {
					rep.AltEmails = appendUniqueStr(rep.AltEmails, low)
				}
			}
			namePart := strings.TrimSpace(strings.Split(uid, "<")[0])
			namePart = strings.TrimSpace(strings.Split(namePart, "(")[0])
			if namePart != "" && !strings.Contains(namePart, "@") {
				rep.DiscoveredNames = appendUniqueStr(rep.DiscoveredNames, namePart)
			}
		}
	}

	if rep.DomainPosture.IsDisposable {
		rep.RiskFlags = append(rep.RiskFlags, "WARNING: Disposable / temporary email domain (Burner Mail)")
	}
	if rep.DomainPosture.IsPrivacyRel {
		rep.RiskFlags = append(rep.RiskFlags, "Anonymizing email relay/alias ("+rep.DomainPosture.Provider+")")
	}
	if !rep.DomainPosture.HasMX {
		rep.RiskFlags = append(rep.RiskFlags, "Domain "+domain+" has no MX records (undeliverable address)")
	}
	if len(breaches) > 0 {
		rep.RiskFlags = append(rep.RiskFlags, fmt.Sprintf("Email appears in %d known database breaches", len(breaches)))
	}

	sort.Slice(servHits, func(i, j int) bool {
		return servHits[i].Service < servHits[j].Service
	})
	rep.Services = servHits
	rep.Breaches = breaches

	// Follow-up recon pivots
	for _, lg := range rep.GitHubExposure.Logins {
		rep.Pivots = appendUniqueStr(rep.Pivots, "git:"+lg, "nick:"+lg)
	}
	for _, s := range rep.Services {
		if s.Handle != "" && !strings.Contains(s.Handle, ":") && !strings.Contains(s.Handle, ",") {
			rep.Pivots = appendUniqueStr(rep.Pivots, "nick:"+s.Handle)
		}
	}
	if rep.BaseHandleGuess != "" {
		rep.Pivots = appendUniqueStr(rep.Pivots, "nick:"+rep.BaseHandleGuess)
	}
	for _, alt := range rep.AltEmails {
		rep.Pivots = appendUniqueStr(rep.Pivots, "email:"+alt)
	}
	if !rep.DomainPosture.IsFreeMail && !rep.DomainPosture.IsDisposable && !rep.DomainPosture.IsPrivacyRel {
		rep.Pivots = appendUniqueStr(rep.Pivots, "site:"+domain)
	}
	for _, w := range rep.Gravatar.Wallets {
		if _, addr, ok := strings.Cut(w, ":"); ok && addr != "" {
			rep.Pivots = appendUniqueStr(rep.Pivots, "wallet:"+addr)
		}
	}

	rep.DurationMS = time.Since(t0).Milliseconds()
	return rep, nil
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func RenderEmailReport(w io.Writer, rep EmailReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "OK"
	if rep.DomainPosture.IsDisposable || len(rep.Breaches) >= 3 {
		badge = "HIGH"
	} else if rep.DomainPosture.IsPrivacyRel || len(rep.Breaches) > 0 {
		badge = "WARN"
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  Email: %s   Services: %s   PGP Keys: %s   Breaches: %s   Time: %.1f s",
		st.Badge(badge),
		st.BoldWhite(rep.InputEmail),
		st.BoldWhite(strconv.Itoa(len(rep.Services))),
		st.BoldWhite(strconv.Itoa(len(rep.PGPKeys))),
		st.BoldWhite(strconv.Itoa(len(rep.Breaches))),
		float64(rep.DurationMS)/1000.0,
	))
	if rep.CanonicalEmail != rep.InputEmail {
		head = append(head, fmt.Sprintf("Canonical Mailbox: %s", st.BoldWhite(rep.CanonicalEmail)))
	}
	head = append(head, fmt.Sprintf("Mail Gateway: %s   OPSEC: %s", st.Text(rep.DomainPosture.Provider), st.Muted(rep.TunnelMode)))
	if len(rep.DiscoveredNames) > 0 {
		head = append(head, fmt.Sprintf("Discovered Names: %s", st.BoldWhite(strings.Join(rep.DiscoveredNames, " · "))))
	}
	if len(rep.AltEmails) > 0 {
		head = append(head, fmt.Sprintf("Linked Emails (PGP): %s", st.BoldWhite(strings.Join(rep.AltEmails, ", "))))
	}
	if rep.BirthYearGuess != "" || rep.BaseHandleGuess != "" {
		head = append(head, fmt.Sprintf("Address Morphology: handle=%s  possible_year=%s",
			firstNonEmpty(rep.BaseHandleGuess, "—"),
			firstNonEmpty(rep.BirthYearGuess, "—"),
		))
	}

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("EMAIL RECON REPORT (EMAIL IDENTITY OSINT)"), head, width, st.Dim)

	sec := 0
	nextSec := func() string {
		sec++
		return fmt.Sprintf("%02d", sec)
	}

	if len(rep.RiskFlags) > 0 {
		printSectionHeader(w, st, nextSec(), "Identity Signals, Aliases & Anti-Fraud Flags", width)
		for _, fl := range rep.RiskFlags {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("•"), st.Text(fl))
		}
	}

	printSectionHeader(w, st, nextSec(), fmt.Sprintf("Confirmed Service Links (%d)", len(rep.Services)), width)
	if len(rep.Services) == 0 {
		fmt.Fprintf(w, "  %s\n", st.Muted("No direct registrations detected in the queried public sources."))
	} else {
		var rows [][]string
		for _, s := range rep.Services {
			rows = append(rows, []string{
				st.Badge("FOUND"),
				st.Bold(s.Service),
				firstNonEmpty(s.Handle, "—"),
				firstNonEmpty(s.CreatedAt, "—"),
				strings.TrimSpace(s.Detail + " " + s.ProfileURL),
			})
		}
		printTable(w, st, []colSpec{
			{Title: "Status", Width: 9},
			{Title: "Service", Width: 24},
			{Title: "Login / Handle", Width: 20},
			{Title: "Date", Width: 11},
			{Title: "Details / Artifacts", Width: maxInt(28, width-78)},
		}, rows, width)
	}

	if rep.Gravatar.Found || rep.GitHubExposure.TotalCommits > 0 || len(rep.GitHubExposure.Logins) > 0 {
		printSectionHeader(w, st, nextSec(), "Gravatar & Git Commit Exposure", width)
		var kv []kvPair
		kv = append(kv, kvPair{Key: "Gravatar MD5", Val: rep.Gravatar.MD5Hash})
		if rep.Gravatar.Found {
			kv = append(kv,
				kvPair{Key: "Gravatar Name / Loc", Val: strings.TrimSpace(rep.Gravatar.DisplayName + " " + rep.Gravatar.FullName + " · " + rep.Gravatar.Location)},
				kvPair{Key: "Image SHA-256", Val: rep.Gravatar.AvatarSHA256},
				kvPair{Key: "Gravatar Bio", Val: rep.Gravatar.Bio},
				kvPair{Key: "Linked Socials", Val: strings.Join(rep.Gravatar.LinkedHandles, ", ")},
				kvPair{Key: "Profile Websites", Val: strings.Join(rep.Gravatar.Websites, ", ")},
				kvPair{Key: "Crypto Wallets", Val: strings.Join(rep.Gravatar.Wallets, ", ")},
			)
		}
		if rep.GitHubExposure.TotalCommits > 0 || len(rep.GitHubExposure.Logins) > 0 {
			kv = append(kv,
				kvPair{Key: "GitHub Accounts", Val: strings.Join(rep.GitHubExposure.Logins, ", ")},
				kvPair{Key: "Commits with Email", Val: fmt.Sprintf("%d (activity: %s .. %s)", rep.GitHubExposure.TotalCommits, firstNonEmpty(rep.GitHubExposure.FirstSeen, "?"), firstNonEmpty(rep.GitHubExposure.LastSeen, "?"))},
				kvPair{Key: "Git Author Names", Val: strings.Join(rep.GitHubExposure.AuthorNames, " · ")},
				kvPair{Key: "Exposed Repositories", Val: strings.Join(rep.GitHubExposure.Repos, ", ")},
			)
		}
		printKV(w, st, kv, 24, width)
	}

	if len(rep.PGPKeys) > 0 {
		printSectionHeader(w, st, nextSec(), fmt.Sprintf("Public Cryptographic PGP Keys (%d)", len(rep.PGPKeys)), width)
		var rows [][]string
		for _, k := range rep.PGPKeys {
			stTxt := k.CreatedDate
			if k.Revoked {
				stTxt += " [REVOKED]"
			} else if k.ExpiresDate != "" {
				stTxt += " → " + k.ExpiresDate
			}
			rows = append(rows, []string{
				st.Muted(k.Server),
				st.BoldWhite(truncateEllipsis(k.KeyID, 20)),
				k.Algo,
				stTxt,
				strings.Join(k.UserIDs, " | "),
			})
		}
		printTable(w, st, []colSpec{
			{Title: "Keyserver", Width: 20},
			{Title: "Fingerprint / KeyID", Width: 20},
			{Title: "Algorithm", Width: 12},
			{Title: "Issued / Expires", Width: 22},
			{Title: "User IDs (Names & Linked Addresses)", Width: maxInt(24, width-88)},
		}, rows, width)
	}

	if len(rep.Breaches) > 0 {
		printSectionHeader(w, st, nextSec(), fmt.Sprintf("Detected Database Breaches (%d)", len(rep.Breaches)), width)
		fmt.Fprintf(w, "  %s\n", st.Text(strings.Join(rep.Breaches, " · ")))
	}

	printSectionHeader(w, st, nextSec(), "Mail Domain Infrastructure", width)
	printKV(w, st, []kvPair{
		{Key: "Domain / Provider", Val: rep.DomainPosture.Domain + " — " + rep.DomainPosture.Provider},
		{Key: "Disposable / Relay", Val: fmt.Sprintf("disposable:%v  privacy_relay:%v  freemail:%v", rep.DomainPosture.IsDisposable, rep.DomainPosture.IsPrivacyRel, rep.DomainPosture.IsFreeMail)},
		{Key: "MX Servers", Val: strings.Join(rep.DomainPosture.MXHosts, ", ")},
		{Key: "SPF Policy", Val: rep.DomainPosture.SPFPolicy},
		{Key: "DMARC Policy", Val: rep.DomainPosture.DMARCPolicy},
	}, 24, width)

	if len(rep.Pivots) > 0 {
		printSectionHeader(w, st, nextSec(), "Suggested OSINT Pivots", width)
		for _, pv := range rep.Pivots {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("→"), st.Text(pv))
		}
	}
	fmt.Fprintln(w)
}
