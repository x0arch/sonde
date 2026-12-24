package modules

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"github.com/x0arch/sonde/internal/netx"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func randomCanaryUsername() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "xzq9fp" + hex.EncodeToString(b[:]) + "7k"
}

func extractMetaContent(bodyStr string) (title, desc string) {
	if m := reOGTitle.FindStringSubmatch(bodyStr); len(m) > 1 {
		title = strings.TrimSpace(html.UnescapeString(m[1]))
	} else if m := reOGTitleRev.FindStringSubmatch(bodyStr); len(m) > 1 {
		title = strings.TrimSpace(html.UnescapeString(m[1]))
	} else if m := reHTMLTitleTag.FindStringSubmatch(bodyStr); len(m) > 1 {
		title = strings.TrimSpace(html.UnescapeString(StripANSI(m[1])))
		title = strings.Join(strings.Fields(title), " ")
	}
	if m := reOGDesc.FindStringSubmatch(bodyStr); len(m) > 1 {
		desc = strings.TrimSpace(html.UnescapeString(m[1]))
	} else if m := reOGDescRev.FindStringSubmatch(bodyStr); len(m) > 1 {
		desc = strings.TrimSpace(html.UnescapeString(m[1]))
	}
	desc = strings.Join(strings.Fields(desc), " ")
	return truncateEllipsis(title, 90), truncateEllipsis(desc, 160)
}

func extractEmailsAndLinksFromBio(text, siteHost string) (emails, links []string) {
	if text == "" {
		return nil, nil
	}
	seenE := map[string]bool{}
	for _, m := range reEmailInText.FindAllString(text, 8) {
		low := strings.ToLower(m)
		if strings.HasSuffix(low, ".png") || strings.HasSuffix(low, ".jpg") || strings.HasSuffix(low, ".svg") {
			continue
		}
		if !seenE[low] {
			seenE[low] = true
			emails = append(emails, low)
		}
	}
	seenL := map[string]bool{}
	for _, u := range reURLInText.FindAllString(text, 10) {
		u = strings.TrimRight(u, ".,;)'\">]")
		parsed, err := url.Parse(u)
		if err != nil || parsed.Host == "" {
			continue
		}
		h := strings.ToLower(parsed.Hostname())
		if siteHost != "" && (h == siteHost || strings.HasSuffix(h, "."+siteHost)) {
			continue
		}
		if strings.Contains(h, "w3.org") || strings.Contains(h, "schema.org") || strings.Contains(h, "cloudflare") || strings.Contains(h, "gravatar.com") || strings.Contains(h, "avatars.githubusercontent") {
			continue
		}
		if !seenL[u] {
			seenL[u] = true
			links = append(links, u)
		}
	}
	return emails, links
}

func probeSpecialNickSite(ctx context.Context, client *http.Client, spec NickSiteSpec, username string) (*NickHit, bool, error) {
	t0 := time.Now()
	uEsc := url.PathEscape(username)
	profURL := fmt.Sprintf(spec.ProfileURL, username)

	switch spec.SpecialKey {
	case "github":
		var data struct {
			Login       string `json:"login"`
			Name        string `json:"name"`
			Bio         string `json:"bio"`
			Company     string `json:"company"`
			Blog        string `json:"blog"`
			Location    string `json:"location"`
			Email       string `json:"email"`
			Twitter     string `json:"twitter_username"`
			PublicRepos int    `json:"public_repos"`
			Followers   int    `json:"followers"`
			CreatedAt   string `json:"created_at"`
			AvatarURL   string `json:"avatar_url"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://api.github.com/users/"+uEsc, map[string]string{
			"Accept":     "application/vnd.github+json",
			"User-Agent": netx.CurlUA,
		}, &data, 200, 404)
		if err != nil {
			return nil, false, err
		}
		if st == 404 || data.Login == "" {
			return nil, false, nil
		}
		hit := &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(data.Name),
			Bio:         strings.Join(strings.Fields(data.Bio), " "),
			Location:    strings.TrimSpace(data.Location),
			AvatarURL:   data.AvatarURL,
			Stats:       fmt.Sprintf("repos:%d followers:%d", data.PublicRepos, data.Followers),
			LatencyMS:   time.Since(t0).Milliseconds(),
		}
		if len(data.CreatedAt) >= 10 {
			hit.CreatedAt = data.CreatedAt[:10]
		}
		if data.Company != "" {
			hit.Stats += " org:" + strings.TrimSpace(data.Company)
		}
		if b := strings.TrimSpace(data.Blog); b != "" {
			if !strings.HasPrefix(b, "http") {
				b = "https://" + b
			}
			hit.Links = append(hit.Links, b)
		}
		if data.Email != "" {
			hit.Emails = append(hit.Emails, strings.ToLower(strings.TrimSpace(data.Email)))
		}
		if data.Twitter != "" {
			hit.Proofs = append(hit.Proofs, "x/twitter:@"+data.Twitter)
		}
		em, ln := extractEmailsAndLinksFromBio(data.Bio, "github.com")
		hit.Emails = appendUniqueStr(hit.Emails, em...)
		hit.Links = appendUniqueStr(hit.Links, ln...)
		return hit, false, nil

	case "gitlab":
		var rows []struct {
			ID        int    `json:"id"`
			Username  string `json:"username"`
			Name      string `json:"name"`
			State     string `json:"state"`
			AvatarURL string `json:"avatar_url"`
			WebURL    string `json:"web_url"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://gitlab.com/api/v4/users?username="+url.QueryEscape(username), nil, &rows, 200)
		if err != nil || st != 200 {
			return nil, false, err
		}
		if len(rows) == 0 || !strings.EqualFold(rows[0].Username, username) {
			return nil, false, nil
		}
		r := rows[0]
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         firstNonEmpty(r.WebURL, profURL),
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(r.Name),
			AvatarURL:   r.AvatarURL,
			Stats:       fmt.Sprintf("id:%d state:%s", r.ID, r.State),
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "keybase":
		var kb struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
			Them []struct {
				Basics struct {
					Username string `json:"username"`
					Ctime    int64  `json:"ctime"`
				} `json:"basics"`
				Profile struct {
					FullName string `json:"full_name"`
					Location string `json:"location"`
					Bio      string `json:"bio"`
				} `json:"profile"`
				ProofsSummary struct {
					All []struct {
						ProofType  string `json:"proof_type"`
						Nametag    string `json:"nametag"`
						ServiceURL string `json:"service_url"`
					} `json:"all"`
				} `json:"proofs_summary"`
				PublicKeys struct {
					Primary struct {
						KeyFingerprint string `json:"key_fingerprint"`
					} `json:"primary"`
				} `json:"public_keys"`
			} `json:"them"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://keybase.io/_/api/1.0/user/lookup.json?usernames="+url.QueryEscape(username), nil, &kb, 200)
		if err != nil || st != 200 {
			return nil, false, err
		}
		if kb.Status.Code != 0 || len(kb.Them) == 0 || kb.Them[0].Basics.Username == "" {
			return nil, false, nil
		}
		u := kb.Them[0]
		hit := &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(u.Profile.FullName),
			Bio:         strings.Join(strings.Fields(u.Profile.Bio), " "),
			Location:    strings.TrimSpace(u.Profile.Location),
			LatencyMS:   time.Since(t0).Milliseconds(),
		}
		if u.Basics.Ctime > 0 {
			hit.CreatedAt = time.Unix(u.Basics.Ctime, 0).UTC().Format("2006-01-02")
		}
		if fp := strings.TrimSpace(u.PublicKeys.Primary.KeyFingerprint); fp != "" && len(fp) >= 16 {
			hit.Stats = "PGP:" + strings.ToUpper(fp[len(fp)-16:])
		}
		for _, p := range u.ProofsSummary.All {
			hit.Proofs = appendUniqueStr(hit.Proofs, fmt.Sprintf("%s:%s", p.ProofType, p.Nametag))
			if p.ServiceURL != "" {
				hit.Links = appendUniqueStr(hit.Links, p.ServiceURL)
			}
		}
		return hit, false, nil

	case "reddit":
		var rd struct {
			Data struct {
				Name         string  `json:"name"`
				CreatedUTC   float64 `json:"created_utc"`
				LinkKarma    int     `json:"link_karma"`
				CommentKarma int     `json:"comment_karma"`
				IsSuspended  bool    `json:"is_suspended"`
				Subreddit    struct {
					Title             string `json:"title"`
					PublicDescription string `json:"public_description"`
				} `json:"subreddit"`
			} `json:"data"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://www.reddit.com/user/"+uEsc+"/about.json", map[string]string{
			"User-Agent": "sonde-osint/1.0 (passive lookup)",
		}, &rd, 200, 404)
		if err != nil {
			return nil, false, err
		}
		if st == 404 || rd.Data.Name == "" || rd.Data.IsSuspended {
			return nil, st == 200, nil
		}
		hit := &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(rd.Data.Subreddit.Title),
			Bio:         strings.Join(strings.Fields(rd.Data.Subreddit.PublicDescription), " "),
			Stats:       fmt.Sprintf("karma:%d+%d", rd.Data.LinkKarma, rd.Data.CommentKarma),
			LatencyMS:   time.Since(t0).Milliseconds(),
		}
		if rd.Data.CreatedUTC > 0 {
			hit.CreatedAt = time.Unix(int64(rd.Data.CreatedUTC), 0).UTC().Format("2006-01-02")
		}
		em, ln := extractEmailsAndLinksFromBio(hit.Bio, "reddit.com")
		hit.Emails = appendUniqueStr(hit.Emails, em...)
		hit.Links = appendUniqueStr(hit.Links, ln...)
		return hit, false, nil

	case "telegram":
		// Telegram always returns 200 for https://t.me/<any_nick>
		// A real account/channel/bot is distinguished ONLY by the tgme_page_title block in HTML.
		st, body, _, err := netx.FetchBytes(ctx, client, profURL, nil, 256*1024)
		if err != nil || st != 200 {
			return nil, false, err
		}
		s := string(body)
		reTGTitle := regexp.MustCompile(`(?is)<div class="tgme_page_title"[^>]*>\s*<span[^>]*>(.*?)</span>`)
		m := reTGTitle.FindStringSubmatch(s)
		if len(m) < 2 {
			return nil, true, nil // classic HTTP 200 false positive filtered out
		}
		disp := strings.TrimSpace(html.UnescapeString(StripANSI(regexp.MustCompile(`<[^>]+>`).ReplaceAllString(m[1], ""))))
		if disp == "" {
			return nil, true, nil
		}
		var desc, extra string
		if md := regexp.MustCompile(`(?is)<div class="tgme_page_description[^"]*"[^>]*>(.*?)</div>`).FindStringSubmatch(s); len(md) > 1 {
			clean := regexp.MustCompile(`(?i)<br\s*/?>`).ReplaceAllString(md[1], " ")
			clean = regexp.MustCompile(`<[^>]+>`).ReplaceAllString(clean, "")
			desc = strings.Join(strings.Fields(html.UnescapeString(clean)), " ")
		}
		if me := regexp.MustCompile(`(?is)<div class="tgme_page_extra"[^>]*>(.*?)</div>`).FindStringSubmatch(s); len(me) > 1 {
			extra = strings.Join(strings.Fields(html.UnescapeString(regexp.MustCompile(`<[^>]+>`).ReplaceAllString(me[1], ""))), " ")
		}
		kind := "user"
		lowExtra := strings.ToLower(extra)
		switch {
		case strings.HasSuffix(strings.ToLower(username), "bot"):
			kind = "bot"
		case strings.Contains(lowExtra, "subscriber"):
			kind = "channel (" + extra + ")"
		case strings.Contains(lowExtra, "member"):
			kind = "group (" + extra + ")"
		}
		em, ln := extractEmailsAndLinksFromBio(desc, "t.me")
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: disp,
			Bio:         truncateEllipsis(desc, 160),
			Stats:       kind,
			Emails:      em,
			Links:       ln,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "steam":
		st, body, _, err := netx.FetchBytes(ctx, client, "https://steamcommunity.com/id/"+uEsc+"?xml=1", nil, 256*1024)
		if err != nil || st != 200 {
			return nil, false, err
		}
		if bytesContainsCI(body, "The specified profile could not be found") {
			return nil, true, nil
		}
		var x struct {
			SteamID64   string `xml:"steamID64"`
			SteamID     string `xml:"steamID"`
			RealName    string `xml:"realname"`
			Location    string `xml:"location"`
			MemberSince string `xml:"memberSince"`
			Summary     string `xml:"summary"`
		}
		if xml.Unmarshal(body, &x) != nil || strings.TrimSpace(x.SteamID64) == "" {
			return nil, false, nil
		}
		cleanSum := regexp.MustCompile(`<[^>]+>`).ReplaceAllString(x.Summary, " ")
		cleanSum = strings.Join(strings.Fields(html.UnescapeString(cleanSum)), " ")
		em, ln := extractEmailsAndLinksFromBio(cleanSum, "steamcommunity.com")
		memberDate := strings.TrimSpace(x.MemberSince)
		if t, perr := time.Parse("January 2, 2006", memberDate); perr == nil {
			memberDate = t.Format("2006-01-02")
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: firstNonEmpty(strings.TrimSpace(x.RealName), strings.TrimSpace(x.SteamID)),
			Bio:         truncateEllipsis(cleanSum, 150),
			Location:    strings.TrimSpace(x.Location),
			CreatedAt:   memberDate,
			Stats:       "steamID64:" + strings.TrimSpace(x.SteamID64),
			Emails:      em,
			Links:       ln,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "hn":
		var hn struct {
			ID      string `json:"id"`
			Created int64  `json:"created"`
			Karma   int    `json:"karma"`
			About   string `json:"about"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://hacker-news.firebaseio.com/v0/user/"+uEsc+".json", nil, &hn, 200)
		if err != nil || st != 200 || hn.ID == "" {
			return nil, st == 200 && hn.ID == "", err
		}
		cleanAbout := regexp.MustCompile(`<[^>]+>`).ReplaceAllString(html.UnescapeString(hn.About), " ")
		cleanAbout = strings.Join(strings.Fields(cleanAbout), " ")
		em, ln := extractEmailsAndLinksFromBio(cleanAbout, "ycombinator.com")
		created := ""
		if hn.Created > 0 {
			created = time.Unix(hn.Created, 0).UTC().Format("2006-01-02")
		}
		return &NickHit{
			Site:       spec.Name,
			Category:   spec.Category,
			URL:        profURL,
			Status:     200,
			Confidence: "HIGH",
			Bio:        truncateEllipsis(cleanAbout, 160),
			CreatedAt:  created,
			Stats:      fmt.Sprintf("karma:%d", hn.Karma),
			Emails:     em,
			Links:      ln,
			LatencyMS:  time.Since(t0).Milliseconds(),
		}, false, nil

	case "codeforces":
		var cf struct {
			Status string `json:"status"`
			Result []struct {
				Handle           string `json:"handle"`
				FirstName        string `json:"firstName"`
				LastName         string `json:"lastName"`
				Country          string `json:"country"`
				City             string `json:"city"`
				Organization     string `json:"organization"`
				Rank             string `json:"rank"`
				Rating           int    `json:"rating"`
				RegistrationTime int64  `json:"registrationTimeSeconds"`
			} `json:"result"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://codeforces.com/api/user.info?handles="+url.QueryEscape(username), nil, &cf, 200, 400)
		if err != nil {
			return nil, false, err
		}
		if st != 200 || cf.Status != "OK" || len(cf.Result) == 0 {
			return nil, false, nil
		}
		u := cf.Result[0]
		fullName := strings.TrimSpace(u.FirstName + " " + u.LastName)
		loc := strings.Trim(strings.Join(filterNonEmpty(u.City, u.Country), ", "), ", ")
		created := ""
		if u.RegistrationTime > 0 {
			created = time.Unix(u.RegistrationTime, 0).UTC().Format("2006-01-02")
		}
		stats := fmt.Sprintf("rating:%d %s", u.Rating, u.Rank)
		if u.Organization != "" {
			stats += " org:" + u.Organization
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: fullName,
			Location:    loc,
			CreatedAt:   created,
			Stats:       strings.TrimSpace(stats),
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "devto":
		var dv struct {
			Username        string `json:"username"`
			Name            string `json:"name"`
			Summary         string `json:"summary"`
			Location        string `json:"location"`
			JoinedAt        string `json:"joined_at"`
			TwitterUsername string `json:"twitter_username"`
			GithubUsername  string `json:"github_username"`
			WebsiteURL      string `json:"website_url"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://dev.to/api/users/by_username?url="+url.QueryEscape(username), nil, &dv, 200, 404)
		if err != nil || st == 404 || dv.Username == "" {
			return nil, false, err
		}
		hit := &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(dv.Name),
			Bio:         strings.Join(strings.Fields(dv.Summary), " "),
			Location:    strings.TrimSpace(dv.Location),
			CreatedAt:   strings.TrimSpace(dv.JoinedAt),
			LatencyMS:   time.Since(t0).Milliseconds(),
		}
		if dv.WebsiteURL != "" {
			hit.Links = append(hit.Links, dv.WebsiteURL)
		}
		if dv.GithubUsername != "" {
			hit.Proofs = append(hit.Proofs, "github:"+dv.GithubUsername)
		}
		if dv.TwitterUsername != "" {
			hit.Proofs = append(hit.Proofs, "x/twitter:@"+dv.TwitterUsername)
		}
		return hit, false, nil

	case "chess":
		var ch struct {
			Username  string `json:"username"`
			Name      string `json:"name"`
			Location  string `json:"location"`
			Country   string `json:"country"`
			Joined    int64  `json:"joined"`
			Followers int    `json:"followers"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://api.chess.com/pub/player/"+strings.ToLower(uEsc), nil, &ch, 200, 404)
		if err != nil || st == 404 || ch.Username == "" {
			return nil, false, err
		}
		loc := strings.TrimSpace(ch.Location)
		if ch.Country != "" {
			parts := strings.Split(strings.TrimRight(ch.Country, "/"), "/")
			cc := parts[len(parts)-1]
			if len(cc) == 2 {
				if loc != "" {
					loc += " (" + cc + ")"
				} else {
					loc = cc
				}
			}
		}
		created := ""
		if ch.Joined > 0 {
			created = time.Unix(ch.Joined, 0).UTC().Format("2006-01-02")
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(ch.Name),
			Location:    loc,
			CreatedAt:   created,
			Stats:       fmt.Sprintf("followers:%d", ch.Followers),
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "lichess":
		var lc struct {
			ID        string `json:"id"`
			Username  string `json:"username"`
			CreatedAt int64  `json:"createdAt"`
			Disabled  bool   `json:"disabled"`
			Count     struct {
				All int `json:"all"`
			} `json:"count"`
			Profile struct {
				Country  string `json:"country"`
				Location string `json:"location"`
				Bio      string `json:"bio"`
				RealName string `json:"realName"`
				Links    string `json:"links"`
			} `json:"profile"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://lichess.org/api/user/"+uEsc, nil, &lc, 200, 404)
		if err != nil || st == 404 || lc.ID == "" || lc.Disabled {
			return nil, false, err
		}
		created := ""
		if lc.CreatedAt > 0 {
			created = time.UnixMilli(lc.CreatedAt).UTC().Format("2006-01-02")
		}
		loc := strings.Trim(strings.Join(filterNonEmpty(lc.Profile.Location, lc.Profile.Country), ", "), ", ")
		_, ln := extractEmailsAndLinksFromBio(lc.Profile.Bio+" "+lc.Profile.Links, "lichess.org")
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(lc.Profile.RealName),
			Bio:         strings.Join(strings.Fields(lc.Profile.Bio), " "),
			Location:    loc,
			CreatedAt:   created,
			Stats:       fmt.Sprintf("games:%d", lc.Count.All),
			Links:       ln,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "bsky":
		actor := strings.ToLower(username) + ".bsky.social"
		var bs struct {
			DID            string `json:"did"`
			Handle         string `json:"handle"`
			DisplayName    string `json:"displayName"`
			Description    string `json:"description"`
			FollowersCount int    `json:"followersCount"`
			PostsCount     int    `json:"postsCount"`
			CreatedAt      string `json:"createdAt"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor="+url.QueryEscape(actor), nil, &bs, 200, 400)
		if err != nil || st != 200 || bs.DID == "" {
			return nil, false, err
		}
		created := ""
		if len(bs.CreatedAt) >= 10 {
			created = bs.CreatedAt[:10]
		}
		em, ln := extractEmailsAndLinksFromBio(bs.Description, "bsky.app")
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(bs.DisplayName),
			Bio:         strings.Join(strings.Fields(bs.Description), " "),
			CreatedAt:   created,
			Stats:       fmt.Sprintf("posts:%d followers:%d", bs.PostsCount, bs.FollowersCount),
			Emails:      em,
			Links:       ln,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "modrinth":
		var mr struct {
			Username string `json:"username"`
			Name     string `json:"name"`
			Bio      string `json:"bio"`
			Created  string `json:"created"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://api.modrinth.com/v2/user/"+uEsc, nil, &mr, 200, 404)
		if err != nil || st == 404 || mr.Username == "" {
			return nil, false, err
		}
		created := ""
		if len(mr.Created) >= 10 {
			created = mr.Created[:10]
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(mr.Name),
			Bio:         strings.Join(strings.Fields(mr.Bio), " "),
			CreatedAt:   created,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "aur":
		var aur struct {
			ResultCount int `json:"resultcount"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://aur.archlinux.org/rpc/v5/search/"+url.PathEscape(username)+"?by=maintainer", nil, &aur, 200)
		if err != nil || st != 200 || aur.ResultCount == 0 {
			return nil, false, err
		}
		return &NickHit{
			Site:       spec.Name,
			Category:   spec.Category,
			URL:        profURL,
			Status:     200,
			Confidence: "HIGH",
			Stats:      fmt.Sprintf("packages:%d", aur.ResultCount),
			LatencyMS:  time.Since(t0).Milliseconds(),
		}, false, nil

	case "crates":
		var cr struct {
			User struct {
				Login string `json:"login"`
				Name  string `json:"name"`
			} `json:"user"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://crates.io/api/v1/users/"+uEsc, map[string]string{
			"User-Agent": "sonde-osint/1.0",
		}, &cr, 200, 404)
		if err != nil || st == 404 || cr.User.Login == "" {
			return nil, false, err
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(cr.User.Name),
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "dockerhub":
		var dh struct {
			Username   string `json:"username"`
			FullName   string `json:"full_name"`
			Location   string `json:"location"`
			Company    string `json:"company"`
			ProfileURL string `json:"profile_url"`
			DateJoined string `json:"date_joined"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://hub.docker.com/v2/users/"+strings.ToLower(uEsc)+"/", nil, &dh, 200, 404)
		if err != nil || st == 404 || dh.Username == "" {
			return nil, false, err
		}
		created := ""
		if len(dh.DateJoined) >= 10 {
			created = dh.DateJoined[:10]
		}
		var links []string
		if dh.ProfileURL != "" {
			links = append(links, dh.ProfileURL)
		}
		stats := ""
		if dh.Company != "" {
			stats = "org:" + dh.Company
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(dh.FullName),
			Location:    strings.TrimSpace(dh.Location),
			CreatedAt:   created,
			Stats:       stats,
			Links:       links,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "mojang":
		var mj struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://api.mojang.com/users/profiles/minecraft/"+uEsc, nil, &mj, 200, 204, 404)
		if err != nil || st != 200 || mj.ID == "" {
			return nil, false, err
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: mj.Name,
			Stats:       "uuid:" + mj.ID,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "shikimori":
		var sh struct {
			Nickname     string `json:"nickname"`
			Name         string `json:"name"`
			Website      string `json:"website"`
			LastOnlineAt string `json:"last_online_at"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://shikimori.one/api/users/"+uEsc+"?is_nickname=1", nil, &sh, 200, 404)
		if err != nil || st == 404 || sh.Nickname == "" {
			return nil, false, err
		}
		var links []string
		if sh.Website != "" {
			w := sh.Website
			if !strings.HasPrefix(w, "http") {
				w = "https://" + w
			}
			links = append(links, w)
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(sh.Name),
			Links:       links,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "tryhackme":
		var thm struct {
			Status string `json:"status"`
			Data   struct {
				ID       string `json:"_id"`
				Username string `json:"username"`
				Country  string `json:"country"`
				Rank     int    `json:"rank"`
				Badges   int    `json:"badgesNumber"`
			} `json:"data"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://tryhackme.com/api/v2/public-profile?username="+url.QueryEscape(username), nil, &thm, 200, 404)
		if err != nil || st != 200 || thm.Data.ID == "" {
			return nil, st == 200 && thm.Data.ID == "", err
		}
		return &NickHit{
			Site:       spec.Name,
			Category:   spec.Category,
			URL:        profURL,
			Status:     200,
			Confidence: "HIGH",
			Location:   strings.ToUpper(strings.TrimSpace(thm.Data.Country)),
			Stats:      fmt.Sprintf("rank:%d badges:%d", thm.Data.Rank, thm.Data.Badges),
			LatencyMS:  time.Since(t0).Milliseconds(),
		}, false, nil

	case "codeberg":
		var cb struct {
			ID          int    `json:"id"`
			Login       string `json:"login"`
			FullName    string `json:"full_name"`
			Description string `json:"description"`
			Location    string `json:"location"`
			Website     string `json:"website"`
			Created     string `json:"created"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://codeberg.org/api/v1/users/"+uEsc, nil, &cb, 200, 404)
		if err != nil || st == 404 || cb.Login == "" {
			return nil, false, err
		}
		created := ""
		if len(cb.Created) >= 10 {
			created = cb.Created[:10]
		}
		var links []string
		if cb.Website != "" {
			links = append(links, cb.Website)
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(cb.FullName),
			Bio:         strings.Join(strings.Fields(cb.Description), " "),
			Location:    strings.TrimSpace(cb.Location),
			CreatedAt:   created,
			Links:       links,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "hackerrank":
		var hr struct {
			Model struct {
				Username  string `json:"username"`
				Name      string `json:"name"`
				Country   string `json:"country"`
				School    string `json:"school"`
				CreatedAt string `json:"created_at"`
			} `json:"model"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://www.hackerrank.com/rest/contests/master/hackers/"+uEsc+"/profile", nil, &hr, 200, 404)
		if err != nil || st == 404 || hr.Model.Username == "" {
			return nil, st == 200 && hr.Model.Username == "", err
		}
		created := ""
		if len(hr.Model.CreatedAt) >= 10 {
			created = hr.Model.CreatedAt[:10]
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: strings.TrimSpace(hr.Model.Name),
			Location:    strings.TrimSpace(hr.Model.Country),
			CreatedAt:   created,
			Stats:       hr.Model.School,
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "ens":
		var ens struct {
			Address     string `json:"address"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://api.ensideas.com/ens/resolve/"+strings.ToLower(uEsc)+".eth", nil, &ens, 200, 404)
		if err != nil || st != 200 || ens.Address == "" {
			return nil, false, err
		}
		return &NickHit{
			Site:        spec.Name,
			Category:    spec.Category,
			URL:         profURL,
			Status:      200,
			Confidence:  "HIGH",
			DisplayName: ens.Name,
			Stats:       "wallet:" + ens.Address,
			Proofs:      []string{"eth:" + ens.Address},
			LatencyMS:   time.Since(t0).Milliseconds(),
		}, false, nil

	case "secstack":
		var se struct {
			Items []struct {
				DisplayName  string `json:"display_name"`
				Reputation   int    `json:"reputation"`
				Location     string `json:"location"`
				CreationDate int64  `json:"creation_date"`
				Link         string `json:"link"`
			} `json:"items"`
		}
		st, err := netx.FetchJSON(ctx, client, "https://api.stackexchange.com/2.3/users?inname="+url.QueryEscape(username)+"&site=security&pagesize=5", nil, &se, 200)
		if err != nil || st != 200 {
			return nil, false, err
		}
		for _, it := range se.Items {
			if strings.EqualFold(strings.TrimSpace(it.DisplayName), username) {
				created := ""
				if it.CreationDate > 0 {
					created = time.Unix(it.CreationDate, 0).UTC().Format("2006-01-02")
				}
				return &NickHit{
					Site:        spec.Name,
					Category:    spec.Category,
					URL:         firstNonEmpty(it.Link, profURL),
					Status:      200,
					Confidence:  "HIGH",
					DisplayName: it.DisplayName,
					Location:    html.UnescapeString(it.Location),
					CreatedAt:   created,
					Stats:       fmt.Sprintf("rep:%d", it.Reputation),
					LatencyMS:   time.Since(t0).Milliseconds(),
				}, false, nil
			}
		}
		return nil, false, nil
	}
	return nil, false, nil
}

func bytesContainsCI(haystack []byte, needle string) bool {
	if needle == "" {
		return false
	}
	return strings.Contains(strings.ToLower(string(haystack)), strings.ToLower(needle))
}

func probeGenericNickSite(ctx context.Context, clientNoRedir *http.Client, spec NickSiteSpec, username, canary string) (*NickHit, bool, error) {
	t0 := time.Now()
	targetURL := fmt.Sprintf(spec.ProfileURL, username)
	if spec.ProbeURL != "" {
		targetURL = fmt.Sprintf(spec.ProbeURL, username)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, false, err
	}
	netx.ApplyDefaultHeaders(req)
	if strings.HasSuffix(targetURL, ".json") || strings.Contains(targetURL, "/api/") {
		req.Header.Set("Accept", "application/json, text/plain, */*")
	}

	resp, err := clientNoRedir.Do(req)
	if err != nil {
		return nil, false, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 196*1024))
	_ = resp.Body.Close()

	// Filter out redirects to login, homepage, or 404 (a primary cause of false positives in basic checkers)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Location")))
		// Allow only trailing-slash or case-canonicalization redirects for the same handle
		if loc == "" || !strings.Contains(loc, strings.ToLower(username)) ||
			strings.Contains(loc, "login") || strings.Contains(loc, "signin") ||
			strings.Contains(loc, "auth") || strings.Contains(loc, "404") ||
			strings.Contains(loc, "error") || strings.Contains(loc, "search") {
			return nil, true, nil
		}
		// Follow a single redirect preserving the same handle
		nextURL := resp.Header.Get("Location")
		if strings.HasPrefix(nextURL, "/") {
			if pu, perr := url.Parse(targetURL); perr == nil {
				nextURL = pu.Scheme + "://" + pu.Host + nextURL
			}
		}
		req2, err2 := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if err2 != nil {
			return nil, false, err2
		}
		netx.ApplyDefaultHeaders(req2)
		resp2, err2 := clientNoRedir.Do(req2)
		if err2 != nil {
			return nil, false, err2
		}
		body, _ = io.ReadAll(io.LimitReader(resp2.Body, 196*1024))
		_ = resp2.Body.Close()
		resp = resp2
	}

	if resp.StatusCode != 200 {
		return nil, false, nil
	}
	if len(body) < 15 {
		return nil, true, nil
	}

	// Cloudflare / WAF anti-bot challenge detection (HTTP 200 or 403 with JS challenge is NOT a profile)
	if resp.Header.Get("Cf-Mitigated") != "" {
		return nil, true, nil
	}

	bodyStr := string(body)
	bodyLow := strings.ToLower(bodyStr)

	for _, marker := range globalSoft404Markers {
		if strings.Contains(bodyLow, marker) {
			return nil, true, nil
		}
	}
	for _, nf := range spec.NotFound {
		if strings.Contains(bodyLow, strings.ToLower(nf)) {
			return nil, true, nil
		}
	}
	for _, must := range spec.MustContain {
		if !strings.Contains(bodyLow, strings.ToLower(must)) {
			return nil, true, nil
		}
	}

	// Username must actually appear in the response body (guards against empty SPA shells returning 200 index.html)
	if !strings.Contains(bodyLow, strings.ToLower(username)) {
		return nil, true, nil
	}

	// For suspiciously short SPA or non-JSON responses without a matching title, run a quick canary differential check
	title, desc := extractMetaContent(bodyStr)
	isJSON := strings.HasPrefix(strings.TrimSpace(bodyStr), "{") || strings.HasPrefix(strings.TrimSpace(bodyStr), "[")
	if !isJSON && !strings.Contains(strings.ToLower(title), strings.ToLower(username)) {
		// Probe a canary handle on the same site to rule out a Soft-404 SPA shell
		canURL := fmt.Sprintf(spec.ProfileURL, canary)
		if spec.ProbeURL != "" {
			canURL = fmt.Sprintf(spec.ProbeURL, canary)
		}
		cctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		creq, cerr := http.NewRequestWithContext(cctx, http.MethodGet, canURL, nil)
		if cerr == nil {
			netx.ApplyDefaultHeaders(creq)
			if cresp, cerr2 := clientNoRedir.Do(creq); cerr2 == nil {
				cbody, _ := io.ReadAll(io.LimitReader(cresp.Body, 64*1024))
				_ = cresp.Body.Close()
				if cresp.StatusCode == 200 {
					ctitle, _ := extractMetaContent(string(cbody))
					// If a nonexistent canary handle also returns 200 with the same title or nearly identical length, it is a Soft-404
					diff := len(body) - len(cbody)
					if diff < 0 {
						diff = -diff
					}
					if (ctitle != "" && ctitle == title) || diff < 120 {
						cancel()
						return nil, true, nil
					}
				}
			}
		}
		cancel()
	}

	var host string
	if pu, perr := url.Parse(targetURL); perr == nil {
		host = strings.ToLower(pu.Hostname())
	}
	em, ln := extractEmailsAndLinksFromBio(desc, host)

	conf := "MEDIUM"
	if isJSON || strings.Contains(strings.ToLower(title), strings.ToLower(username)) {
		conf = "HIGH"
	}

	disp := ""
	if title != "" && !isJSON {
		disp = cleanDisplayNameFromTitle(title, spec.Name, username)
	}

	return &NickHit{
		Site:        spec.Name,
		Category:    spec.Category,
		URL:         fmt.Sprintf(spec.ProfileURL, username),
		Status:      200,
		Confidence:  conf,
		DisplayName: disp,
		Bio:         desc,
		Emails:      em,
		Links:       ln,
		LatencyMS:   time.Since(t0).Milliseconds(),
	}, false, nil
}

func cleanDisplayNameFromTitle(title, siteName, username string) string {
	t := strings.TrimSpace(title)
	for _, sep := range []string{" | ", " — ", " - ", " · ", " • ", " :: "} {
		if idx := strings.LastIndex(t, sep); idx > 0 {
			right := strings.ToLower(t[idx+len(sep):])
			if strings.Contains(right, strings.ToLower(siteName)) || len(right) < 22 {
				t = strings.TrimSpace(t[:idx])
			}
		}
	}
	t = strings.TrimSpace(t)
	if strings.EqualFold(t, username) || strings.EqualFold(t, "@"+username) || strings.EqualFold(t, siteName) {
		return ""
	}
	return truncateEllipsis(t, 56)
}

func appendUniqueStr(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst))
	for _, x := range dst {
		seen[strings.ToLower(strings.TrimSpace(x))] = true
	}
	for _, it := range items {
		s := strings.TrimSpace(it)
		if s == "" {
			continue
		}
		k := strings.ToLower(s)
		if !seen[k] {
			seen[k] = true
			dst = append(dst, s)
		}
	}
	return dst
}

func RunNickOSINT(ctx context.Context, rawNick string, proxy *ProxyConfig, timeout time.Duration, prog *ProgressUI) (NickReport, error) {
	tStart := time.Now()
	nick := strings.TrimPrefix(strings.TrimSpace(rawNick), "@")
	if !reUsernameValid.MatchString(nick) {
		return NickReport{}, fmt.Errorf("invalid username '%s' (allowed: ASCII letters, digits, '.', '_', '-', 2..48 chars)", rawNick)
	}

	catalog := buildNickCatalog()
	canary := randomCanaryUsername()
	tunnelDesc := "Direct (--direct)"
	if proxy != nil {
		tunnelDesc = proxy.DisplayURL()
	}

	rep := NickReport{
		Target:       nick,
		TimestampUTC: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		TunnelMode:   tunnelDesc,
		TotalSites:   len(catalog),
		Hits:         []NickHit{},
	}

	subTimeout := timeout
	if subTimeout < 5*time.Second {
		subTimeout = 5 * time.Second
	}
	if subTimeout > 10*time.Second {
		subTimeout = 10 * time.Second
	}
	apiClient := netx.NewHTTPClient(proxy, subTimeout, false, true)
	defer apiClient.CloseIdleConnections()
	webClient := netx.NewHTTPClient(proxy, subTimeout, false, false)
	defer webClient.CloseIdleConnections()

	if prog != nil {
		prog.UpdatePhase("probe", fmt.Sprintf("0/%d platforms", len(catalog)))
	}

	const workers = 32
	jobs := make(chan NickSiteSpec, len(catalog))
	for _, s := range catalog {
		jobs <- s
	}
	close(jobs)

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		doneCnt int32
		fpCnt   int32
		errCnt  int32
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for spec := range jobs {
				if ctx.Err() != nil {
					return
				}
				pctx, cancel := context.WithTimeout(ctx, subTimeout+2*time.Second)
				var (
					hit  *NickHit
					isFP bool
					err  error
				)
				if spec.Method == "SPECIAL" {
					hit, isFP, err = probeSpecialNickSite(pctx, apiClient, spec, nick)
				} else {
					hit, isFP, err = probeGenericNickSite(pctx, webClient, spec, nick, canary)
				}
				cancel()

				if isFP {
					atomic.AddInt32(&fpCnt, 1)
				}
				if err != nil {
					atomic.AddInt32(&errCnt, 1)
				}
				if hit != nil {
					hit.URL = prettyNickProfileURL(hit.Site, hit.URL, rep.Target)
					mu.Lock()
					rep.Hits = append(rep.Hits, *hit)
					mu.Unlock()
				}
				cur := int(atomic.AddInt32(&doneCnt, 1))
				if prog != nil && (cur%5 == 0 || cur == len(catalog)) {
					mu.Lock()
					foundNow := len(rep.Hits)
					mu.Unlock()
					prog.UpdatePhase("probe", fmt.Sprintf("%d/%d checked · found: %d · filtered FP: %d", cur, len(catalog), foundNow, atomic.LoadInt32(&fpCnt)))
				}
			}
		}()
	}
	wg.Wait()

	rep.FilteredFP = int(fpCnt)
	rep.ErrorsCount = int(errCnt)
	rep.FoundCount = len(rep.Hits)

	if prog != nil {
		prog.DonePhase("probe", fmt.Sprintf("confirmed %d of %d (filtered Soft-404/FP: %d)", rep.FoundCount, rep.TotalSites, rep.FilteredFP))
		prog.UpdatePhase("corr", "building cross-account overlap graph and timeline")
	}

	// Sort: HIGH confidence first, then richest metadata, then platform name
	sort.Slice(rep.Hits, func(i, j int) bool {
		if rep.Hits[i].Confidence != rep.Hits[j].Confidence {
			return rep.Hits[i].Confidence == "HIGH"
		}
		metaI := len(rep.Hits[i].Bio) + len(rep.Hits[i].CreatedAt)*10 + len(rep.Hits[i].Proofs)*20 + len(rep.Hits[i].DisplayName)*5
		metaJ := len(rep.Hits[j].Bio) + len(rep.Hits[j].CreatedAt)*10 + len(rep.Hits[j].Proofs)*20 + len(rep.Hits[j].DisplayName)*5
		if metaI != metaJ {
			return metaI > metaJ
		}
		return rep.Hits[i].Site < rep.Hits[j].Site
	})

	// Cross-correlation across all discovered profiles
	nameSites := map[string][]string{}
	nameCanon := map[string]string{}
	locSites := map[string][]string{}
	locCanon := map[string]string{}
	linkSites := map[string][]string{}
	linkCanon := map[string]string{}
	mailSites := map[string][]string{}

	for _, h := range rep.Hits {
		if dn := strings.TrimSpace(h.DisplayName); dn != "" && len([]rune(dn)) >= 3 && !strings.EqualFold(dn, nick) {
			key := strings.ToLower(dn)
			if nameCanon[key] == "" {
				nameCanon[key] = dn
			}
			nameSites[key] = appendUniqueStr(nameSites[key], h.Site)
		}
		if lc := strings.TrimSpace(h.Location); lc != "" {
			key := strings.ToLower(lc)
			if locCanon[key] == "" {
				locCanon[key] = lc
			}
			locSites[key] = appendUniqueStr(locSites[key], h.Site)
		}
		for _, em := range h.Emails {
			rep.DiscoveredMails = appendUniqueStr(rep.DiscoveredMails, em)
			mailSites[em] = appendUniqueStr(mailSites[em], h.Site)
		}
		for _, ln := range h.Links {
			rep.DiscoveredLinks = appendUniqueStr(rep.DiscoveredLinks, ln)
			norm := strings.TrimRight(strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(ln, "https://"), "http://")), "/")
			if linkCanon[norm] == "" {
				linkCanon[norm] = ln
			}
			linkSites[norm] = appendUniqueStr(linkSites[norm], h.Site)
		}
		for _, pr := range h.Proofs {
			rep.VerifiedProofs = appendUniqueStr(rep.VerifiedProofs, fmt.Sprintf("%s (%s)", pr, h.Site))
		}
		if h.CreatedAt != "" {
			rep.Timeline = append(rep.Timeline, NickTimelineEvent{
				Date: h.CreatedAt,
				Site: h.Site,
				Note: firstNonEmpty(h.DisplayName, h.Stats),
			})
		}
	}

	for k, sites := range nameSites {
		nm := nameCanon[k]
		// Keep only concise human names/aliases without SEO noise (Russian tokens match remote Russian HTML titles)
		if len([]rune(nm)) <= 34 && !strings.Contains(nm, "|") && !strings.Contains(strings.ToLower(nm), "profile") && !strings.Contains(strings.ToLower(nm), "пользователь") && !strings.Contains(strings.ToLower(nm), "портфолио") {
			rep.PrimaryNames = appendUniqueStr(rep.PrimaryNames, nm)
		}
		if len(sites) >= 2 {
			rep.Overlaps = append(rep.Overlaps, NickOverlap{Kind: "NAME", Value: nm, Sites: sites})
		}
	}
	for k, sites := range locSites {
		rep.PrimaryLocs = appendUniqueStr(rep.PrimaryLocs, locCanon[k])
		if len(sites) >= 2 {
			rep.Overlaps = append(rep.Overlaps, NickOverlap{Kind: "LOCATION", Value: locCanon[k], Sites: sites})
		}
	}
	for k, sites := range linkSites {
		if len(sites) >= 2 {
			rep.Overlaps = append(rep.Overlaps, NickOverlap{Kind: "LINK / SITE", Value: linkCanon[k], Sites: sites})
		}
	}
	for em, sites := range mailSites {
		rep.Overlaps = append(rep.Overlaps, NickOverlap{Kind: "EMAIL", Value: em, Sites: sites})
	}

	sort.Slice(rep.Overlaps, func(i, j int) bool {
		return len(rep.Overlaps[i].Sites) > len(rep.Overlaps[j].Sites)
	})

	sort.Slice(rep.Timeline, func(i, j int) bool {
		return rep.Timeline[i].Date < rep.Timeline[j].Date
	})
	if len(rep.Timeline) > 0 {
		for _, ev := range rep.Timeline {
			if len(ev.Date) == 10 && ev.Date[4] == '-' {
				rep.OldestAccount = fmt.Sprintf("%s (%s)", ev.Date, ev.Site)
				break
			}
		}
		if rep.OldestAccount == "" {
			rep.OldestAccount = fmt.Sprintf("%s (%s)", rep.Timeline[0].Date, rep.Timeline[0].Site)
		}
	}

	// Suggested analyst pivots (follow-up email / git / site targets)
	for _, h := range rep.Hits {
		if h.Site == "GitHub" || h.Site == "GitLab" {
			rep.Pivots = appendUniqueStr(rep.Pivots, "git:"+nick)
		}
	}
	for _, em := range rep.DiscoveredMails {
		rep.Pivots = appendUniqueStr(rep.Pivots, "email:"+em)
	}
	for _, ln := range rep.DiscoveredLinks {
		if pu, err := url.Parse(ln); err == nil && pu.Hostname() != "" {
			h := strings.ToLower(pu.Hostname())
			if !strings.Contains(h, "twitter.com") && !strings.Contains(h, "x.com") && !strings.Contains(h, "t.me") && !strings.Contains(h, "github.com") && !strings.Contains(h, "youtube.com") {
				rep.Pivots = appendUniqueStr(rep.Pivots, "site:"+h)
			}
		}
	}

	if prog != nil {
		prog.DonePhase("corr", fmt.Sprintf("overlaps: %d · pivots: %d", len(rep.Overlaps), len(rep.Pivots)))
	}
	rep.DurationMS = time.Since(tStart).Milliseconds()
	return rep, nil
}

func RenderNickReport(w io.Writer, rep NickReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "INFO"
	if rep.FoundCount > 0 {
		badge = "FOUND"
	}
	var summary []string
	summary = append(summary, fmt.Sprintf("%s  Username: %s   Found: %s of %d platforms   Filtered FP/Soft-404: %s   Time: %.1f s",
		st.Badge(badge),
		st.BoldWhite("@"+rep.Target),
		st.BoldWhite(strconv.Itoa(rep.FoundCount)),
		rep.TotalSites,
		st.Muted(strconv.Itoa(rep.FilteredFP)),
		float64(rep.DurationMS)/1000.0,
	))
	summary = append(summary, fmt.Sprintf("OPSEC Route: %s", st.Muted(rep.TunnelMode)))
	if rep.OldestAccount != "" {
		summary = append(summary, fmt.Sprintf("Footprint Since: %s", st.BoldWhite(rep.OldestAccount)))
	}
	if len(rep.PrimaryNames) > 0 {
		summary = append(summary, fmt.Sprintf("Profile Names: %s", st.Text(strings.Join(rep.PrimaryNames, " · "))))
	}
	if len(rep.PrimaryLocs) > 0 {
		summary = append(summary, fmt.Sprintf("Locations: %s", st.Text(strings.Join(rep.PrimaryLocs, " · "))))
	}
	if len(rep.DiscoveredMails) > 0 {
		summary = append(summary, fmt.Sprintf("Discovered Emails: %s", st.BoldWhite(strings.Join(rep.DiscoveredMails, ", "))))
	}
	if len(rep.VerifiedProofs) > 0 {
		summary = append(summary, fmt.Sprintf("Crypto/OAuth Proofs: %s", st.Text(strings.Join(rep.VerifiedProofs, " · "))))
	}

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("USERNAME RECON REPORT (NICK OSINT)"), summary, width, st.Dim)

	sec := 0
	nextSec := func() string {
		sec++
		return fmt.Sprintf("%02d", sec)
	}

	if len(rep.Overlaps) > 0 {
		printSectionHeader(w, st, nextSec(), "Cross-Account Overlap Graph (Identity Correlation)", width)
		var rows [][]string
		for _, ov := range rep.Overlaps {
			rows = append(rows, []string{
				st.Bold(ov.Kind),
				st.Text(ov.Value),
				st.Muted(fmt.Sprintf("[%d] %s", len(ov.Sites), strings.Join(ov.Sites, ", "))),
			})
		}
		printTable(w, st, []colSpec{
			{Title: "Signal Type", Width: 16},
			{Title: "Shared Value", Width: 36},
			{Title: "Confirmed Platforms", Width: width - 62},
		}, rows, width)
	}

	if len(rep.Timeline) > 0 {
		printSectionHeader(w, st, nextSec(), "Account Registration Timeline (Digital Footprint)", width)
		var rows [][]string
		for _, ev := range rep.Timeline {
			rows = append(rows, []string{
				st.BoldWhite(ev.Date),
				st.Text(ev.Site),
				st.Muted(ev.Note),
			})
		}
		printTable(w, st, []colSpec{
			{Title: "Created Date", Width: 16},
			{Title: "Platform", Width: 22},
			{Title: "Context / Metrics", Width: width - 48},
		}, rows, width)
	}

	printSectionHeader(w, st, nextSec(), fmt.Sprintf("Discovered Profiles (%d)", len(rep.Hits)), width)
	if len(rep.Hits) == 0 {
		fmt.Fprintf(w, "  %s\n", st.Muted("No confirmed active profiles found for this username."))
	} else {
		var rows [][]string
		for _, h := range rep.Hits {
			var details []string
			if h.DisplayName != "" {
				details = append(details, st.BoldWhite(h.DisplayName))
			}
			if h.CreatedAt != "" {
				details = append(details, "since:"+h.CreatedAt)
			}
			if h.Location != "" {
				details = append(details, "loc:"+h.Location)
			}
			if h.Stats != "" {
				details = append(details, h.Stats)
			}
			if h.Bio != "" {
				details = append(details, `"`+truncateEllipsis(h.Bio, 95)+`"`)
			}
			if len(h.Links) > 0 {
				details = append(details, "links:"+strings.Join(h.Links[:minInt(2, len(h.Links))], ", "))
			}
			confTag := st.Muted("DOM")
			if h.Confidence == "HIGH" {
				confTag = st.BoldWhite("API/VER")
			}
			rows = append(rows, []string{
				confTag,
				st.Muted(h.Category),
				st.Bold(h.Site),
				st.Text(prettyNickProfileURL(h.Site, h.URL, rep.Target)),
				strings.Join(details, " · "),
			})
		}
		urlW := 46
		if width < 120 {
			urlW = 38
		}
		printTable(w, st, []colSpec{
			{Title: "Conf.", Width: 7},
			{Title: "Cat.", Width: 8},
			{Title: "Platform", Width: 16},
			{Title: "Profile URL", Width: urlW},
			{Title: "Extracted Intel (Name / Date / Location / Bio)", Width: maxInt(26, width-(7+8+16+urlW+15))},
		}, rows, width)
	}

	if len(rep.Pivots) > 0 {
		printSectionHeader(w, st, nextSec(), "Suggested OSINT Pivots (Next Recon Vectors)", width)
		for _, pv := range rep.Pivots {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("→"), st.Text(pv))
		}
	}
	fmt.Fprintln(w)
}
