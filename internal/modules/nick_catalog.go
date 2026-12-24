package modules

import (
	"regexp"
	"strings"
)

type NickSiteSpec struct {
	Name        string
	Category    string // Dev, InfoSec, Social, CIS, Crypto, Gaming, Media, Creator, Science, Work
	ProfileURL  string // contains %s placeholder for the username
	ProbeURL    string // defaults to ProfileURL when empty
	Method      string // "STATUS", "BODY", "JSON_API", "SPECIAL"
	SpecialKey  string // github, gitlab, reddit, keybase, telegram, steam, hn, codeforces, devto, chess, lichess, bsky, modrinth, aur, pypi, crates, dockerhub, mojang, shikimori, tryhackme
	MustContain []string
	NotFound    []string
}

type NickHit struct {
	Site        string   `json:"site"`
	Category    string   `json:"category"`
	URL         string   `json:"url"`
	Status      int      `json:"http_status"`
	Confidence  string   `json:"confidence"` // HIGH (API/Verified), MEDIUM (DOM Verified)
	DisplayName string   `json:"display_name,omitempty"`
	Bio         string   `json:"bio,omitempty"`
	Location    string   `json:"location,omitempty"`
	CreatedAt   string   `json:"created_at,omitempty"`
	AvatarURL   string   `json:"avatar_url,omitempty"`
	Stats       string   `json:"stats,omitempty"`
	Links       []string `json:"links,omitempty"`
	Emails      []string `json:"emails,omitempty"`
	Proofs      []string `json:"proofs,omitempty"`
	LatencyMS   int64    `json:"latency_ms"`
}

type NickOverlap struct {
	Kind  string   `json:"kind"`  // NAME, LINK, EMAIL, LOCATION, HANDLE, TIMELINE
	Value string   `json:"value"` // shared value
	Sites []string `json:"sites"` // platforms where it appeared
}

type NickTimelineEvent struct {
	Date string `json:"date"`
	Site string `json:"site"`
	Note string `json:"note,omitempty"`
}

type NickReport struct {
	Target          string              `json:"target"`
	TimestampUTC    string              `json:"timestamp_utc"`
	DurationMS      int64               `json:"duration_ms"`
	TunnelMode      string              `json:"tunnel_mode"`
	TotalSites      int                 `json:"total_sites_probed"`
	FoundCount      int                 `json:"found_count"`
	FilteredFP      int                 `json:"filtered_false_positives"`
	ErrorsCount     int                 `json:"errors_or_timeouts"`
	OldestAccount   string              `json:"oldest_account,omitempty"`
	PrimaryNames    []string            `json:"primary_names,omitempty"`
	PrimaryLocs     []string            `json:"primary_locations,omitempty"`
	DiscoveredMails []string            `json:"discovered_emails,omitempty"`
	DiscoveredLinks []string            `json:"discovered_links,omitempty"`
	VerifiedProofs  []string            `json:"verified_proofs,omitempty"`
	Hits            []NickHit           `json:"hits"`
	Overlaps        []NickOverlap       `json:"cross_account_overlaps,omitempty"`
	Timeline        []NickTimelineEvent `json:"account_timeline,omitempty"`
	Pivots          []string            `json:"suggested_pivots,omitempty"`
}

var (
	reOGTitle       = regexp.MustCompile(`(?is)<meta[^>]+(?:property|name)=["'](?:og:title|twitter:title)["'][^>]+content=["']([^"']+)["']`)
	reOGTitleRev    = regexp.MustCompile(`(?is)<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["'](?:og:title|twitter:title)["']`)
	reOGDesc        = regexp.MustCompile(`(?is)<meta[^>]+(?:property|name)=["'](?:og:description|description|twitter:description)["'][^>]+content=["']([^"']+)["']`)
	reOGDescRev     = regexp.MustCompile(`(?is)<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["'](?:og:description|description|twitter:description)["']`)
	reHTMLTitleTag  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reEmailInText   = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,12}\b`)
	reURLInText     = regexp.MustCompile(`https?://[a-zA-Z0-9.\-_/~:@!$&'()*+,;=%]+`)
	reUsernameValid = regexp.MustCompile(`^[a-zA-Z0-9._\-]{2,48}$`)
)

// Global WAF / Soft-404 / SSO stub markers (Russian entries match remote Russian HTML responses)
var globalSoft404Markers = []string{
	"page not found", "user not found", "profile not found", "account not found",
	"doesn't exist", "does not exist", "no such user", "404 not found",
	"страница не найдена", "пользователь не найден", "такого пользователя нет",
	"аккаунт не найден", "аккаунт удалён", "профиль не найден",
	"just a moment...", "attention required! | cloudflare", "cf-browser-verification",
	"enable javascript and cookies to continue", "access denied | ",
	"account suspended", "this account has been suspended",
}

func buildNickCatalog() []NickSiteSpec {
	s := func(name, cat, profURL string, notFound ...string) NickSiteSpec {
		return NickSiteSpec{
			Name:       name,
			Category:   cat,
			ProfileURL: profURL,
			Method:     "BODY",
			NotFound:   notFound,
		}
	}
	sp := func(name, cat, profURL, specialKey string) NickSiteSpec {
		return NickSiteSpec{
			Name:       name,
			Category:   cat,
			ProfileURL: profURL,
			Method:     "SPECIAL",
			SpecialKey: specialKey,
		}
	}
	mc := func(name, cat, profURL string, must []string, notFound ...string) NickSiteSpec {
		return NickSiteSpec{
			Name:        name,
			Category:    cat,
			ProfileURL:  profURL,
			Method:      "BODY",
			MustContain: must,
			NotFound:    notFound,
		}
	}

	return []NickSiteSpec{
		// --- SPECIAL DEEP API EXTRACTORS (20) ---
		sp("GitHub", "Dev", "https://github.com/%s", "github"),
		sp("GitLab", "Dev", "https://gitlab.com/%s", "gitlab"),
		sp("Keybase", "InfoSec", "https://keybase.io/%s", "keybase"),
		sp("Reddit", "Social", "https://www.reddit.com/user/%s", "reddit"),
		sp("Telegram", "Social", "https://t.me/%s", "telegram"),
		sp("Steam", "Gaming", "https://steamcommunity.com/id/%s", "steam"),
		sp("HackerNews", "Dev", "https://news.ycombinator.com/user?id=%s", "hn"),
		sp("Codeforces", "Dev", "https://codeforces.com/profile/%s", "codeforces"),
		sp("Dev.to", "Dev", "https://dev.to/%s", "devto"),
		sp("Chess.com", "Gaming", "https://www.chess.com/member/%s", "chess"),
		sp("Lichess", "Gaming", "https://lichess.org/@/%s", "lichess"),
		sp("Bluesky", "Social", "https://bsky.app/profile/%s.bsky.social", "bsky"),
		sp("Modrinth", "Gaming", "https://modrinth.com/user/%s", "modrinth"),
		sp("Arch AUR", "Dev", "https://aur.archlinux.org/account/%s", "aur"),
		sp("Crates.io", "Dev", "https://crates.io/users/%s", "crates"),
		sp("DockerHub", "Dev", "https://hub.docker.com/u/%s", "dockerhub"),
		sp("Minecraft (Mojang)", "Gaming", "https://namemc.com/profile/%s", "mojang"),
		sp("Shikimori", "Media", "https://shikimori.one/%s", "shikimori"),
		sp("TryHackMe", "InfoSec", "https://tryhackme.com/p/%s", "tryhackme"),
		sp("Codeberg", "Dev", "https://codeberg.org/%s", "codeberg"),
		sp("HackerRank", "Dev", "https://www.hackerrank.com/profile/%s", "hackerrank"),
		sp("ENS (.eth)", "Crypto", "https://app.ens.domains/%s.eth", "ens"),
		sp("SecurityStackExchange", "InfoSec", "https://security.stackexchange.com/users?tab=reputation&filter=all", "secstack"),

		// --- DEV / CODE / INFRASTRUCTURE (42) ---
		s("PyPI", "Dev", "https://pypi.org/user/%s/", "Page Not Found", "404"),
		s("npm", "Dev", "https://www.npmjs.com/~%s", "Not Found", "404"),
		s("RubyGems", "Dev", "https://rubygems.org/profiles/%s", "Page not found"),
		s("Packagist", "Dev", "https://packagist.org/users/%s/", "Page not found"),
		s("Hex.pm", "Dev", "https://hex.pm/users/%s", "Page not found"),
		s("CPAN", "Dev", "https://metacpan.org/author/%s", "Not Found"),
		s("NuGet", "Dev", "https://www.nuget.org/profiles/%s", "404", "Page not found"),
		s("HuggingFace", "Dev", "https://huggingface.co/%s", "404", "Sorry, we can't find"),
		s("Kaggle", "Dev", "https://www.kaggle.com/%s", "404", "We can't find that page"),
		s("LeetCode", "Dev", "https://leetcode.com/u/%s/", "Page Not Found"),
		s("AtCoder", "Dev", "https://atcoder.jp/users/%s", "404 Not Found"),
		s("TopCoder", "Dev", "https://profiles.topcoder.com/%s", "not found"),
		s("Codewars", "Dev", "https://www.codewars.com/users/%s", "404"),
		s("CodeChef", "Dev", "https://www.codechef.com/users/%s", "Could not find page"),
		s("SPOJ", "Dev", "https://www.spoj.com/users/%s/", "History of submissions", "not found"),
		s("Exercism", "Dev", "https://exercism.org/profiles/%s", "Page not found"),
		s("Replit", "Dev", "https://replit.com/@%s", "404", "Not Found"),
		s("CodePen", "Dev", "https://codepen.io/%s", "404", "Lost in the"),
		s("JSFiddle", "Dev", "https://jsfiddle.net/u/%s/fiddles/", "404"),
		s("Glitch", "Dev", "https://glitch.com/@%s", "Page Not Found"),
		s("SourceForge", "Dev", "https://sourceforge.net/u/%s/profile/", "404", "Invalid User"),
		s("Launchpad", "Dev", "https://launchpad.net/~%s", "Lost something?", "does not use Launchpad"),
		s("Bitbucket", "Dev", "https://bitbucket.org/%s/", "Resource not found", "That link has no power here"),
		s("Gitee", "Dev", "https://gitee.com/%s", "404"),
		s("Sourcehut", "Dev", "https://sr.ht/~%s/", "404 Not Found"),
		s("NotABug", "Dev", "https://notabug.org/%s", "404"),
		s("Debian Salsa", "Dev", "https://salsa.debian.org/%s", "404", "Sign in"),
		s("GNOME GitLab", "Dev", "https://gitlab.gnome.org/%s", "404", "Sign in"),
		s("KDE Invent", "Dev", "https://invent.kde.org/%s", "404", "Sign in"),
		s("Freedesktop GitLab", "Dev", "https://gitlab.freedesktop.org/%s", "404", "Sign in"),
		s("Fedora Accounts", "Dev", "https://fedoraproject.org/wiki/User:%s", "There is currently no text in this page"),
		s("Gentoo Wiki", "Dev", "https://wiki.gentoo.org/wiki/User:%s", "There is currently no text in this page"),
		s("ArchWiki", "Dev", "https://wiki.archlinux.org/title/User:%s", "There is currently no text in this page"),
		s("NixOS Discourse", "Dev", "https://discourse.nixos.org/u/%s.json", "not_found", "errors"),
		s("Rust Users Forum", "Dev", "https://users.rust-lang.org/u/%s.json", "not_found", "errors"),
		s("Swift Forums", "Dev", "https://forums.swift.org/u/%s.json", "not_found", "errors"),
		s("Python Discuss", "Dev", "https://discuss.python.org/u/%s.json", "not_found", "errors"),
		s("Go Forum", "Dev", "https://forum.golangbridge.org/u/%s.json", "not_found", "errors"),
		s("Kubernetes Discuss", "Dev", "https://discuss.kubernetes.io/u/%s.json", "not_found", "errors"),
		s("Hashnode", "Dev", "https://hashnode.com/@%s", "404", "Page not found"),
		s("WakaTime", "Dev", "https://wakatime.com/@%s", "404", "Page Not Found"),

		// --- INFOSEC / CTF / BUG BOUNTY (18) ---
		s("HackerOne", "InfoSec", "https://hackerone.com/%s", "Page not found", "404"),
		s("Bugcrowd", "InfoSec", "https://bugcrowd.com/%s", "The requested page was not found", "404"),
		s("Root-Me", "InfoSec", "https://www.root-me.org/%s", "404", "aucun auteur"),
		s("PicoCTF", "InfoSec", "https://play.picoctf.org/users/%s", "404"),
		s("CrackMes.one", "InfoSec", "https://crackmes.one/user/%s", "User not found"),
		s("DefCon Forum", "InfoSec", "https://forum.defcon.org/member/%s", "not found"),
		s("0x00sec", "InfoSec", "https://0x00sec.org/u/%s.json", "not_found", "errors"),
		s("Hackaday.io", "InfoSec", "https://hackaday.io/%s", "404", "Whoops"),
		s("Pastebin", "InfoSec", "https://pastebin.com/u/%s", "Not Found (#404)"),
		s("GitHub Gist", "InfoSec", "https://gist.github.com/%s", "Not Found"),
		s("URLScan User", "InfoSec", "https://urlscan.io/user/%s/", "Not Found", "User not found"),
		s("VirusTotal Community", "InfoSec", "https://www.virustotal.com/gui/user/%s", "not found"),
		s("OpenBugBounty", "InfoSec", "https://www.openbugbounty.org/researchers/%s/", "404", "Researcher Not Found"),
		s("Immunefi", "InfoSec", "https://immunefi.com/profile/%s/", "404", "Page not found"),
		s("Code4rena", "InfoSec", "https://code4rena.com/@%s", "404", "Page not found"),
		s("Sherlock DeFi", "InfoSec", "https://audits.sherlock.xyz/watson/%s", "404", "Not Found"),

		// --- CIS ECOSYSTEM (26) ---
		// Keep Russian Soft-404 strings verbatim to match remote Russian HTML responses
		s("Habr", "CIS", "https://habr.com/ru/users/%s/", "Такой страницы нет", "Страница не найдена", "404"),
		s("Habr Career", "CIS", "https://career.habr.com/%s", "Страница не найдена", "404"),
		s("Habr Q&A", "CIS", "https://qna.habr.com/user/%s", "Страница не найдена", "404"),
		s("Pikabu", "CIS", "https://pikabu.ru/@%s", "Страница не найдена", "404"),
		s("VC.ru", "CIS", "https://vc.ru/u/%s", "Страница не найдена", "Такой страницы нет"),
		s("DTF", "CIS", "https://dtf.ru/u/%s", "Страница не найдена", "Такой страницы нет"),
		s("VK", "CIS", "https://vk.com/%s", "Страница удалена", "404 Not Found", "Такой страницы нет"),
		s("LiveJournal", "CIS", "https://%s.livejournal.com/profile/", "Unknown user", "не существует", "404"),
		s("Stepik", "CIS", "https://stepik.org/users/%s", "404"),
		s("Boosty", "CIS", "https://boosty.to/%s", "Блог не найден", "Page not found"),
		s("Teletype", "CIS", "https://teletype.in/@%s", "Page not found", "404"),
		s("Drive2", "CIS", "https://www.drive2.ru/users/%s/", "Страница не найдена", "404"),
		s("FL.ru", "CIS", "https://www.fl.ru/users/%s/", "Пользователь не найден", "Страница не найдена"),
		s("Kwork", "CIS", "https://kwork.ru/user/%s", "Страница не найдена", "404"),
		s("Freelance.Habr", "CIS", "https://freelance.habr.com/freelancers/%s", "Страница не найдена", "404"),
		s("Rutube", "CIS", "https://rutube.ru/u/%s/", "Страница не найдена", "404"),
		s("Dzen", "CIS", "https://dzen.ru/%s", "Такой страницы не существует", "404"),
		s("TenChat", "CIS", "https://tenchat.ru/%s", "Страница не найдена", "404"),
		s("2GIS / Otzyv", "CIS", "https://irecommend.ru/users/%s", "Страница не найдена", "404"),
		s("Otzovik", "CIS", "https://otzovik.com/profile/%s", "Пользователь не найден", "404"),
		s("Author.Today", "CIS", "https://author.today/u/%s", "Страница не найдена", "404"),
		s("Ficbook", "CIS", "https://ficbook.net/authors/%s", "Страница не найдена", "404"),
		s("StopGame", "CIS", "https://stopgame.ru/user/%s", "Пользователь не найден", "404"),
		s("Playground.ru", "CIS", "https://www.playground.ru/users/%s/", "Страница не найдена", "404"),
		s("Sports.ru", "CIS", "https://www.sports.ru/profile/%s/", "Страница не найдена", "404"),
		s("Linux.org.ru", "CIS", "https://www.linux.org.ru/people/%s/profile", "Пользователь не найден", "404"),

		// --- SOCIAL / MESSAGING / FEDIVERSE (25) ---
		mc("YouTube", "Social", "https://www.youtube.com/@%s", []string{"channelId"}, "404 Not Found", "This page isn't available"),
		s("Twitch", "Social", "https://m.twitch.tv/%s/home", "Sorry. Unless you've got a time machine"),
		s("Pinterest", "Social", "https://www.pinterest.com/%s/", "User not found"),
		s("Tumblr", "Social", "https://%s.tumblr.com", "There's nothing here", "Whatever you were looking for"),
		s("Mastodon.social", "Social", "https://mastodon.social/@%s", "The page you are looking for isn't here", "404"),
		s("Fosstodon", "Social", "https://fosstodon.org/@%s", "The page you are looking for isn't here", "404"),
		s("Infosec.exchange", "Social", "https://infosec.exchange/@%s", "The page you are looking for isn't here", "404"),
		s("Hachyderm", "Social", "https://hachyderm.io/@%s", "The page you are looking for isn't here", "404"),
		s("Matrix.to", "Social", "https://matrix.org/_matrix/client/v3/profile/@%s:matrix.org", "M_NOT_FOUND", "errcode"),
		s("Lemmy.world", "Social", "https://lemmy.world/api/v3/user?username=%s", "couldnt_find_that_username", "error"),
		s("Lemmy.ml", "Social", "https://lemmy.ml/api/v3/user?username=%s", "couldnt_find_that_username", "error"),
		s("Lobsters", "Social", "https://lobste.rs/~%s", "User not found", "404"),
		s("Slashdot", "Social", "https://slashdot.org/~%s", "the user you requested does not exist"),
		s("Quora", "Social", "https://www.quora.com/profile/%s", "Page Not Found"),
		s("Disqus", "Social", "https://disqus.com/by/%s/", "Page not found"),
		s("Imgur", "Social", "https://api.imgur.com/post/v1/accounts/%s?client_id=546c25a59c58ad7", "errors", "Not Found"),
		s("9GAG", "Social", "https://9gag.com/u/%s", "404"),
		s("Flipboard", "Social", "https://flipboard.com/@%s", "Page Not Found"),
		s("Wattpad", "Social", "https://www.wattpad.com/user/%s", "userError", "couldn't seem to find"),
		s("Tellonym", "Social", "https://tellonym.me/%s", "Account not found"),
		s("TruthSocial", "Social", "https://truthsocial.com/@%s", "Not Found"),
		s("Minds", "Social", "https://www.minds.com/%s", "404"),
		s("Gab", "Social", "https://gab.com/%s", "Page not found"),
		s("VKClips / Coub", "Social", "https://coub.com/%s", "Page not found", "404"),
		s("Giphy", "Social", "https://giphy.com/%s", "404", "Page Not Found"),

		// --- CREATOR / LINKS / BLOGS (24) ---
		mc("Linktree", "Creator", "https://linktr.ee/%s", []string{"linktr.ee"}, "The page you’re looking for doesn’t exist", "Page not found"),
		s("Medium", "Creator", "https://medium.com/@%s", "PAGE NOT FOUND", "404"),
		s("Substack", "Creator", "https://substack.com/@%s", "Page not found", "404"),
		s("Patreon", "Creator", "https://www.patreon.com/%s", "This page could not be found", "404"),
		s("Ko-fi", "Creator", "https://ko-fi.com/%s", "404", "Page Not Found"),
		s("BuyMeACoffee", "Creator", "https://buymeacoffee.com/%s", "Page not found", "404"),
		s("Gumroad", "Creator", "https://%s.gumroad.com", "Page not found", "404"),
		s("About.me", "Creator", "https://about.me/%s", "Page Not Found", "doesn't exist"),
		s("Gravatar", "Creator", "https://gravatar.com/%s", "404", "Profile not found"),
		s("Bento.me", "Creator", "https://bento.me/%s", "404", "Not Found"),
		s("Bio.link", "Creator", "https://bio.link/%s", "404", "Doesn't exist"),
		// Matches remote Russian HTML Soft-404 response
		s("Taplink", "Creator", "https://taplink.cc/%s", "404", "Страница не найдена", "Page not found"),
		s("Carrd", "Creator", "https://%s.carrd.co", "Site Not Found", "404"),
		s("WordPress", "Creator", "https://%s.wordpress.com", "doesn&#8217;t exist", "doesn't exist"),
		s("Blogger", "Creator", "https://%s.blogspot.com", "Blog has been removed", "Blog not found"),
		s("Wix", "Creator", "https://%s.wixsite.com/website", "404", "Error 404"),
		s("Telegraph", "Creator", "https://telegra.ph/%s", "Page not found", "404"),
		s("Write.as", "Creator", "https://write.as/%s/", "Page not found", "404"),
		s("Ghost / Read.cv", "Creator", "https://read.cv/%s", "404", "Profile not found"),
		s("Peerlist", "Creator", "https://peerlist.io/%s", "404", "Profile Not Found"),
		s("SpeakerDeck", "Creator", "https://speakerdeck.com/%s", "Not Found", "404"),
		s("SlideShare", "Creator", "https://www.slideshare.net/%s", "Page Not Found", "404"),
		s("Issuu", "Creator", "https://issuu.com/%s", "Page not found", "404"),
		s("Scribd", "Creator", "https://www.scribd.com/%s", "Page not found", "404"),

		// --- MEDIA / DESIGN / MUSIC / PHOTO (26) ---
		s("Behance", "Media", "https://www.behance.net/%s", "Oops! We can’t find that page", "404"),
		s("Dribbble", "Media", "https://dribbble.com/%s", "Whoops, that page is gone", "404"),
		s("ArtStation", "Media", "https://www.artstation.com/%s", "404", "Page Not Found"),
		s("DeviantArt", "Media", "https://www.deviantart.com/%s", "404", "Llama Not Found"),
		s("Unsplash", "Media", "https://unsplash.com/@%s", "Page not found", "404"),
		s("Flickr", "Media", "https://www.flickr.com/people/%s/", "Page Not Found", "404"),
		s("500px", "Media", "https://500px.com/p/%s", "404", "Not Found"),
		s("Pexels", "Media", "https://www.pexels.com/@%s/", "404", "Page not found"),
		s("Figma Community", "Media", "https://www.figma.com/@%s", "404", "Page not found"),
		s("Sketchfab", "Media", "https://sketchfab.com/%s", "404", "Page not found"),
		s("Thingiverse", "Media", "https://www.thingiverse.com/%s/designs", "404", "Something went wrong"),
		s("Printables", "Media", "https://www.printables.com/@%s", "404", "Not Found"),
		s("SoundCloud", "Media", "https://soundcloud.com/%s", "We can't find that user", "404"),
		s("Bandcamp", "Media", "https://bandcamp.com/%s", "Sorry, that something isn’t here", "404"),
		s("Last.fm", "Media", "https://www.last.fm/user/%s", "Page Not Found", "404"),
		s("Mixcloud", "Media", "https://api.mixcloud.com/%s/", "UserNotFoundException", "error"),
		s("Genius", "Media", "https://genius.com/%s", "Oops! Page not found", "404"),
		s("Discogs", "Media", "https://www.discogs.com/user/%s", "404", "Page not found"),
		s("Vimeo", "Media", "https://vimeo.com/%s", "Sorry, we couldn’t find that page", "404"),
		s("Dailymotion", "Media", "https://api.dailymotion.com/user/%s", "not_found", "error"),
		s("Letterboxd", "Media", "https://letterboxd.com/%s/", "Sorry, we can’t find the page", "404"),
		s("MyAnimeList", "Media", "https://myanimelist.net/profile/%s", "404 Not Found", "Failed to find"),
		s("AniList", "Media", "https://anilist.co/user/%s/", "Page Not Found", "404"),
		s("Trakt.tv", "Media", "https://trakt.tv/users/%s", "404", "doesn't exist"),
		s("Goodreads", "Media", "https://www.goodreads.com/%s", "Page not found", "404"),
		s("Freesound", "Media", "https://freesound.org/people/%s/", "Page not found", "404"),

		// --- GAMING (18) ---
		s("itch.io", "Gaming", "https://%s.itch.io", "Couldn't find the page", "404"),
		s("osu!", "Gaming", "https://osu.ppy.sh/users/%s", "User not found!", "404"),
		s("Speedrun.com", "Gaming", "https://www.speedrun.com/api/v1/users/%s", "404", "User could not be found"),
		s("Roblox", "Gaming", "https://www.roblox.com/user.aspx?username=%s", "Page cannot be found", "404"),
		s("GOG", "Gaming", "https://www.gog.com/u/%s", "404", "Page not found"),
		s("PSNProfiles", "Gaming", "https://psnprofiles.com/%s", "PSN Profile could not be found"),
		s("Tracker.gg", "Gaming", "https://tracker.gg/tracker/profile/riot/%s", "404"),
		s("Faceit", "Gaming", "https://open.faceit.com/data/v4/players?nickname=%s", "not found"),
		s("SpigotMC", "Gaming", "https://www.spigotmc.org/members/?username=%s", "The specified member cannot be found"),
		s("Bukkit", "Gaming", "https://dev.bukkit.org/members/%s", "Not found", "404"),
		s("PlanetMinecraft", "Gaming", "https://www.planetminecraft.com/member/%s/", "Member Not Found", "404"),
		s("NexusMods", "Gaming", "https://next.nexusmods.com/profile/%s", "Not found", "404"),
		s("GameJolt", "Gaming", "https://gamejolt.com/@%s", "404"),
		s("Newgrounds", "Gaming", "https://%s.newgrounds.com", "No user found", "404"),
		s("BoardGameGeek", "Gaming", "https://boardgamegeek.com/user/%s", "User not found"),
		s("Roll20", "Gaming", "https://app.roll20.net/users/search?q=%s", "No results"),
		s("Monkeytype", "Gaming", "https://api.monkeytype.com/users/%s/profile", "User not found", "404"),
		s("Typeracer", "Gaming", "https://data.typeracer.com/pit/profile?user=%s", "Profile Not Found"),

		// --- CRYPTO / WEB3 / FINANCE (12) ---
		s("TradingView", "Crypto", "https://www.tradingview.com/u/%s/", "Page not found", "404"),
		s("Dune Analytics", "Crypto", "https://dune.com/%s", "404", "Not Found"),
		s("Mirror.xyz", "Crypto", "https://mirror.xyz/%s.eth", "404", "Not Found"),
		s("Rarible", "Crypto", "https://rarible.com/%s", "404", "Not found"),
		s("Foundation", "Crypto", "https://foundation.app/@%s", "404", "Not Found"),
		s("SuperRare", "Crypto", "https://superrare.com/%s", "404", "Not found"),
		s("Zora", "Crypto", "https://zora.co/@%s", "404", "Not Found"),
		s("Warpcast (Farcaster)", "Crypto", "https://warpcast.com/%s", "404", "Unable to load"),
		s("CoinMarketCap", "Crypto", "https://coinmarketcap.com/community/profile/%s/", "404", "Not Found"),
		s("DeBank", "Crypto", "https://debank.com/Hi/%s", "404"),
		s("Gitcoin", "Crypto", "https://gitcoin.co/%s", "404", "Page Not Found"),

		// --- SCIENCE / WIKI / MAPS / WORK (14) ---
		s("Wikipedia (EN)", "Science", "https://en.wikipedia.org/w/api.php?action=query&list=users&ususers=%s&format=json", `"missing":""`),
		s("Wikipedia (RU)", "Science", "https://ru.wikipedia.org/w/api.php?action=query&list=users&ususers=%s&format=json", `"missing":""`),
		// Matches remote Russian HTML Soft-404 response
		s("OpenStreetMap", "Science", "https://www.openstreetmap.org/user/%s", "does not exist", "не существует", "404"),
		s("iNaturalist", "Science", "https://api.inaturalist.org/v1/users/autocomplete?q=%s", `"total_results":0`),
		s("Duolingo", "Science", "https://www.duolingo.com/2017-06-30/users?username=%s", `"users":[]`),
		s("Memrise", "Science", "https://app.memrise.com/user/%s/", "Page not found", "404"),
		s("ProductHunt", "Work", "https://www.producthunt.com/@%s", "Page not found", "404"),
		s("IndieHackers", "Work", "https://www.indiehackers.com/%s", "404", "not found"),
		s("Freelancer.com", "Work", "https://www.freelancer.com/u/%s", "Page not found", "404"),
		s("Fiverr", "Work", "https://www.fiverr.com/%s", "Page Not Found", "404"),
		s("PeoplePerHour", "Work", "https://www.peopleperhour.com/freelancer/%s", "404", "Page not found"),
		s("Crowdin", "Work", "https://crowdin.com/profile/%s", "404", "Page Not Found"),
		s("Docker Forums", "Work", "https://forums.docker.com/u/%s.json", "not_found", "errors"),
		s("Mozilla Discourse", "Work", "https://discourse.mozilla.org/u/%s.json", "not_found", "errors"),
	}
}

func prettyNickProfileURL(site, rawURL, nick string) string {
	n := strings.TrimSpace(nick)
	if n == "" {
		return rawURL
	}
	switch site {
	case "Wikipedia (EN)":
		return "https://en.wikipedia.org/wiki/User:" + n
	case "Wikipedia (RU)":
		return "https://ru.wikipedia.org/wiki/User:" + n
	case "Duolingo":
		return "https://www.duolingo.com/profile/" + n
	case "iNaturalist":
		return "https://www.inaturalist.org/people/" + n
	case "Monkeytype":
		return "https://monkeytype.com/profile/" + n
	default:
		return rawURL
	}
}
