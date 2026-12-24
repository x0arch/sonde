package main

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// PHONE OSINT — 100% offline phone number analysis (ITU-T E.164,
// DEF/ABC code tables for RU, KZ, BY, UA, UZ, CIS, Europe, US/NANP,
// satellite networks, and Telegram +888 anonymous virtual numbers).
// ---------------------------------------------------------------------------

type PhoneReport struct {
	RawInput       string   `json:"raw_input"`
	E164           string   `json:"e164"`
	DigitsOnly     string   `json:"digits_only"`
	NationalFormat string   `json:"national_format"`
	ValidLength    bool     `json:"valid_length"`
	CountryCode    string   `json:"calling_code"`
	ISO2           string   `json:"country_iso2"`
	CountryName    string   `json:"country_name"`
	Region         string   `json:"region,omitempty"`
	Carrier        string   `json:"original_carrier,omitempty"`
	MNPNote        string   `json:"mnp_portability_note,omitempty"`
	LineType       string   `json:"line_type"` // MOBILE | LANDLINE | TOLL_FREE | VOIP / VIRTUAL | SATELLITE
	Timezone       string   `json:"timezone"`
	AntifraudFlags []string `json:"antifraud_flags,omitempty"`
	MessengerLinks []string `json:"messenger_links"`
	OSINTDorks     []string `json:"osint_search_dorks"`
	TimestampUTC   string   `json:"timestamp_utc"`
}

type countryDialSpec struct {
	Prefix  string
	ISO2    string
	Name    string
	TZ      string
	MinNSN  int
	MaxNSN  int
	DefType string
}

var worldDialSpecs = []countryDialSpec{
	// Special / Virtual / Satellite (longest prefixes first)
	{"88216", "SAT", "Thuraya Satellite Network", "UTC", 8, 8, "SATELLITE"},
	{"8816", "SAT", "Iridium Satellite Network", "UTC", 8, 9, "SATELLITE"},
	{"8817", "SAT", "Iridium Satellite Network", "UTC", 8, 9, "SATELLITE"},
	{"888", "ANON", "Telegram Anonymous Numbers (Fragment NFT +888)", "UTC", 8, 8, "VOIP / VIRTUAL (Web3 Blockchain Number)"},
	{"870", "SAT", "Inmarsat SNAC Satellite", "UTC", 9, 9, "SATELLITE"},
	// 3-digit CIS, Europe & Asia
	{"998", "UZ", "Uzbekistan", "UTC+5 (Asia/Tashkent)", 9, 9, "MOBILE/LANDLINE"},
	{"996", "KG", "Kyrgyzstan", "UTC+6 (Asia/Bishkek)", 9, 9, "MOBILE/LANDLINE"},
	{"995", "GE", "Georgia", "UTC+4 (Asia/Tbilisi)", 9, 9, "MOBILE/LANDLINE"},
	{"994", "AZ", "Azerbaijan", "UTC+4 (Asia/Baku)", 9, 9, "MOBILE/LANDLINE"},
	{"993", "TM", "Turkmenistan", "UTC+5 (Asia/Ashgabat)", 8, 8, "MOBILE/LANDLINE"},
	{"992", "TJ", "Tajikistan", "UTC+5 (Asia/Dushanbe)", 9, 9, "MOBILE/LANDLINE"},
	{"380", "UA", "Ukraine", "UTC+2/+3 (Europe/Kyiv)", 9, 9, "MOBILE/LANDLINE"},
	{"375", "BY", "Belarus", "UTC+3 (Europe/Minsk)", 9, 9, "MOBILE/LANDLINE"},
	{"374", "AM", "Armenia", "UTC+4 (Asia/Yerevan)", 8, 8, "MOBILE/LANDLINE"},
	{"373", "MD", "Moldova", "UTC+2/+3 (Europe/Chisinau)", 8, 8, "MOBILE/LANDLINE"},
	{"372", "EE", "Estonia", "UTC+2/+3 (Europe/Tallinn)", 7, 8, "MOBILE/VOIP"},
	{"371", "LV", "Latvia", "UTC+2/+3 (Europe/Riga)", 8, 8, "MOBILE/LANDLINE"},
	{"370", "LT", "Lithuania", "UTC+2/+3 (Europe/Vilnius)", 8, 8, "MOBILE/LANDLINE"},
	{"972", "IL", "Israel", "UTC+2/+3 (Asia/Jerusalem)", 8, 9, "MOBILE/LANDLINE"},
	{"971", "AE", "United Arab Emirates", "UTC+4 (Asia/Dubai)", 8, 9, "MOBILE/LANDLINE"},
	{"974", "QA", "Qatar", "UTC+3 (Asia/Qatar)", 8, 8, "MOBILE/LANDLINE"},
	{"966", "SA", "Saudi Arabia", "UTC+3 (Asia/Riyadh)", 8, 9, "MOBILE/LANDLINE"},
	{"852", "HK", "Hong Kong", "UTC+8 (Asia/Hong_Kong)", 8, 8, "MOBILE/LANDLINE"},
	{"886", "TW", "Taiwan", "UTC+8 (Asia/Taipei)", 8, 9, "MOBILE/LANDLINE"},
	{"381", "RS", "Serbia", "UTC+1/+2 (Europe/Belgrade)", 8, 9, "MOBILE/LANDLINE"},
	{"382", "ME", "Montenegro", "UTC+1/+2 (Europe/Podgorica)", 8, 8, "MOBILE/LANDLINE"},
	{"359", "BG", "Bulgaria", "UTC+2/+3 (Europe/Sofia)", 8, 9, "MOBILE/LANDLINE"},
	{"358", "FI", "Finland", "UTC+2/+3 (Europe/Helsinki)", 7, 10, "MOBILE/LANDLINE"},
	{"357", "CY", "Cyprus", "UTC+2/+3 (Asia/Nicosia)", 8, 8, "MOBILE/LANDLINE"},
	{"353", "IE", "Ireland", "UTC+0/+1 (Europe/Dublin)", 8, 9, "MOBILE/LANDLINE"},
	{"351", "PT", "Portugal", "UTC+0/+1 (Europe/Lisbon)", 9, 9, "MOBILE/LANDLINE"},
	{"420", "CZ", "Czechia", "UTC+1/+2 (Europe/Prague)", 9, 9, "MOBILE/LANDLINE"},
	{"421", "SK", "Slovakia", "UTC+1/+2 (Europe/Bratislava)", 9, 9, "MOBILE/LANDLINE"},
	// 2-digit Major Countries
	{"90", "TR", "Turkey", "UTC+3 (Europe/Istanbul)", 10, 10, "MOBILE/LANDLINE"},
	{"91", "IN", "India", "UTC+5:30 (Asia/Kolkata)", 10, 10, "MOBILE/LANDLINE"},
	{"86", "CN", "China", "UTC+8 (Asia/Shanghai)", 10, 11, "MOBILE/LANDLINE"},
	{"84", "VN", "Vietnam", "UTC+7 (Asia/Ho_Chi_Minh)", 9, 10, "MOBILE/LANDLINE"},
	{"82", "KR", "South Korea", "UTC+9 (Asia/Seoul)", 9, 10, "MOBILE/LANDLINE"},
	{"81", "JP", "Japan", "UTC+9 (Asia/Tokyo)", 9, 10, "MOBILE/LANDLINE"},
	{"66", "TH", "Thailand", "UTC+7 (Asia/Bangkok)", 8, 9, "MOBILE/LANDLINE"},
	{"65", "SG", "Singapore", "UTC+8 (Asia/Singapore)", 8, 8, "MOBILE/LANDLINE"},
	{"63", "PH", "Philippines", "UTC+8 (Asia/Manila)", 9, 10, "MOBILE/LANDLINE"},
	{"62", "ID", "Indonesia", "UTC+7..+9 (Asia/Jakarta)", 9, 12, "MOBILE/LANDLINE"},
	{"61", "AU", "Australia", "UTC+8..+11 (Australia/Sydney)", 9, 9, "MOBILE/LANDLINE"},
	{"60", "MY", "Malaysia", "UTC+8 (Asia/Kuala_Lumpur)", 9, 10, "MOBILE/LANDLINE"},
	{"55", "BR", "Brazil", "UTC-3 (America/Sao_Paulo)", 10, 11, "MOBILE/LANDLINE"},
	{"54", "AR", "Argentina", "UTC-3 (America/Argentina/Buenos_Aires)", 10, 10, "MOBILE/LANDLINE"},
	{"52", "MX", "Mexico", "UTC-6 (America/Mexico_City)", 10, 10, "MOBILE/LANDLINE"},
	{"49", "DE", "Germany", "UTC+1/+2 (Europe/Berlin)", 9, 12, "MOBILE/LANDLINE"},
	{"48", "PL", "Poland", "UTC+1/+2 (Europe/Warsaw)", 9, 9, "MOBILE/LANDLINE"},
	{"47", "NO", "Norway", "UTC+1/+2 (Europe/Oslo)", 8, 8, "MOBILE/LANDLINE"},
	{"46", "SE", "Sweden", "UTC+1/+2 (Europe/Stockholm)", 8, 9, "MOBILE/LANDLINE"},
	{"45", "DK", "Denmark", "UTC+1/+2 (Europe/Copenhagen)", 8, 8, "MOBILE/LANDLINE"},
	{"44", "GB", "United Kingdom", "UTC+0/+1 (Europe/London)", 9, 10, "MOBILE/LANDLINE"},
	{"43", "AT", "Austria", "UTC+1/+2 (Europe/Vienna)", 9, 12, "MOBILE/LANDLINE"},
	{"41", "CH", "Switzerland", "UTC+1/+2 (Europe/Zurich)", 9, 9, "MOBILE/LANDLINE"},
	{"40", "RO", "Romania", "UTC+2/+3 (Europe/Bucharest)", 9, 9, "MOBILE/LANDLINE"},
	{"39", "IT", "Italy", "UTC+1/+2 (Europe/Rome)", 9, 10, "MOBILE/LANDLINE"},
	{"36", "HU", "Hungary", "UTC+1/+2 (Europe/Budapest)", 8, 9, "MOBILE/LANDLINE"},
	{"34", "ES", "Spain", "UTC+1/+2 (Europe/Madrid)", 9, 9, "MOBILE/LANDLINE"},
	{"33", "FR", "France", "UTC+1/+2 (Europe/Paris)", 9, 9, "MOBILE/LANDLINE"},
	{"32", "BE", "Belgium", "UTC+1/+2 (Europe/Brussels)", 8, 9, "MOBILE/LANDLINE"},
	{"31", "NL", "Netherlands", "UTC+1/+2 (Europe/Amsterdam)", 9, 9, "MOBILE/LANDLINE"},
	{"30", "GR", "Greece", "UTC+2/+3 (Europe/Athens)", 10, 10, "MOBILE/LANDLINE"},
	{"27", "ZA", "South Africa", "UTC+2 (Africa/Johannesburg)", 9, 9, "MOBILE/LANDLINE"},
	{"20", "EG", "Egypt", "UTC+2/+3 (Africa/Cairo)", 9, 10, "MOBILE/LANDLINE"},
	// 1-digit NANP (+1) & RU/KZ (+7)
	{"7", "RU", "Russia", "UTC+2..+12", 10, 10, "MOBILE/LANDLINE"},
	{"1", "US/CA", "United States / Canada (NANP)", "UTC-10..-4", 10, 10, "MOBILE/LANDLINE/VOIP"},
}

// Russian mobile carrier DEF codes (900..999)
var ruMobileDEF = map[string]string{
	"900": "Tele2 / Rostelecom",
	"901": "Tele2 / Sky Link",
	"902": "Tele2 / Rostelecom / Motiv",
	"903": "Beeline (VimpelCom)",
	"904": "Tele2 / Motiv",
	"905": "Beeline (VimpelCom)",
	"906": "Beeline (VimpelCom)",
	"908": "Tele2 / Motiv",
	"909": "Beeline (VimpelCom)",
	"910": "MTS",
	"911": "MTS (Northwest / Saint Petersburg)",
	"912": "MTS (Urals)",
	"913": "MTS (Siberia: Novosibirsk / Krasnoyarsk / Kuzbass / Altai / Tomsk)",
	"914": "MTS (Far East / Zabaykalsky)",
	"915": "MTS (Central / Moscow)",
	"916": "MTS (Moscow & Moscow Oblast)",
	"917": "MTS (Moscow / Volga / Bashkortostan / Tatarstan)",
	"918": "MTS (South: Krasnodar / Rostov / Caucasus)",
	"919": "MTS (Central / Urals / South)",
	"920": "MegaFon (Central / Volga)",
	"921": "MegaFon (Northwest / Saint Petersburg)",
	"922": "MegaFon (Urals / Tyumen / KhMAO / YaNAO)",
	"923": "MegaFon (Siberia: Novosibirsk / Kuzbass / Krasnoyarsk / Altai)",
	"924": "MegaFon (Far East / Irkutsk)",
	"925": "MegaFon (Moscow & Moscow Oblast)",
	"926": "MegaFon (Moscow & Moscow Oblast)",
	"927": "MegaFon (Volga)",
	"928": "MegaFon (South / North Caucasus)",
	"929": "MegaFon (Federal pool: Moscow / Regions)",
	"930": "MegaFon (Central / Volga)",
	"931": "MegaFon (Northwest / Saint Petersburg)",
	"932": "MegaFon (Urals)",
	"933": "MegaFon / T-Mobile (Siberia / Federal MVNO)",
	"934": "MegaFon",
	"936": "MegaFon (Moscow)",
	"937": "MegaFon (Volga)",
	"938": "MegaFon (South / Caucasus)",
	"939": "MegaFon / Tattelecom (Letai)",
	"941": "Abkhazia (A-Mobile / Aquafon)",
	"949": "Donetsk (Phoenix)",
	"950": "Tele2",
	"951": "Tele2",
	"952": "Tele2",
	"953": "Tele2",
	"958": "Rostelecom / MVNO (SberMobile / Gazprombank Mobile / MCN)",
	"959": "Luhansk (MKS / Lugakom)",
	"960": "Beeline (Regions)",
	"961": "Beeline (Regions)",
	"962": "Beeline (Federal pool)",
	"963": "Beeline (Moscow / Regions)",
	"964": "Beeline (Moscow / Regions)",
	"965": "Beeline (Moscow / Saint Petersburg / Regions)",
	"966": "Beeline / MVNO",
	"967": "Beeline",
	"968": "Beeline (Moscow / Regions)",
	"969": "Beeline / Yota",
	"977": "Tele2 (Moscow) / SberMobile / MGTS",
	"978": "Crimea / Sevastopol (Win Mobile / Volna Mobile / Miranda)",
	"980": "MTS / Gazprombank Mobile",
	"981": "MTS (Northwest / Saint Petersburg)",
	"982": "MTS (Urals)",
	"983": "MTS (Siberia)",
	"984": "MTS (Far East)",
	"985": "MTS (Moscow & Moscow Oblast)",
	"986": "MTS (Tatarstan / Orenburg)",
	"987": "MTS (Volga)",
	"988": "MTS (South / Caucasus)",
	"989": "MTS (Krasnodar / Rostov / Dagestan)",
	"991": "Tele2 / Rostelecom",
	"992": "Tele2 / Urals",
	"993": "T-Mobile (Tinkoff Mobile) / Tele2 / Yota",
	"994": "Tele2 (Far East)",
	"995": "T-Mobile (Tinkoff Mobile) / VTB Mobile / Yota (MVNO)",
	"996": "Yota (Scartel) / Tele2",
	"997": "MTS / Special Communications",
	"999": "Yota (Scartel) / MegaFon",
}

// ABC area codes for major Russian cities (landline and VoIP numbers)
var ruCityABC = map[string]struct {
	Region string
	TZ     string
}{
	"495": {"Moscow", "UTC+3 (Europe/Moscow)"},
	"499": {"Moscow", "UTC+3 (Europe/Moscow)"},
	"498": {"Moscow Oblast", "UTC+3 (Europe/Moscow)"},
	"496": {"Moscow Oblast", "UTC+3 (Europe/Moscow)"},
	"812": {"Saint Petersburg", "UTC+3 (Europe/Moscow)"},
	"813": {"Leningrad Oblast", "UTC+3 (Europe/Moscow)"},
	"401": {"Kaliningrad Oblast", "UTC+2 (Europe/Kaliningrad)"},
	"831": {"Nizhny Novgorod", "UTC+3 (Europe/Moscow)"},
	"843": {"Kazan (Tatarstan)", "UTC+3 (Europe/Moscow)"},
	"846": {"Samara", "UTC+4 (Europe/Samara)"},
	"844": {"Volgograd", "UTC+3 (Europe/Volgograd)"},
	"845": {"Saratov", "UTC+4 (Europe/Saratov)"},
	"861": {"Krasnodar Krai", "UTC+3 (Europe/Moscow)"},
	"862": {"Sochi", "UTC+3 (Europe/Moscow)"},
	"863": {"Rostov-on-Don", "UTC+3 (Europe/Moscow)"},
	"865": {"Stavropol", "UTC+3 (Europe/Moscow)"},
	"473": {"Voronezh", "UTC+3 (Europe/Moscow)"},
	"343": {"Yekaterinburg (Sverdlovsk Oblast)", "UTC+5 (Asia/Yekaterinburg)"},
	"351": {"Chelyabinsk", "UTC+5 (Asia/Yekaterinburg)"},
	"347": {"Ufa (Bashkortostan)", "UTC+5 (Asia/Yekaterinburg)"},
	"342": {"Perm Krai", "UTC+5 (Asia/Yekaterinburg)"},
	"345": {"Tyumen", "UTC+5 (Asia/Yekaterinburg)"},
	"381": {"Omsk", "UTC+6 (Asia/Omsk)"},
	"383": {"Novosibirsk", "UTC+7 (Asia/Novosibirsk)"},
	"382": {"Tomsk", "UTC+7 (Asia/Tomsk)"},
	"384": {"Kemerovo Oblast (Kuzbass)", "UTC+7 (Asia/Novokuznetsk)"},
	"385": {"Altai Krai (Barnaul)", "UTC+7 (Asia/Barnaul)"},
	"391": {"Krasnoyarsk Krai", "UTC+7 (Asia/Krasnoyarsk)"},
	"395": {"Irkutsk Oblast", "UTC+8 (Asia/Irkutsk)"},
	"411": {"Sakha Republic (Yakutia)", "UTC+9 (Asia/Yakutsk)"},
	"421": {"Khabarovsk Krai", "UTC+10 (Asia/Vladivostok)"},
	"423": {"Vladivostok (Primorsky Krai)", "UTC+10 (Asia/Vladivostok)"},
	"424": {"Sakhalin Oblast", "UTC+11 (Asia/Sakhalin)"},
	"415": {"Kamchatka Krai", "UTC+12 (Asia/Kamchatka)"},
}

func inferRURegionByDEF(def string) (region, tz string) {
	switch def {
	case "913", "923", "983":
		return "Siberian FD (Novosibirsk / Krasnoyarsk / Kuzbass / Tomsk / Altai)", "UTC+7"
	case "911", "921", "931", "981":
		return "Northwestern FD (Saint Petersburg & Leningrad Oblast)", "UTC+3"
	case "912", "922", "932", "982", "992":
		return "Ural FD (Yekaterinburg / Chelyabinsk / Tyumen)", "UTC+5"
	case "914", "924", "984", "994":
		return "Far Eastern FD / Eastern Siberia", "UTC+8..+10"
	case "916", "925", "926", "936", "977", "985":
		return "Moscow & Moscow Oblast", "UTC+3"
	case "918", "928", "938", "988", "989":
		return "Southern / North Caucasian FD (Krasnodar / Rostov / Caucasus)", "UTC+3"
	case "927", "937", "986", "987":
		return "Volga FD (Tatarstan / Samara / Bashkortostan)", "UTC+3..+5"
	case "978":
		return "Crimea / Sevastopol", "UTC+3"
	default:
		return "Russian Federation (multi-region DEF pool)", "UTC+3..+12"
	}
}

func normalizeInputPhoneDigits(raw string) (digits string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty phone number")
	}
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	d := b.String()
	if strings.HasPrefix(d, "00") && len(d) > 9 {
		d = d[2:]
	}
	// RU/KZ national trunk prefix 8 (89XXXXXXXXX, 8495XXXXXXX, 8800XXXXXXX)
	if len(d) == 11 && d[0] == '8' && !strings.HasPrefix(s, "+") {
		d = "7" + d[1:]
	}
	// 10-digit local RU mobile format (9XXXXXXXXX)
	if len(d) == 10 && d[0] == '9' && !strings.HasPrefix(s, "+") {
		d = "7" + d
	}
	if len(d) < 7 || len(d) > 15 {
		return "", fmt.Errorf("invalid phone length (%d digits; ITU-T E.164 requires 7..15 digits)", len(d))
	}
	return d, nil
}

func ParsePhoneOffline(raw string) (PhoneReport, error) {
	digits, err := normalizeInputPhoneDigits(raw)
	if err != nil {
		return PhoneReport{}, err
	}

	var matched *countryDialSpec
	for i := range worldDialSpecs {
		if strings.HasPrefix(digits, worldDialSpecs[i].Prefix) {
			matched = &worldDialSpecs[i]
			break
		}
	}

	rep := PhoneReport{
		RawInput:     strings.TrimSpace(raw),
		E164:         "+" + digits,
		DigitsOnly:   digits,
		TimestampUTC: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
	}

	if matched == nil {
		rep.CountryCode = "+" + digits[:minInt(3, len(digits))]
		rep.ISO2 = "INTL"
		rep.CountryName = "International ITU-T E.164 Range"
		rep.LineType = "UNKNOWN"
		rep.Timezone = "UTC"
		rep.ValidLength = len(digits) >= 8 && len(digits) <= 15
		rep.NationalFormat = rep.E164
	} else {
		nsn := digits[len(matched.Prefix):]
		rep.CountryCode = "+" + matched.Prefix
		rep.ISO2 = matched.ISO2
		rep.CountryName = matched.Name
		rep.Timezone = matched.TZ
		rep.LineType = matched.DefType
		rep.ValidLength = len(nsn) >= matched.MinNSN && len(nsn) <= matched.MaxNSN
		rep.NationalFormat = rep.E164

		// Country-specific parsing
		switch matched.Prefix {
		case "888":
			if len(nsn) == 8 {
				rep.NationalFormat = fmt.Sprintf("+888 %s %s", nsn[:4], nsn[4:])
			}
			rep.Carrier = "Fragment / TON Blockchain Virtual Identity"
			rep.AntifraudFlags = append(rep.AntifraudFlags, "Anonymous Telegram Web3 number (+888): no SIM card or carrier KYC")

		case "7":
			if len(nsn) == 10 {
				p3 := nsn[:3]
				rep.NationalFormat = fmt.Sprintf("+7 (%s) %s-%s-%s", p3, nsn[3:6], nsn[6:8], nsn[8:10])
				switch {
				case nsn[0] == '6' || nsn[0] == '7':
					// Kazakhstan (+7 6xx / +7 7xx)
					rep.ISO2 = "KZ"
					rep.CountryName = "Kazakhstan"
					rep.Timezone = "UTC+5 (Asia/Almaty)"
					kzCarriers := map[string]string{
						"700": "Altel / Tele2 Kazakhstan", "701": "Kcell / Activ", "702": "Kcell / Activ",
						"705": "Beeline Kazakhstan", "706": "Izi (Beeline MVNO)", "707": "Tele2 Kazakhstan",
						"708": "Altel 4G", "747": "Tele2 Kazakhstan", "771": "Beeline Kazakhstan",
						"775": "Kcell / Activ", "776": "Beeline Kazakhstan", "777": "Beeline Kazakhstan",
						"778": "Kcell / Activ",
					}
					if c, ok := kzCarriers[p3]; ok {
						rep.LineType = "MOBILE"
						rep.Carrier = c
						rep.MNPNote = "MNP (number portability) is active in KZ; original pool carrier is shown"
					} else if p3 == "727" {
						rep.LineType = "LANDLINE"
						rep.Region = "Almaty"
					} else if p3 == "717" {
						rep.LineType = "LANDLINE"
						rep.Region = "Astana"
					} else {
						rep.LineType = "LANDLINE / CORPORATE"
					}
				case p3 == "800":
					rep.LineType = "TOLL_FREE"
					rep.Carrier = "Federal toll-free number 8-800"
					rep.AntifraudFlags = append(rep.AntifraudFlags, "Toll-free hotline (8-800): cannot belong to an individual subscriber")
				case p3 == "803" || p3 == "809":
					rep.LineType = "PREMIUM_RATE"
					rep.AntifraudFlags = append(rep.AntifraudFlags, "Premium-rate line (8-803 / 8-809)!")
				case nsn[0] == '9':
					rep.LineType = "MOBILE"
					rep.Carrier = firstNonEmpty(ruMobileDEF[p3], "Russian mobile carrier (DEF "+p3+")")
					reg, tz := inferRURegionByDEF(p3)
					rep.Region = reg
					rep.Timezone = tz
					rep.MNPNote = "MNP (number portability) is active in RU; carrier resolved from original Rossvyaz DEF registry"
					if strings.Contains(rep.Carrier, "MVNO") || strings.Contains(rep.Carrier, "T-Mobile") || strings.Contains(rep.Carrier, "SberMobile") || p3 == "993" || p3 == "995" {
						rep.AntifraudFlags = append(rep.AntifraudFlags, "Banking MVNO pool (frequently used for virtual or secondary lines)")
					}
				default:
					rep.LineType = "LANDLINE / SIP"
					if city, ok := ruCityABC[p3]; ok {
						rep.Region = city.Region
						rep.Timezone = city.TZ
					} else {
						rep.Region = "Russian regional ABC code (" + p3 + ")"
					}
				}
			}

		case "375": // Belarus
			if len(nsn) == 9 {
				p2 := nsn[:2]
				rep.NationalFormat = fmt.Sprintf("+375 (%s) %s-%s-%s", p2, nsn[2:5], nsn[5:7], nsn[7:9])
				by := map[string]string{
					"25": "life:) Belarus", "29": "A1 / MTS Belarus", "33": "MTS Belarus", "44": "A1 Belarus",
				}
				if c, ok := by[p2]; ok {
					rep.LineType = "MOBILE"
					rep.Carrier = c
				} else if p2 == "17" {
					rep.LineType = "LANDLINE"
					rep.Region = "Minsk"
				}
			}

		case "380": // Ukraine
			if len(nsn) == 9 {
				p2 := nsn[:2]
				rep.NationalFormat = fmt.Sprintf("+380 (%s) %s-%s-%s", p2, nsn[2:5], nsn[5:7], nsn[7:9])
				ua := map[string]string{
					"50": "Vodafone UA", "66": "Vodafone UA", "95": "Vodafone UA", "99": "Vodafone UA",
					"67": "Kyivstar", "68": "Kyivstar", "96": "Kyivstar", "97": "Kyivstar", "98": "Kyivstar",
					"63": "lifecell", "73": "lifecell", "93": "lifecell",
				}
				if c, ok := ua[p2]; ok {
					rep.LineType = "MOBILE"
					rep.Carrier = c
				} else if p2 == "44" {
					rep.LineType = "LANDLINE"
					rep.Region = "Kyiv"
				}
			}

		case "998": // Uzbekistan
			if len(nsn) == 9 {
				p2 := nsn[:2]
				rep.NationalFormat = fmt.Sprintf("+998 (%s) %s-%s-%s", p2, nsn[2:5], nsn[5:7], nsn[7:9])
				uz := map[string]string{
					"90": "Beeline UZ", "91": "Beeline UZ", "93": "Ucell", "94": "Ucell",
					"95": "Uzmobile", "99": "Uzmobile", "97": "Mobiuz", "88": "Humans", "33": "Perfectum",
				}
				if c, ok := uz[p2]; ok {
					rep.LineType = "MOBILE"
					rep.Carrier = c
				} else if p2 == "71" {
					rep.LineType = "LANDLINE"
					rep.Region = "Tashkent"
				}
			}

		case "1": // United States / Canada
			if len(nsn) == 10 {
				npa := nsn[:3]
				rep.NationalFormat = fmt.Sprintf("+1 (%s) %s-%s", npa, nsn[3:6], nsn[6:10])
				if npa == "800" || npa == "888" || npa == "877" || npa == "866" || npa == "855" || npa == "844" || npa == "833" {
					rep.LineType = "TOLL_FREE"
					rep.AntifraudFlags = append(rep.AntifraudFlags, "NANP toll-free line")
				} else if npa == "900" {
					rep.LineType = "PREMIUM_RATE"
				}
			}
		}
	}

	if !rep.ValidLength {
		rep.AntifraudFlags = append(rep.AntifraudFlags, "Number length does NOT match the national numbering plan for "+rep.ISO2+"!")
	}

	// Messenger links and OSINT search dorks
	rep.MessengerLinks = []string{
		"https://t.me/+" + digits,
		"https://wa.me/" + digits,
		"viber://chat?number=%2B" + digits,
	}
	if strings.HasPrefix(digits, "7") && len(digits) == 11 {
		nsn := digits[1:]
		eight := "8" + nsn
		rep.OSINTDorks = []string{
			fmt.Sprintf(`"%s" OR "%s" OR "%s"`, rep.E164, digits, eight),
			fmt.Sprintf(`"%s" OR "8 (%s) %s-%s-%s"`, rep.NationalFormat, nsn[:3], nsn[3:6], nsn[6:8], nsn[8:10]),
			fmt.Sprintf(`"%s-%s-%s" "%s"`, nsn[3:6], nsn[6:8], nsn[8:10], nsn[:3]),
		}
	} else {
		rep.OSINTDorks = []string{
			fmt.Sprintf(`"%s" OR "%s"`, rep.E164, digits),
			fmt.Sprintf(`"%s"`, rep.NationalFormat),
		}
	}
	return rep, nil
}

func RenderPhoneReport(w io.Writer, rep PhoneReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "OK"
	if !rep.ValidLength {
		badge = "FAIL"
	} else if len(rep.AntifraudFlags) > 0 {
		badge = "WARN"
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  E.164: %s   Format: %s   Country: %s [%s]",
		st.Badge(badge),
		st.BoldWhite(rep.E164),
		st.Text(rep.NationalFormat),
		st.BoldWhite(rep.CountryName),
		rep.ISO2,
	))
	head = append(head, fmt.Sprintf("Line Type: %s   Timezone: %s   E.164 Length: %s",
		st.BoldWhite(rep.LineType),
		st.Text(rep.Timezone),
		st.BoolFlag(rep.ValidLength, false),
	))
	head = append(head, st.Muted("OPSEC Mode: 100% offline analysis (phone number is never sent over the network)"))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("PHONE NUMBER PROFILE (OFFLINE TELECOM & DEF/E.164 OSINT)"), head, width, st.Dim)

	secIdx := 0
	nextSec := func() string {
		secIdx++
		return fmt.Sprintf("%02d", secIdx)
	}

	printSectionHeader(w, st, nextSec(), "Telecom Attribution (Carrier, Region, Numbering)", width)
	printKV(w, st, []kvPair{
		{Key: "International E.164", Val: st.BoldWhite(rep.E164) + "  (digits: " + rep.DigitsOnly + ")"},
		{Key: "National Format", Val: rep.NationalFormat},
		{Key: "Country / Code", Val: fmt.Sprintf("%s (%s, %s)", rep.CountryName, rep.ISO2, rep.CountryCode)},
		{Key: "Carrier (DEF Registry)", Val: firstNonEmpty(rep.Carrier, "—")},
		{Key: "Pool Region", Val: firstNonEmpty(rep.Region, "—")},
		{Key: "Timezone", Val: rep.Timezone},
		{Key: "Portability (MNP)", Val: rep.MNPNote},
	}, 24, width)

	if len(rep.AntifraudFlags) > 0 {
		printSectionHeader(w, st, nextSec(), "Antifraud Notes", width)
		for _, fl := range rep.AntifraudFlags {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("•"), st.Text(fl))
		}
	}

	printSectionHeader(w, st, nextSec(), "Quick OSINT Vectors & Search Dorks", width)
	var kv []kvPair
	for i, ml := range rep.MessengerLinks {
		kv = append(kv, kvPair{Key: fmt.Sprintf("Messenger #%d", i+1), Val: ml})
	}
	for i, dk := range rep.OSINTDorks {
		kv = append(kv, kvPair{Key: fmt.Sprintf("Search Dork #%d", i+1), Val: st.Text(dk)})
	}
	printKV(w, st, kv, 24, width)
	fmt.Fprintln(w)
}
