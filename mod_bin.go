package main

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// BIN OSINT & ANTIFRAUD — Bank card BIN / IIN lookup (first 6-8 digits)
// Payment scheme, issuer bank, country, currency, type (debit/credit/prepaid/virtual/corporate),
// Luhn Mod-10 check (full test PANs are immediately masked down to BIN!),
// plus built-in RU/CIS/Fintech registry and cascading online lookup over tunnel.
// ---------------------------------------------------------------------------

type BINReport struct {
	BIN6             string   `json:"bin6"`
	BIN8             string   `json:"bin8,omitempty"`
	MaskedInput      string   `json:"masked_input"`
	LuhnChecked      bool     `json:"luhn_checked"`
	LuhnValid        bool     `json:"luhn_valid"`
	Scheme           string   `json:"scheme"`               // VISA, MASTERCARD, MIR, UNIONPAY, AMEX, JCB, UZCARD, HUMO, BELKART
	BrandTier        string   `json:"brand_tier,omitempty"` // CLASSIC, GOLD, PLATINUM, WORLD ELITE, SIGNATURE, BUSINESS
	CardType         string   `json:"card_type"`            // DEBIT, CREDIT, PREPAID, CHARGE
	IsPrepaid        bool     `json:"is_prepaid"`
	IsVirtualFintech bool     `json:"is_virtual_or_neobank"`
	IsCommercial     bool     `json:"is_corporate_or_business"`
	IssuerBank       string   `json:"issuer_bank"`
	IssuerURL        string   `json:"issuer_website,omitempty"`
	IssuerPhone      string   `json:"issuer_phone,omitempty"`
	CountryISO2      string   `json:"country_iso2"`
	CountryName      string   `json:"country_name"`
	Currency         string   `json:"currency,omitempty"`
	AntifraudRisk    string   `json:"antifraud_risk"` // LOW | MEDIUM | HIGH
	AntifraudNotes   []string `json:"antifraud_notes,omitempty"`
	DataSource       string   `json:"data_source"`
	TunnelMode       string   `json:"tunnel_mode"`
	TimestampUTC     string   `json:"timestamp_utc"`
}

type offlineBINSpec struct {
	Prefix     string
	Scheme     string
	Bank       string
	ISO2       string
	Country    string
	Currency   string
	CardType   string
	Tier       string
	Prepaid    bool
	Virtual    bool
	Commercial bool
}

var builtinBINDatabase = []offlineBINSpec{
	// --- RUSSIA: MIR (NSPK 2200..2204) ---
	{"220220", "MIR", "Sberbank PJSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"220224", "MIR", "Sberbank PJSC", "RU", "Russia", "RUB", "CREDIT", "GOLD", false, false, false},
	{"220070", "MIR", "T-Bank (Tinkoff)", "RU", "Russia", "RUB", "DEBIT", "BLACK", false, false, false},
	{"220073", "MIR", "T-Bank (Tinkoff Business / Credit)", "RU", "Russia", "RUB", "CREDIT", "PLATINUM", false, false, false},
	{"220015", "MIR", "Alfa-Bank JSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"220024", "MIR", "VTB Bank PJSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"220001", "MIR", "Gazprombank JSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"220030", "MIR", "Raiffeisenbank JSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"220038", "MIR", "Rosselkhozbank JSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"220027", "MIR", "Promsvyazbank (PSB)", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"220028", "MIR", "MTS Bank PJSC", "RU", "Russia", "RUB", "DEBIT", "VIRTUAL/DEBIT", false, true, false},
	{"220077", "MIR", "Sovcombank PJSC (Halva)", "RU", "Russia", "RUB", "CREDIT", "INSTALLMENT", false, false, false},
	{"220029", "MIR", "Pochta Bank JSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"220412", "MIR", "Ozon Bank LLC (Ozon Card)", "RU", "Russia", "RUB", "PREPAID", "VIRTUAL", true, true, false},
	{"220431", "MIR", "Yandex Bank JSC (Yandex Pay)", "RU", "Russia", "RUB", "PREPAID", "VIRTUAL", true, true, false},
	{"220062", "MIR", "YooMoney NCO", "RU", "Russia", "RUB", "PREPAID", "VIRTUAL", true, true, false},
	{"220424", "MIR", "Wildberries Bank (WB Card)", "RU", "Russia", "RUB", "PREPAID", "VIRTUAL", true, true, false},
	// --- RUSSIA: Legacy Visa / Mastercard (domestic processing via NSPK) ---
	{"427638", "VISA", "Sberbank PJSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"427683", "VISA", "Sberbank PJSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"427901", "VISA", "Sberbank PJSC", "RU", "Russia", "RUB", "DEBIT", "GOLD", false, false, false},
	{"427427", "VISA", "Sberbank PJSC", "RU", "Russia", "RUB", "DEBIT", "PLATINUM", false, false, false},
	{"546938", "MASTERCARD", "Sberbank PJSC", "RU", "Russia", "RUB", "DEBIT", "STANDARD", false, false, false},
	{"546940", "MASTERCARD", "Sberbank PJSC", "RU", "Russia", "RUB", "DEBIT", "STANDARD", false, false, false},
	{"437772", "VISA", "T-Bank (Tinkoff)", "RU", "Russia", "RUB", "DEBIT", "PLATINUM", false, false, false},
	{"437773", "VISA", "T-Bank (Tinkoff)", "RU", "Russia", "RUB", "DEBIT", "BLACK", false, false, false},
	{"553691", "MASTERCARD", "T-Bank (Tinkoff)", "RU", "Russia", "RUB", "DEBIT", "BLACK", false, false, false},
	{"521324", "MASTERCARD", "T-Bank (Tinkoff Credit)", "RU", "Russia", "RUB", "CREDIT", "PLATINUM", false, false, false},
	{"518901", "MASTERCARD", "T-Bank Business (Corporate)", "RU", "Russia", "RUB", "DEBIT", "BUSINESS", false, false, true},
	{"458443", "VISA", "Alfa-Bank JSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"415428", "VISA", "Alfa-Bank JSC", "RU", "Russia", "RUB", "CREDIT", "CLASSIC", false, false, false},
	{"555957", "MASTERCARD", "Alfa-Bank JSC", "RU", "Russia", "RUB", "DEBIT", "WORLD", false, false, false},
	{"427229", "VISA", "VTB Bank PJSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"447520", "VISA", "Raiffeisenbank JSC", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	{"623446", "UNIONPAY", "Gazprombank (UnionPay)", "RU", "Russia", "RUB", "DEBIT", "GOLD", false, false, false},
	{"623379", "UNIONPAY", "Rosselkhozbank (UnionPay)", "RU", "Russia", "RUB", "DEBIT", "CLASSIC", false, false, false},
	// --- CIS: Kazakhstan / Belarus / Ukraine / Uzbekistan / Kyrgyzstan ---
	{"440043", "VISA", "Kaspi Bank JSC (Kaspi Gold)", "KZ", "Kazakhstan", "KZT", "DEBIT", "GOLD", false, false, false},
	{"516949", "MASTERCARD", "Kaspi Bank JSC", "KZ", "Kazakhstan", "KZT", "DEBIT", "GOLD", false, false, false},
	{"440563", "VISA", "Halyk Bank of Kazakhstan", "KZ", "Kazakhstan", "KZT", "DEBIT", "CLASSIC", false, false, false},
	{"539545", "MASTERCARD", "Freedom Bank Kazakhstan", "KZ", "Kazakhstan", "KZT", "DEBIT", "WORLD", false, true, false},
	{"404242", "VISA", "Bank CenterCredit (BCC)", "KZ", "Kazakhstan", "KZT", "DEBIT", "INFINITE/SIGNATURE", false, false, false},
	{"416851", "VISA", "Jusan Bank", "KZ", "Kazakhstan", "KZT", "DEBIT", "PLATINUM", false, false, false},
	{"414949", "VISA", "PrivatBank", "UA", "Ukraine", "UAH", "DEBIT", "CLASSIC", false, false, false},
	{"516874", "MASTERCARD", "PrivatBank", "UA", "Ukraine", "UAH", "DEBIT", "WORLD", false, false, false},
	{"537541", "MASTERCARD", "Monobank (Universal Bank)", "UA", "Ukraine", "UAH", "DEBIT", "WORLD", false, true, false},
	{"444111", "VISA", "Monobank (Universal Bank)", "UA", "Ukraine", "UAH", "DEBIT", "PLATINUM", false, true, false},
	{"911200", "BELKART", "Belarusbank (Belkart)", "BY", "Belarus", "BYN", "DEBIT", "STANDARD", false, false, false},
	{"860002", "UZCARD", "NBU / Uzcard Interbank Network", "UZ", "Uzbekistan", "UZS", "DEBIT", "NATIONAL", false, false, false},
	{"860012", "UZCARD", "Kapitalbank (Uzcard)", "UZ", "Uzbekistan", "UZS", "DEBIT", "NATIONAL", false, false, false},
	{"986008", "HUMO", "Humo (Kapitalbank / Ipak Yuli)", "UZ", "Uzbekistan", "UZS", "DEBIT", "NATIONAL", false, false, false},
	{"424207", "VISA", "Kapitalbank JSCB", "UZ", "Uzbekistan", "USD", "DEBIT", "GOLD/PLATINUM", false, false, false},
	{"416958", "VISA", "Bakai Bank OJSC", "KG", "Kyrgyzstan", "KGS", "DEBIT", "GOLD", false, false, false},
	// --- GLOBAL NEOBANKS / VIRTUAL / CRYPTO & PREPAID FINTECHS ---
	{"459654", "VISA", "Revolut Ltd", "GB", "United Kingdom / EEA", "EUR", "PREPAID", "VIRTUAL/STANDARD", true, true, false},
	{"535298", "MASTERCARD", "Revolut Ltd", "GB", "United Kingdom / EEA", "EUR", "DEBIT", "VIRTUAL", false, true, false},
	{"416598", "VISA", "Revolut Disposable Virtual Card", "LT", "Lithuania (Revolut Bank UAB)", "EUR", "PREPAID", "SINGLE-USE VIRTUAL", true, true, false},
	{"492181", "VISA", "Wise (TransferWise)", "GB", "United Kingdom", "GBP", "DEBIT", "MULTI-CURRENCY", false, true, false},
	{"535456", "MASTERCARD", "Payoneer Inc.", "US", "United States / Ireland", "USD", "PREPAID", "COMMERCIAL/PREPAID", true, true, true},
	{"529462", "MASTERCARD", "Payoneer Inc.", "US", "United States", "USD", "PREPAID", "PREPAID", true, true, false},
	{"535585", "MASTERCARD", "N26 Bank AG", "DE", "Germany", "EUR", "DEBIT", "NEOBANK", false, true, false},
	{"428837", "VISA", "Chime Financial (Bancorp / Stride)", "US", "United States", "USD", "DEBIT", "NEOBANK", false, true, false},
	{"475436", "VISA", "Privacy.com (Patriot Bank Virtual)", "US", "United States", "USD", "PREPAID", "BURNER VIRTUAL", true, true, false},
	{"493875", "VISA", "RedotPay / Crypto Prepaid Card", "HK", "Hong Kong", "USD", "PREPAID", "CRYPTO VIRTUAL", true, true, false},
	{"414720", "VISA", "Chase Bank USA (JPMorgan Chase)", "US", "United States", "USD", "CREDIT", "SAPPHIRE/SIGNATURE", false, false, false},
	{"424242", "VISA", "Stripe / Payment Gateway Test Card BIN", "US", "Test Gateway (Sandbox)", "USD", "CREDIT", "TEST SANDBOX", true, true, false},
}

func checkLuhnMod10(digits string) bool {
	if len(digits) < 12 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func detectPaymentSchemeByDigits(bin6 string) string {
	p2, _ := strconv.Atoi(bin6[:2])
	p3, _ := strconv.Atoi(bin6[:3])
	p4, _ := strconv.Atoi(bin6[:4])
	p6, _ := strconv.Atoi(bin6[:6])

	switch {
	case p4 >= 2200 && p4 <= 2204:
		return "MIR (NSPK Mir)"
	case strings.HasPrefix(bin6, "8600") || strings.HasPrefix(bin6, "5614"):
		return "UZCARD"
	case strings.HasPrefix(bin6, "9860"):
		return "HUMO"
	case strings.HasPrefix(bin6, "9112"):
		return "BELKART"
	case strings.HasPrefix(bin6, "9417"):
		return "ELCART"
	case strings.HasPrefix(bin6, "9792"):
		return "TROY"
	case bin6[0] == '4':
		return "VISA"
	case (p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720):
		return "MASTERCARD"
	case p2 == 34 || p2 == 37:
		return "AMERICAN EXPRESS"
	case p2 == 62 || p2 == 81:
		return "UNIONPAY"
	case p4 >= 3528 && p4 <= 3589:
		return "JCB"
	case p4 == 6011 || p2 == 65 || (p3 >= 644 && p3 <= 649) || (p6 >= 622126 && p6 <= 622925):
		return "DISCOVER"
	case p3 >= 300 && p3 <= 305 || p2 == 36 || p2 == 38 || p2 == 39:
		return "DINERS CLUB"
	case p2 == 50 || (p2 >= 56 && p2 <= 69):
		return "MAESTRO"
	default:
		return "UNKNOWN SCHEME"
	}
}

func RunBINCheck(ctx context.Context, rawInput string, proxy *ProxyConfig, timeout time.Duration) (BINReport, error) {
	var b strings.Builder
	for _, r := range rawInput {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	digits := b.String()
	if len(digits) < 6 {
		return BINReport{}, fmt.Errorf("not enough digits for BIN (got %d; at least the first 6 digits are required)", len(digits))
	}

	tunnelDesc := "Direct (--direct)"
	if proxy != nil {
		tunnelDesc = proxy.DisplayURL()
	}

	bin6 := digits[:6]
	bin8 := ""
	if len(digits) >= 8 {
		bin8 = digits[:8]
	}

	masked := bin6 + "•• •••• ••••"
	luhnChecked := false
	luhnValid := false
	if len(digits) >= 13 && len(digits) <= 19 {
		luhnChecked = true
		luhnValid = checkLuhnMod10(digits)
		masked = fmt.Sprintf("%s %s•• •••• %s (PAN masked; only BIN %s is sent over the network)", digits[:4], digits[4:6], digits[len(digits)-4:], bin6)
	} else if bin8 != "" {
		masked = bin8[:4] + " " + bin8[4:8] + " (BIN-8)"
	}

	rep := BINReport{
		BIN6:          bin6,
		BIN8:          bin8,
		MaskedInput:   masked,
		LuhnChecked:   luhnChecked,
		LuhnValid:     luhnValid,
		Scheme:        detectPaymentSchemeByDigits(bin6),
		CardType:      "UNKNOWN",
		IssuerBank:    "Not identified in public registries",
		AntifraudRisk: "LOW",
		DataSource:    "Algorithmic IIN parse (ISO/IEC 7812)",
		TunnelMode:    tunnelDesc,
		TimestampUTC:  time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
	}

	// 1. Built-in offline registry (instant and reliable for RU/CIS/neobank issuers)
	matchedLocal := false
	for _, sp := range builtinBINDatabase {
		if strings.HasPrefix(digits, sp.Prefix) {
			rep.Scheme = sp.Scheme
			rep.IssuerBank = sp.Bank
			rep.CountryISO2 = sp.ISO2
			rep.CountryName = sp.Country
			rep.Currency = sp.Currency
			rep.CardType = sp.CardType
			rep.BrandTier = sp.Tier
			rep.IsPrepaid = sp.Prepaid
			rep.IsVirtualFintech = sp.Virtual
			rep.IsCommercial = sp.Commercial
			rep.DataSource = "Built-in verified BIN registry (RU/CIS/Fintech)"
			matchedLocal = true
			break
		}
	}

	// 2. Online enrichment from public BIN registries (lookup.binlist.net + handyapi) over tunnel
	client := NewHTTPClient(proxy, maxDuration(timeout, 5*time.Second), false, true)
	defer client.CloseIdleConnections()

	// Attempt #1: lookup.binlist.net (supports 6 and 8 digits)
	qBin := bin6
	if bin8 != "" {
		qBin = bin8
	}
	var bl struct {
		Scheme  string `json:"scheme"`
		Type    string `json:"type"`
		Brand   string `json:"brand"`
		Prepaid *bool  `json:"prepaid"`
		Country struct {
			Alpha2   string `json:"alpha2"`
			Name     string `json:"name"`
			Currency string `json:"currency"`
		} `json:"country"`
		Bank struct {
			Name  string `json:"name"`
			URL   string `json:"url"`
			Phone string `json:"phone"`
			City  string `json:"city"`
		} `json:"bank"`
	}
	if st, err := FetchJSON(ctx, client, "https://lookup.binlist.net/"+qBin, map[string]string{
		"Accept-Version": "3",
	}, &bl, 200); err == nil && st == 200 {
		if !matchedLocal && bl.Bank.Name != "" {
			rep.IssuerBank = bl.Bank.Name
			if bl.Bank.City != "" {
				rep.IssuerBank += " (" + bl.Bank.City + ")"
			}
		}
		if rep.CountryISO2 == "" && bl.Country.Alpha2 != "" {
			rep.CountryISO2 = strings.ToUpper(bl.Country.Alpha2)
			rep.CountryName = bl.Country.Name
			rep.Currency = bl.Country.Currency
		}
		if rep.CardType == "UNKNOWN" && bl.Type != "" {
			rep.CardType = strings.ToUpper(bl.Type)
		}
		if rep.BrandTier == "" && bl.Brand != "" {
			rep.BrandTier = strings.ToUpper(bl.Brand)
		}
		if bl.Prepaid != nil && *bl.Prepaid {
			rep.IsPrepaid = true
		}
		rep.IssuerURL = firstNonEmpty(rep.IssuerURL, bl.Bank.URL)
		rep.IssuerPhone = firstNonEmpty(rep.IssuerPhone, bl.Bank.Phone)
		if matchedLocal {
			rep.DataSource += " + lookup.binlist.net"
		} else {
			rep.DataSource = "lookup.binlist.net (v3)"
		}
	} else if !matchedLocal {
		// Attempt #2: data.handyapi.com/bin/{bin6}
		var ha struct {
			Status   string `json:"Status"`
			Scheme   string `json:"Scheme"`
			Type     string `json:"Type"`
			Issuer   string `json:"Issuer"`
			CardTier string `json:"CardTier"`
			Country  struct {
				A2   string `json:"A2"`
				Name string `json:"Name"`
			} `json:"Country"`
		}
		if st2, err2 := FetchJSON(ctx, client, "https://data.handyapi.com/bin/"+bin6, nil, &ha, 200); err2 == nil && st2 == 200 && strings.EqualFold(ha.Status, "SUCCESS") {
			if ha.Issuer != "" {
				rep.IssuerBank = ha.Issuer
			}
			if ha.Country.A2 != "" {
				rep.CountryISO2 = strings.ToUpper(ha.Country.A2)
				rep.CountryName = ha.Country.Name
			}
			if ha.Type != "" {
				rep.CardType = strings.ToUpper(ha.Type)
			}
			if ha.CardTier != "" {
				rep.BrandTier = strings.ToUpper(ha.CardTier)
			}
			rep.DataSource = "data.handyapi.com/bin"
		}
	}

	// Fallback heuristic for Russian Mir cards when issuer isn't listed
	if rep.CountryISO2 == "" && strings.HasPrefix(rep.Scheme, "MIR") {
		rep.CountryISO2 = "RU"
		rep.CountryName = "Russia"
		rep.Currency = "RUB"
	}

	// Antifraud BIN analytics
	lowBank := strings.ToLower(rep.IssuerBank + " " + rep.BrandTier)
	if strings.Contains(lowBank, "virtual") || strings.Contains(lowBank, "revolut") || strings.Contains(lowBank, "privacy.com") || strings.Contains(lowBank, "yoomoney") || strings.Contains(lowBank, "ozon") || strings.Contains(lowBank, "yandex") {
		rep.IsVirtualFintech = true
	}
	if strings.Contains(lowBank, "business") || strings.Contains(lowBank, "corporate") || strings.Contains(lowBank, "commercial") {
		rep.IsCommercial = true
	}

	if rep.LuhnChecked && !rep.LuhnValid {
		rep.AntifraudRisk = "HIGH"
		rep.AntifraudNotes = append(rep.AntifraudNotes, "Luhn (Mod-10) checksum FAILED: the entered full card number is invalid!")
	}
	if bin6 == "424242" {
		rep.AntifraudRisk = "HIGH"
		rep.AntifraudNotes = append(rep.AntifraudNotes, "Sandbox/Test BIN (424242): payment gateway test card, not a real payment instrument.")
	}
	if rep.IsPrepaid || rep.CardType == "PREPAID" {
		if rep.AntifraudRisk == "LOW" {
			rep.AntifraudRisk = "MEDIUM"
		}
		rep.AntifraudNotes = append(rep.AntifraudNotes, "Prepaid card (PREPAID): often issued with simplified KYC; elevated risk in subscription/recurring antifraud.")
	}
	if rep.IsVirtualFintech {
		if rep.AntifraudRisk == "LOW" {
			rep.AntifraudRisk = "MEDIUM"
		}
		rep.AntifraudNotes = append(rep.AntifraudNotes, "Virtual / neobank issuer: easily reissued PAN (verify user GeoIP matches issuer country "+firstNonEmpty(rep.CountryISO2, "?")+").")
	}
	if rep.CountryISO2 == "RU" && (rep.Scheme == "VISA" || rep.Scheme == "MASTERCARD") {
		rep.AntifraudNotes = append(rep.AntifraudNotes, "Russian-issued Visa/Mastercard: operates domestically via NSPK; cross-border payments outside Russia are disabled.")
	}
	if len(rep.AntifraudNotes) == 0 {
		rep.AntifraudNotes = append(rep.AntifraudNotes, "Standard BIN from a traditional issuer; compare BIN country ("+firstNonEmpty(rep.CountryISO2, "—")+") with the ip module.")
	}

	return rep, nil
}

func RenderBINReport(w io.Writer, rep BINReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "OK"
	if rep.AntifraudRisk == "HIGH" {
		badge = "HIGH"
	} else if rep.AntifraudRisk == "MEDIUM" {
		badge = "WARN"
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  BIN: %s   Scheme: %s   Type: %s   Antifraud Risk: %s",
		st.Badge(badge),
		st.BoldWhite(firstNonEmpty(rep.BIN8, rep.BIN6)),
		st.BoldWhite(rep.Scheme),
		st.BoldWhite(rep.CardType),
		st.BoldWhite(rep.AntifraudRisk),
	))
	head = append(head, fmt.Sprintf("Issuer: %s   Country: %s [%s]   Currency: %s",
		st.BoldWhite(rep.IssuerBank),
		firstNonEmpty(rep.CountryName, "—"),
		firstNonEmpty(rep.CountryISO2, "—"),
		firstNonEmpty(rep.Currency, "—"),
	))
	head = append(head, fmt.Sprintf("Source: %s   OPSEC: %s", st.Muted(rep.DataSource), st.Muted(rep.TunnelMode)))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("BANK BIN / IIN PROFILE (PAYMENT & ANTIFRAUD INTEL)"), head, width, st.Dim)

	luhnTxt := "not applicable (BIN only)"
	if rep.LuhnChecked {
		if rep.LuhnValid {
			luhnTxt = "PASSED (Mod-10 OK)"
		} else {
			luhnTxt = "CHECKSUM FAILED [!]"
		}
	}

	printSectionHeader(w, st, "01", "Card Product & Issuer Attributes", width)
	printKV(w, st, []kvPair{
		{Key: "Input Sample", Val: rep.MaskedInput},
		{Key: "Luhn Check (Mod-10)", Val: luhnTxt},
		{Key: "Payment Scheme", Val: rep.Scheme},
		{Key: "Issuer Bank", Val: st.BoldWhite(rep.IssuerBank)},
		{Key: "Country / Currency", Val: strings.TrimSpace(rep.CountryName + " (" + rep.CountryISO2 + ") " + rep.Currency)},
		{Key: "Type / Tier", Val: strings.TrimSpace(rep.CardType + " · " + rep.BrandTier)},
		{Key: "Product Flags", Val: fmt.Sprintf("prepaid:%v  virtual/neobank:%v  corporate:%v", rep.IsPrepaid, rep.IsVirtualFintech, rep.IsCommercial)},
		{Key: "Issuer Contacts", Val: strings.TrimSpace(rep.IssuerURL + "  " + rep.IssuerPhone)},
	}, 24, width)

	printSectionHeader(w, st, "02", "Antifraud Analysis & Payment Profile", width)
	for _, n := range rep.AntifraudNotes {
		fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("•"), st.Text(n))
	}
	fmt.Fprintln(w)
}
