package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// WALLET OSINT — Multi-chain crypto address recon (BTC / ETH & EVM / TON / TRON / SOL)
// Balances, volume, age, first/last tx dates, tokens (ERC20/TRC20/Jetton/SPL),
// checksum validation, and Threat-Intel tags (OFAC, mixers, exchanges, scam lists).
// ---------------------------------------------------------------------------

type WalletTokenHolding struct {
	Symbol   string `json:"symbol"`
	Name     string `json:"name,omitempty"`
	Balance  string `json:"balance"`
	Contract string `json:"contract,omitempty"`
}

type WalletReport struct {
	InputAddress    string               `json:"input_address"`
	NormalizedAddr  string               `json:"normalized_address"`
	Chain           string               `json:"chain"` // BTC | ETH | TON | TRON | SOL
	AddressFormat   string               `json:"address_format"`
	ChecksumValid   bool                 `json:"checksum_valid"`
	IsContract      bool                 `json:"is_smart_contract"`
	TimestampUTC    string               `json:"timestamp_utc"`
	DurationMS      int64                `json:"duration_ms"`
	TunnelMode      string               `json:"tunnel_mode"`
	NativeBalance   string               `json:"native_balance"`
	TotalReceived   string               `json:"total_received,omitempty"`
	TotalSent       string               `json:"total_sent,omitempty"`
	TxCount         int                  `json:"tx_count"`
	FirstTxUTC      string               `json:"first_tx_utc,omitempty"`
	LastTxUTC       string               `json:"last_tx_utc,omitempty"`
	WalletAgeDays   int                  `json:"wallet_age_days,omitempty"`
	DomainAlias     string               `json:"domain_alias,omitempty"` // ENS / TON DNS
	EntityLabels    []string             `json:"entity_labels,omitempty"`
	RiskLevel       string               `json:"risk_level"` // CLEAN | INFO | WARN | CRITICAL
	RiskFlags       []string             `json:"risk_flags,omitempty"`
	Tokens          []WalletTokenHolding `json:"tokens,omitempty"`
	Counterparties  []string             `json:"recent_counterparties,omitempty"`
	ExplorerSource  string               `json:"explorer_source"`
}

type knownEntityTag struct {
	Label string
	Risk  string // CLEAN, INFO, WARN, CRITICAL
	Note  string
}

// Built-in registry of known OFAC-sanctioned entities, mixers, exploits, and major exchange hot wallets
var knownCryptoEntities = map[string]knownEntityTag{
	// OFAC / Tornado Cash / Mixers / Lazarus / Sanctioned Exchanges
	"0xd90e2f925da726b50c4ed8d0fb90ad053324f31b": {Label: "Tornado Cash: Router (OFAC Sanctioned)", Risk: "CRITICAL", Note: "OFAC SDN sanctions list (Tornado Cash mixer)"},
	"0x722122df12d4e14e13ac3b6895a86e84145b6967": {Label: "Tornado Cash: Proxy (OFAC Sanctioned)", Risk: "CRITICAL", Note: "OFAC SDN sanctions list"},
	"0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc": {Label: "Tornado Cash: 0.1 ETH Pool (OFAC)", Risk: "CRITICAL", Note: "Sanctioned Tornado Cash pool"},
	"0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936": {Label: "Tornado Cash: 1 ETH Pool (OFAC)", Risk: "CRITICAL", Note: "Sanctioned Tornado Cash pool"},
	"0x910cbd523d972eb0a6f4cae4618ad62622b39dbf": {Label: "Tornado Cash: 10 ETH Pool (OFAC)", Risk: "CRITICAL", Note: "Sanctioned Tornado Cash pool"},
	"0xa160cdab225685da1d56aa342ad8841c3b53f291": {Label: "Tornado Cash: 100 ETH Pool (OFAC)", Risk: "CRITICAL", Note: "Sanctioned Tornado Cash pool"},
	"0x098b716b8aaf21512996dc57eb0615e2383e2f96": {Label: "Lazarus Group: Ronin Bridge Exploiter (OFAC)", Risk: "CRITICAL", Note: "APT38 / Lazarus Group (SDN OFAC)"},
	"0x8589427373d6d84e98730d7795d8f6f8731fda16": {Label: "Tornado Cash: Governance / Fee (OFAC)", Risk: "CRITICAL", Note: "OFAC SDN sanctions list"},
	"0x7f367cc41522ce07553e823bf3be79a889debe1b": {Label: "Garantex Exchange (OFAC Sanctioned)", Risk: "CRITICAL", Note: "Sanctioned Garantex address (OFAC SDN)"},
	"tfb1ee2bu52nd3v2ozyd233fn34gec7m5a":         {Label: "Garantex TRON Hot Wallet (OFAC Sanctioned)", Risk: "CRITICAL", Note: "OFAC SDN sanctions list"},
	"3fupzp77yabafjzebsjqt9rt7c93h637k":          {Label: "Hydra / Garantex Cluster (OFAC)", Risk: "CRITICAL", Note: "OFAC SDN sanctioned cluster"},
	// Burn & System
	"0x0000000000000000000000000000000000000000": {Label: "Ethereum Null / Genesis Burn Address", Risk: "INFO", Note: "System zero burn address"},
	"0x000000000000000000000000000000000000dead": {Label: "Ethereum Burn Address (0xdead)", Risk: "INFO", Note: "Standard token burn address"},
	"11111111111111111111111111111111":           {Label: "Solana System Program", Risk: "INFO", Note: "Native Solana system program"},
	"1bitcoinEaterAddressDontSendf59kuE":         {Label: "Bitcoin Eater Burn Address", Risk: "INFO", Note: "Known BTC burn address"},
	"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa":         {Label: "Satoshi Nakamoto: Genesis Coinbase Block #0", Risk: "INFO", Note: "Bitcoin genesis wallet (03 Jan 2009)"},
	// Major CEX Hot Wallets
	"0x28c6c06298d514db089934071355e5743bf21d60": {Label: "Binance: Hot Wallet 14 (CEX)", Risk: "CLEAN", Note: "Binance custodial hot wallet"},
	"0xdfd5293d8e347dfe59e90efd55b2956a1343963d": {Label: "Binance: Hot Wallet 16 (CEX)", Risk: "CLEAN", Note: "Binance custodial hot wallet"},
	"0xbe0eb53f46cd790cd13851d5eff43d12404d33e8": {Label: "Binance: Cold Wallet 7 (CEX)", Risk: "CLEAN", Note: "Binance cold reserve wallet"},
	"0x5041ed759dd4afc3a72b8192c143f72f4724081a": {Label: "OKX: Hot Wallet (CEX)", Risk: "CLEAN", Note: "OKX custodial hot wallet"},
	"0xf89d7b9c864f589bbf53a82105107622b35eaa40": {Label: "Bybit: Hot Wallet (CEX)", Risk: "CLEAN", Note: "Bybit custodial hot wallet"},
	"0xa9d1e08c7793af67e9d92fe308d5697fb81d3e43": {Label: "Coinbase: Hot Wallet 10 (CEX)", Risk: "CLEAN", Note: "Coinbase custodial hot wallet"},
	"0x2910543af39aba0cd09dbb2d50200b3e800a63d2": {Label: "Kraken: Hot Wallet (CEX)", Risk: "CLEAN", Note: "Kraken custodial hot wallet"},
	"34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo":         {Label: "Binance: BTC Cold Storage #1", Risk: "CLEAN", Note: "Binance BTC cold reserve"},
	"bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqmgrpmv24sq90ecnvqqjwvw97": {Label: "Bitfinex: BTC Cold Storage", Risk: "CLEAN", Note: "Bitfinex BTC cold reserve"},
	"TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE":         {Label: "Binance: TRON Cold/Hot Treasury", Risk: "CLEAN", Note: "Binance TRON custodial wallet"},
	"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t":         {Label: "Tether: Official USDT TRC-20 Smart Contract", Risk: "INFO", Note: "Official USDT smart contract on TRON"},
	"0xdac17f958d2ee523a2206206994597c13d831ec7": {Label: "Tether: Official USDT ERC-20 Smart Contract", Risk: "INFO", Note: "Official USDT smart contract on Ethereum"},
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func decodeBase58(s string) ([]byte, error) {
	res := big.NewInt(0)
	radix := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(base58Alphabet, s[i])
		if idx < 0 {
			return nil, fmt.Errorf("invalid Base58 character '%c'", s[i])
		}
		res.Mul(res, radix)
		res.Add(res, big.NewInt(int64(idx)))
	}
	b := res.Bytes()
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	out := make([]byte, zeros+len(b))
	copy(out[zeros:], b)
	return out, nil
}

func verifyBase58Check(s string) ([]byte, bool) {
	raw, err := decodeBase58(s)
	if err != nil || len(raw) < 5 {
		return nil, false
	}
	payload := raw[:len(raw)-4]
	ck := raw[len(raw)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	return payload, bytes.Equal(ck, h2[:4])
}

func crc16XMODEM(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

var (
	reETHAddr    = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	reBTCBech32  = regexp.MustCompile(`^(?i)bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,87}$`)
	reTONRawAddr = regexp.MustCompile(`^(?:-1|0):[0-9a-fA-F]{64}$`)
)

func classifyCryptoAddress(raw string) (chain, norm, format string, validChecksum bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", false, fmt.Errorf("empty crypto address")
	}

	// 1. ETH / EVM (0x + 40 hex)
	if reETHAddr.MatchString(s) {
		return "ETH", s, "EVM 20-byte Hex (Ethereum / Arbitrum / Base / BSC / Polygon)", true, nil
	}

	// 2. BTC Bech32 / Bech32m (bc1q... / bc1p...)
	if reBTCBech32.MatchString(s) {
		low := strings.ToLower(s)
		kind := "Native SegWit (Bech32 P2WPKH/P2WSH)"
		if strings.HasPrefix(low, "bc1p") {
			kind = "Taproot (Bech32m P2TR)"
		}
		return "BTC", low, kind, true, nil
	}

	// 3. TRON (T + 33 Base58Check, payload[0] == 0x41)
	if strings.HasPrefix(s, "T") && len(s) == 34 {
		if payload, ok := verifyBase58Check(s); ok && len(payload) == 21 && payload[0] == 0x41 {
			return "TRON", s, "TRON Base58Check (0x41)", true, nil
		}
	}

	// 4. BTC Legacy / P2SH (1... or 3..., 26..35 Base58Check, payload[0] == 0x00 or 0x05)
	if (strings.HasPrefix(s, "1") || strings.HasPrefix(s, "3")) && len(s) >= 26 && len(s) <= 35 {
		if payload, ok := verifyBase58Check(s); ok && len(payload) == 21 && (payload[0] == 0x00 || payload[0] == 0x05) {
			kind := "Legacy P2PKH (Base58Check)"
			if payload[0] == 0x05 {
				kind = "Script P2SH / Nested SegWit (Base58Check)"
			}
			return "BTC", s, kind, true, nil
		}
	}

	// 5. TON User-Friendly Base64 / Base64URL (48 chars: EQ..., UQ..., kQ..., 0Q...) or Raw (0:hex64)
	if reTONRawAddr.MatchString(s) {
		return "TON", strings.ToLower(s), "TON Raw Workchain:AccountID", true, nil
	}
	if len(s) == 48 && (strings.HasPrefix(s, "EQ") || strings.HasPrefix(s, "UQ") || strings.HasPrefix(s, "kQ") || strings.HasPrefix(s, "0Q")) {
		b64 := strings.NewReplacer("-", "+", "_", "/").Replace(s)
		if decoded, derr := base64.StdEncoding.DecodeString(b64); derr == nil && len(decoded) == 36 {
			want := binary.BigEndian.Uint16(decoded[34:36])
			got := crc16XMODEM(decoded[:34])
			tag := decoded[0]
			kind := "TON Bounceable (EQ)"
			if tag&0x40 != 0 {
				kind = "TON Non-Bounceable Wallet (UQ)"
			}
			if tag&0x80 != 0 {
				kind += " [TESTNET]"
			}
			return "TON", s, kind, want == got, nil
		}
	}

	// 6. Solana (32-byte Ed25519 public key in Base58, 32..44 chars)
	if len(s) >= 32 && len(s) <= 44 {
		if decoded, derr := decodeBase58(s); derr == nil && len(decoded) == 32 {
			return "SOL", s, "Solana Ed25519 Public Key (32-byte Base58)", true, nil
		}
	}

	return "", "", "", false, fmt.Errorf("unrecognized crypto address format '%s' (supported: BTC, ETH/EVM, TON, TRON, SOL)", raw)
}

func formatUnitsBig(rawDec string, decimals int, maxFrac int) string {
	rawDec = strings.TrimSpace(rawDec)
	if rawDec == "" || rawDec == "0" {
		return "0"
	}
	bi, ok := new(big.Int).SetString(rawDec, 10)
	if !ok || bi.Sign() == 0 {
		return "0"
	}
	if decimals <= 0 {
		return bi.String()
	}
	ten := big.NewInt(10)
	scale := new(big.Int).Exp(ten, big.NewInt(int64(decimals)), nil)
	whole, rem := new(big.Int).QuoRem(bi, scale, new(big.Int))
	if rem.Sign() == 0 {
		return whole.String()
	}
	remStr := rem.String()
	if len(remStr) < decimals {
		remStr = strings.Repeat("0", decimals-len(remStr)) + remStr
	}
	if len(remStr) > maxFrac {
		remStr = remStr[:maxFrac]
	}
	remStr = strings.TrimRight(remStr, "0")
	if remStr == "" {
		return whole.String()
	}
	return whole.String() + "." + remStr
}

func updateAgeFromDates(rep *WalletReport) {
	if len(rep.FirstTxUTC) >= 10 {
		if t, err := time.Parse("2006-01-02", rep.FirstTxUTC[:10]); err == nil {
			days := int(math.Max(0, time.Since(t).Hours()/24))
			rep.WalletAgeDays = days
		}
	}
}

func inspectBTCWallet(ctx context.Context, client *http.Client, rep *WalletReport) error {
	var addrData struct {
		ChainStats struct {
			FundedTxoSum int64 `json:"funded_txo_sum"`
			SpentTxoSum  int64 `json:"spent_txo_sum"`
			TxCount      int   `json:"tx_count"`
		} `json:"chain_stats"`
		MempoolStats struct {
			FundedTxoSum int64 `json:"funded_txo_sum"`
			SpentTxoSum  int64 `json:"spent_txo_sum"`
			TxCount      int   `json:"tx_count"`
		} `json:"mempool_stats"`
	}

	base := "https://mempool.space/api"
	st, err := FetchJSON(ctx, client, base+"/address/"+url.PathEscape(rep.NormalizedAddr), nil, &addrData, 200)
	if err != nil || st != 200 {
		base = "https://blockstream.info/api"
		if _, err2 := FetchJSON(ctx, client, base+"/address/"+url.PathEscape(rep.NormalizedAddr), nil, &addrData, 200); err2 != nil {
			return fmt.Errorf("BTC explorers (mempool.space / blockstream.info) unavailable: %w", err2)
		}
	}
	rep.ExplorerSource = base

	balSats := (addrData.ChainStats.FundedTxoSum - addrData.ChainStats.SpentTxoSum) +
		(addrData.MempoolStats.FundedTxoSum - addrData.MempoolStats.SpentTxoSum)
	rep.NativeBalance = formatUnitsBig(strconv.FormatInt(balSats, 10), 8, 8) + " BTC"
	rep.TotalReceived = formatUnitsBig(strconv.FormatInt(addrData.ChainStats.FundedTxoSum, 10), 8, 8) + " BTC"
	rep.TotalSent = formatUnitsBig(strconv.FormatInt(addrData.ChainStats.SpentTxoSum, 10), 8, 8) + " BTC"
	rep.TxCount = addrData.ChainStats.TxCount + addrData.MempoolStats.TxCount

	// Transactions for dates and counterparties
	var txs []struct {
		TxID   string `json:"txid"`
		Status struct {
			Confirmed bool  `json:"confirmed"`
			BlockTime int64 `json:"block_time"`
		} `json:"status"`
		Vout []struct {
			Addr string `json:"scriptpubkey_address"`
		} `json:"vout"`
	}
	if stT, errT := FetchJSON(ctx, client, base+"/address/"+url.PathEscape(rep.NormalizedAddr)+"/txs", nil, &txs, 200); errT == nil && stT == 200 && len(txs) > 0 {
		var times []int64
		for _, tx := range txs {
			if tx.Status.BlockTime > 0 {
				times = append(times, tx.Status.BlockTime)
			}
			for _, vo := range tx.Vout {
				if vo.Addr != "" && vo.Addr != rep.NormalizedAddr && len(rep.Counterparties) < 6 {
					rep.Counterparties = appendUniqueStr(rep.Counterparties, vo.Addr)
				}
			}
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		if len(times) > 0 {
			rep.LastTxUTC = time.Unix(times[len(times)-1], 0).UTC().Format("2006-01-02 15:04 UTC")
			if rep.TxCount <= len(txs) {
				rep.FirstTxUTC = time.Unix(times[0], 0).UTC().Format("2006-01-02 15:04 UTC")
			} else {
				rep.FirstTxUTC = "before " + time.Unix(times[0], 0).UTC().Format("2006-01-02") + fmt.Sprintf(" (>%d tx)", len(txs))
			}
		}
	}
	updateAgeFromDates(rep)
	return nil
}

func inspectETHWallet(ctx context.Context, client *http.Client, rep *WalletReport) error {
	addrEsc := url.PathEscape(rep.NormalizedAddr)
	var bs struct {
		CoinBalance   string `json:"coin_balance"`
		IsContract    bool   `json:"is_contract"`
		IsScam        bool   `json:"is_scam"`
		Name          string `json:"name"`
		EnsDomainName string `json:"ens_domain_name"`
		Metadata      struct {
			Tags []struct {
				Name    string `json:"name"`
				TagType string `json:"tagType"`
			} `json:"tags"`
		} `json:"metadata"`
	}
	st, err := FetchJSON(ctx, client, "https://eth.blockscout.com/api/v2/addresses/"+addrEsc, nil, &bs, 200, 404)
	if err == nil && (st == 200 || st == 404) {
		rep.ExplorerSource = "eth.blockscout.com (Blockscout v2)"
		rep.NativeBalance = formatUnitsBig(firstNonEmpty(bs.CoinBalance, "0"), 18, 6) + " ETH"
		rep.IsContract = bs.IsContract
		rep.DomainAlias = bs.EnsDomainName
		if bs.Name != "" {
			rep.EntityLabels = appendUniqueStr(rep.EntityLabels, bs.Name)
		}
		for _, t := range bs.Metadata.Tags {
			if t.Name != "" {
				rep.EntityLabels = appendUniqueStr(rep.EntityLabels, t.Name)
			}
		}
		if bs.IsScam {
			rep.RiskFlags = append(rep.RiskFlags, "Blockscout Scam/Phishing Flag: address flagged as malicious")
			rep.RiskLevel = "CRITICAL"
		}

		// Transaction counter
		var cnt struct {
			TransactionsCount   string `json:"transactions_count"`
			TokenTransfersCount string `json:"token_transfers_count"`
		}
		if stC, errC := FetchJSON(ctx, client, "https://eth.blockscout.com/api/v2/addresses/"+addrEsc+"/counters", nil, &cnt, 200); errC == nil && stC == 200 {
			n1, _ := strconv.Atoi(cnt.TransactionsCount)
			rep.TxCount = n1
		}

		// ERC-20 tokens
		var tokResp struct {
			Items []struct {
				Value string `json:"value"`
				Token struct {
					Name     string `json:"name"`
					Symbol   string `json:"symbol"`
					Decimals string `json:"decimals"`
					Address  string `json:"address"`
					Type     string `json:"type"`
				} `json:"token"`
			} `json:"items"`
		}
		if stK, errK := FetchJSON(ctx, client, "https://eth.blockscout.com/api/v2/addresses/"+addrEsc+"/tokens?type=ERC-20", nil, &tokResp, 200); errK == nil && stK == 200 {
			for _, it := range tokResp.Items {
				if len(rep.Tokens) >= 12 {
					break
				}
				dec, _ := strconv.Atoi(it.Token.Decimals)
				if dec == 0 {
					dec = 18
				}
				bal := formatUnitsBig(it.Value, dec, 4)
				if bal == "0" || it.Token.Symbol == "" {
					continue
				}
				rep.Tokens = append(rep.Tokens, WalletTokenHolding{
					Symbol:   truncateEllipsis(it.Token.Symbol, 14),
					Name:     truncateEllipsis(it.Token.Name, 28),
					Balance:  bal,
					Contract: it.Token.Address,
				})
			}
		}

		// Earliest and latest transactions
		var txResp struct {
			Items []struct {
				Timestamp string `json:"timestamp"`
				To        struct {
					Hash string `json:"hash"`
					Name string `json:"name"`
				} `json:"to"`
				From struct {
					Hash string `json:"hash"`
					Name string `json:"name"`
				} `json:"from"`
			} `json:"items"`
		}
		if stT, errT := FetchJSON(ctx, client, "https://eth.blockscout.com/api/v2/addresses/"+addrEsc+"/transactions", nil, &txResp, 200); errT == nil && stT == 200 && len(txResp.Items) > 0 {
			if len(txResp.Items[0].Timestamp) >= 16 {
				rep.LastTxUTC = strings.ReplaceAll(txResp.Items[0].Timestamp[:16], "T", " ") + " UTC"
			}
			oldestInPage := txResp.Items[len(txResp.Items)-1].Timestamp
			if len(oldestInPage) >= 10 {
				if rep.TxCount <= len(txResp.Items) {
					rep.FirstTxUTC = strings.ReplaceAll(oldestInPage[:minInt(16, len(oldestInPage))], "T", " ") + " UTC"
				} else {
					rep.FirstTxUTC = "before " + oldestInPage[:10]
				}
			}
			for _, tx := range txResp.Items {
				other := tx.To.Hash
				label := tx.To.Name
				if strings.EqualFold(other, rep.NormalizedAddr) {
					other = tx.From.Hash
					label = tx.From.Name
				}
				if other != "" && len(rep.Counterparties) < 6 {
					if label != "" {
						other += " (" + label + ")"
					}
					rep.Counterparties = appendUniqueStr(rep.Counterparties, other)
				}
			}
		}
		updateAgeFromDates(rep)
		return nil
	}

	// Fallback #2: Ethplorer Free API (returns ERC-20 tokens, contract flag, and tx count without Cloudflare block)
	var ep struct {
		ETH struct {
			RawBalance string `json:"rawBalance"`
		} `json:"ETH"`
		CountTxs     int `json:"countTxs"`
		ContractInfo *struct {
			CreatorAddress string `json:"creatorAddress"`
		} `json:"contractInfo"`
		Tokens []struct {
			RawBalance string `json:"rawBalance"`
			TokenInfo  struct {
				Name     string `json:"name"`
				Symbol   string `json:"symbol"`
				Decimals any    `json:"decimals"`
				Address  string `json:"address"`
			} `json:"tokenInfo"`
		} `json:"tokens"`
	}
	if stE, errE := FetchJSON(ctx, client, "https://api.ethplorer.io/getAddressInfo/"+addrEsc+"?apiKey=freekey", nil, &ep, 200); errE == nil && stE == 200 {
		rep.ExplorerSource = "api.ethplorer.io"
		rep.NativeBalance = formatUnitsBig(firstNonEmpty(ep.ETH.RawBalance, "0"), 18, 6) + " ETH"
		rep.TxCount = ep.CountTxs
		rep.IsContract = ep.ContractInfo != nil
		for _, tk := range ep.Tokens {
			if len(rep.Tokens) >= 12 || tk.TokenInfo.Symbol == "" {
				continue
			}
			dec := 18
			switch dv := tk.TokenInfo.Decimals.(type) {
			case float64:
				dec = int(dv)
			case string:
				if parsed, perr := strconv.Atoi(dv); perr == nil {
					dec = parsed
				}
			}
			bal := formatUnitsBig(tk.RawBalance, dec, 4)
			if bal == "0" {
				continue
			}
			rep.Tokens = append(rep.Tokens, WalletTokenHolding{
				Symbol:   truncateEllipsis(tk.TokenInfo.Symbol, 14),
				Name:     truncateEllipsis(tk.TokenInfo.Name, 28),
				Balance:  bal,
				Contract: tk.TokenInfo.Address,
			})
		}
		return nil
	}

	// Fallback #3: public Ethereum JSON-RPC (balance + nonce + eth_getCode)
	rpcURL := "https://ethereum-rpc.publicnode.com"
	rep.ExplorerSource = rpcURL
	var balRes struct {
		Result string `json:"result"`
	}
	if _, errR := PostJSON(ctx, client, rpcURL, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": []any{rep.NormalizedAddr, "latest"},
	}, nil, &balRes, 200); errR != nil {
		return errR
	}
	if bi, ok := new(big.Int).SetString(strings.TrimPrefix(balRes.Result, "0x"), 16); ok {
		rep.NativeBalance = formatUnitsBig(bi.String(), 18, 6) + " ETH"
	}
	var nonceRes struct {
		Result string `json:"result"`
	}
	if _, errN := PostJSON(ctx, client, rpcURL, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "eth_getTransactionCount", "params": []any{rep.NormalizedAddr, "latest"},
	}, nil, &nonceRes, 200); errN == nil {
		if n, perr := strconv.ParseInt(strings.TrimPrefix(nonceRes.Result, "0x"), 16, 64); perr == nil {
			rep.TxCount = int(n)
		}
	}
	var codeRes struct {
		Result string `json:"result"`
	}
	if _, errC := PostJSON(ctx, client, rpcURL, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "eth_getCode", "params": []any{rep.NormalizedAddr, "latest"},
	}, nil, &codeRes, 200); errC == nil {
		cleanCode := strings.TrimPrefix(strings.TrimSpace(codeRes.Result), "0x")
		rep.IsContract = len(cleanCode) > 0
	}
	return nil
}

func inspectTONWallet(ctx context.Context, client *http.Client, rep *WalletReport) error {
	addrEsc := url.PathEscape(rep.NormalizedAddr)

	// 1. TonAPI v2 (rich metadata: contract interfaces, scam flag, name, last_activity, jettons)
	var ta struct {
		Balance      int64    `json:"balance"`
		Status       string   `json:"status"`
		LastActivity int64    `json:"last_activity"`
		Name         string   `json:"name"`
		IsScam       bool     `json:"is_scam"`
		IsWallet     bool     `json:"is_wallet"`
		Interfaces   []string `json:"interfaces"`
	}
	st, err := FetchJSON(ctx, client, "https://tonapi.io/v2/accounts/"+addrEsc, nil, &ta, 200)
	if err == nil && st == 200 {
		rep.ExplorerSource = "tonapi.io v2"
		rep.NativeBalance = formatUnitsBig(strconv.FormatInt(ta.Balance, 10), 9, 6) + " TON"
		rep.IsContract = !ta.IsWallet && ta.Status == "active"
		if ta.Name != "" {
			if strings.HasSuffix(ta.Name, ".ton") {
				rep.DomainAlias = ta.Name
			} else {
				rep.EntityLabels = appendUniqueStr(rep.EntityLabels, ta.Name)
			}
		}
		if len(ta.Interfaces) > 0 {
			rep.AddressFormat += " [" + strings.Join(ta.Interfaces, ",") + "]"
		}
		if ta.LastActivity > 0 {
			rep.LastTxUTC = time.Unix(ta.LastActivity, 0).UTC().Format("2006-01-02 15:04 UTC")
		}
		if ta.IsScam {
			rep.RiskFlags = append(rep.RiskFlags, "TonAPI Scam Flag: wallet flagged as scam/drainer on TON")
			rep.RiskLevel = "CRITICAL"
		}

		// Jettons
		var jResp struct {
			Balances []struct {
				Balance string `json:"balance"`
				Jetton  struct {
					Name         string `json:"name"`
					Symbol       string `json:"symbol"`
					Decimals     int    `json:"decimals"`
					Address      string `json:"address"`
					Verification string `json:"verification"`
				} `json:"jetton"`
			} `json:"balances"`
		}
		if stJ, errJ := FetchJSON(ctx, client, "https://tonapi.io/v2/accounts/"+addrEsc+"/jettons", nil, &jResp, 200); errJ == nil && stJ == 200 {
			for _, b := range jResp.Balances {
				if len(rep.Tokens) >= 12 || b.Jetton.Verification == "blacklist" {
					continue
				}
				dec := b.Jetton.Decimals
				if dec == 0 {
					dec = 9
				}
				val := formatUnitsBig(b.Balance, dec, 4)
				if val == "0" {
					continue
				}
				rep.Tokens = append(rep.Tokens, WalletTokenHolding{
					Symbol:   b.Jetton.Symbol,
					Name:     b.Jetton.Name,
					Balance:  val,
					Contract: b.Jetton.Address,
				})
			}
		}

		// Events history
		var evResp struct {
			Events []struct {
				Timestamp int64 `json:"timestamp"`
			} `json:"events"`
		}
		if stE, errE := FetchJSON(ctx, client, "https://tonapi.io/v2/accounts/"+addrEsc+"/events?limit=50", nil, &evResp, 200); errE == nil && stE == 200 && len(evResp.Events) > 0 {
			rep.TxCount = len(evResp.Events)
			oldest := evResp.Events[len(evResp.Events)-1].Timestamp
			if oldest > 0 {
				if len(evResp.Events) < 50 {
					rep.FirstTxUTC = time.Unix(oldest, 0).UTC().Format("2006-01-02 15:04 UTC")
				} else {
					rep.FirstTxUTC = "before " + time.Unix(oldest, 0).UTC().Format("2006-01-02") + " (>50 events)"
				}
			}
		}
		updateAgeFromDates(rep)
		return nil
	}

	// Fallback: toncenter.com
	var tc struct {
		Ok     bool `json:"ok"`
		Result struct {
			Balance string `json:"balance"`
			State   string `json:"state"`
		} `json:"result"`
	}
	if _, err2 := FetchJSON(ctx, client, "https://toncenter.com/api/v2/getAddressInformation?address="+addrEsc, nil, &tc, 200); err2 != nil {
		return err2
	}
	rep.ExplorerSource = "toncenter.com v2"
	rep.NativeBalance = formatUnitsBig(tc.Result.Balance, 9, 6) + " TON"
	return nil
}

func inspectTRONWallet(ctx context.Context, client *http.Client, rep *WalletReport) error {
	var tr struct {
		Balance             int64  `json:"balance"`
		AccountType         int    `json:"accountType"` // 2 = Contract
		Transactions        int    `json:"transactions"`
		TransactionsIn      int    `json:"transactions_in"`
		TransactionsOut     int    `json:"transactions_out"`
		DateCreated         int64  `json:"date_created"`
		LatestOperationTime int64  `json:"latest_operation_time"`
		PublicTag           string `json:"publicTag"`
		RedTag              string `json:"redTag"`
		GreyTag             string `json:"greyTag"`
		FeedbackRisk        bool   `json:"feedbackRisk"`
		WithPriceTokens     []struct {
			TokenAbbr    string `json:"tokenAbbr"`
			TokenName    string `json:"tokenName"`
			TokenId      string `json:"tokenId"`
			Balance      string `json:"balance"`
			TokenDecimal int    `json:"tokenDecimal"`
		} `json:"withPriceTokens"`
	}
	u := "https://apilist.tronscanapi.com/api/accountv2?address=" + url.QueryEscape(rep.NormalizedAddr)
	st, err := FetchJSON(ctx, client, u, nil, &tr, 200)
	if err != nil || st != 200 {
		return fmt.Errorf("Tronscan API unavailable: %v", err)
	}
	rep.ExplorerSource = "apilist.tronscanapi.com"
	rep.NativeBalance = formatUnitsBig(strconv.FormatInt(tr.Balance, 10), 6, 6) + " TRX"
	rep.IsContract = tr.AccountType == 2
	rep.TxCount = tr.Transactions
	if tr.TransactionsIn > 0 || tr.TransactionsOut > 0 {
		rep.TotalReceived = fmt.Sprintf("in:%d tx", tr.TransactionsIn)
		rep.TotalSent = fmt.Sprintf("out:%d tx", tr.TransactionsOut)
	}
	if tr.DateCreated > 0 {
		rep.FirstTxUTC = time.UnixMilli(tr.DateCreated).UTC().Format("2006-01-02 15:04 UTC")
	}
	if tr.LatestOperationTime > 0 {
		rep.LastTxUTC = time.UnixMilli(tr.LatestOperationTime).UTC().Format("2006-01-02 15:04 UTC")
	}
	if tr.PublicTag != "" {
		rep.EntityLabels = appendUniqueStr(rep.EntityLabels, tr.PublicTag)
	}
	if tr.RedTag != "" || tr.FeedbackRisk {
		rep.RiskLevel = "CRITICAL"
		rep.RiskFlags = append(rep.RiskFlags, "Tronscan RedTag / Fraud Alert: "+firstNonEmpty(tr.RedTag, "High Fraud Risk"))
	} else if tr.GreyTag != "" {
		if rep.RiskLevel == "CLEAN" {
			rep.RiskLevel = "WARN"
		}
		rep.RiskFlags = append(rep.RiskFlags, "Tronscan GreyTag: "+tr.GreyTag)
	}
	for _, tk := range tr.WithPriceTokens {
		if tk.TokenAbbr == "trx" || tk.TokenId == "_" || len(rep.Tokens) >= 12 {
			continue
		}
		val := formatUnitsBig(tk.Balance, tk.TokenDecimal, 4)
		if val == "0" {
			continue
		}
		rep.Tokens = append(rep.Tokens, WalletTokenHolding{
			Symbol:   strings.ToUpper(tk.TokenAbbr),
			Name:     tk.TokenName,
			Balance:  val,
			Contract: tk.TokenId,
		})
	}
	updateAgeFromDates(rep)
	return nil
}

func inspectSOLWallet(ctx context.Context, client *http.Client, rep *WalletReport) error {
	rpcEndpoints := []string{
		"https://solana-rpc.publicnode.com",
		"https://api.mainnet-beta.solana.com",
	}
	var rpcURL string
	var accRes struct {
		Result struct {
			Value *struct {
				Lamports   int64  `json:"lamports"`
				Owner      string `json:"owner"`
				Executable bool   `json:"executable"`
			} `json:"value"`
		} `json:"result"`
	}
	var lastErr error
	for _, ep := range rpcEndpoints {
		if st, err := PostJSON(ctx, client, ep, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo",
			"params": []any{rep.NormalizedAddr, map[string]any{"encoding": "base64"}},
		}, nil, &accRes, 200); err == nil && st == 200 {
			rpcURL = ep
			break
		} else {
			lastErr = err
		}
	}
	if rpcURL == "" {
		return fmt.Errorf("Solana RPC unavailable: %v", lastErr)
	}
	rep.ExplorerSource = rpcURL
	if accRes.Result.Value != nil {
		rep.NativeBalance = formatUnitsBig(strconv.FormatInt(accRes.Result.Value.Lamports, 10), 9, 6) + " SOL"
		rep.IsContract = accRes.Result.Value.Executable
	} else {
		rep.NativeBalance = "0 SOL"
	}

	// SPL tokens
	var splRes struct {
		Result struct {
			Value []struct {
				Account struct {
					Data struct {
						Parsed struct {
							Info struct {
								Mint        string `json:"mint"`
								TokenAmount struct {
									UIAmountString string `json:"uiAmountString"`
								} `json:"tokenAmount"`
							} `json:"info"`
						} `json:"parsed"`
					} `json:"data"`
				} `json:"account"`
			} `json:"value"`
		} `json:"result"`
	}
	knownSPL := map[string]string{
		"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": "USDC",
		"Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB": "USDT",
		"So11111111111111111111111111111111111111112":  "WSOL",
		"JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN":  "JUP",
		"DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263": "BONK",
	}
	_, _ = PostJSON(ctx, client, rpcURL, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "getTokenAccountsByOwner",
		"params": []any{
			rep.NormalizedAddr,
			map[string]string{"programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"},
			map[string]string{"encoding": "jsonParsed"},
		},
	}, nil, &splRes, 200)
	for _, v := range splRes.Result.Value {
		if len(rep.Tokens) >= 12 {
			break
		}
		amt := v.Account.Data.Parsed.Info.TokenAmount.UIAmountString
		mint := v.Account.Data.Parsed.Info.Mint
		if amt == "" || amt == "0" {
			continue
		}
		sym := knownSPL[mint]
		if sym == "" {
			sym = "SPL:" + truncateStr(mint, 6)
		}
		rep.Tokens = append(rep.Tokens, WalletTokenHolding{
			Symbol:   sym,
			Balance:  amt,
			Contract: mint,
		})
	}

	// Signature history
	var sigRes struct {
		Result []struct {
			Signature string `json:"signature"`
			BlockTime int64  `json:"blockTime"`
		} `json:"result"`
	}
	_, _ = PostJSON(ctx, client, rpcURL, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "getSignaturesForAddress",
		"params": []any{rep.NormalizedAddr, map[string]int{"limit": 100}},
	}, nil, &sigRes, 200)
	if n := len(sigRes.Result); n > 0 {
		rep.TxCount = n
		if sigRes.Result[0].BlockTime > 0 {
			rep.LastTxUTC = time.Unix(sigRes.Result[0].BlockTime, 0).UTC().Format("2006-01-02 15:04 UTC")
		}
		oldest := sigRes.Result[n-1].BlockTime
		if oldest > 0 {
			if n < 100 {
				rep.FirstTxUTC = time.Unix(oldest, 0).UTC().Format("2006-01-02 15:04 UTC")
			} else {
				rep.FirstTxUTC = "before " + time.Unix(oldest, 0).UTC().Format("2006-01-02") + " (>=100 tx)"
			}
		}
	}
	updateAgeFromDates(rep)
	return nil
}

func RunWalletOSINT(ctx context.Context, rawAddr string, proxy *ProxyConfig, timeout time.Duration, prog *ProgressUI) (WalletReport, error) {
	t0 := time.Now()
	chain, norm, format, ckOk, err := classifyCryptoAddress(rawAddr)
	if err != nil {
		return WalletReport{}, err
	}
	tunnelDesc := "Direct (--direct)"
	if proxy != nil {
		tunnelDesc = proxy.DisplayURL()
	}

	rep := WalletReport{
		InputAddress:   strings.TrimSpace(rawAddr),
		NormalizedAddr: norm,
		Chain:          chain,
		AddressFormat:  format,
		ChecksumValid:  ckOk,
		TimestampUTC:   time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		TunnelMode:     tunnelDesc,
		RiskLevel:      "CLEAN",
	}

	if !ckOk {
		rep.RiskLevel = "WARN"
		rep.RiskFlags = append(rep.RiskFlags, "Invalid address checksum (corrupted address or typo)")
	}

	// Check against local OFAC / CEX / Mixer threat-intel registry
	for _, key := range []string{norm, strings.ToLower(norm)} {
		if tag, ok := knownCryptoEntities[key]; ok {
			rep.EntityLabels = appendUniqueStr(rep.EntityLabels, tag.Label)
			rep.RiskFlags = append(rep.RiskFlags, tag.Note)
			if tag.Risk == "CRITICAL" {
				rep.RiskLevel = "CRITICAL"
			} else if tag.Risk == "WARN" && rep.RiskLevel == "CLEAN" {
				rep.RiskLevel = "WARN"
			} else if tag.Risk == "INFO" && rep.RiskLevel == "CLEAN" {
				rep.RiskLevel = "INFO"
			}
			break
		}
	}

	if prog != nil {
		prog.UpdatePhase("chain", fmt.Sprintf("querying public %s nodes → %s", chain, truncateEllipsis(norm, 28)))
	}

	client := NewHTTPClient(proxy, maxDuration(timeout, 9*time.Second), false, true)
	defer client.CloseIdleConnections()

	var fetchErr error
	switch chain {
	case "BTC":
		fetchErr = inspectBTCWallet(ctx, client, &rep)
	case "ETH":
		fetchErr = inspectETHWallet(ctx, client, &rep)
	case "TON":
		fetchErr = inspectTONWallet(ctx, client, &rep)
	case "TRON":
		fetchErr = inspectTRONWallet(ctx, client, &rep)
	case "SOL":
		fetchErr = inspectSOLWallet(ctx, client, &rep)
	}
	if fetchErr != nil {
		return rep, fetchErr
	}

	// AML / KYT behavioral heuristics
	for _, cp := range rep.Counterparties {
		cpAddr := strings.Fields(cp)[0]
		if tag, ok := knownCryptoEntities[strings.ToLower(cpAddr)]; ok && tag.Risk == "CRITICAL" {
			rep.RiskLevel = "CRITICAL"
			rep.RiskFlags = append(rep.RiskFlags, fmt.Sprintf("Direct interaction with sanctioned/high-risk entity: %s (%s)", tag.Label, cpAddr))
		}
	}
	if rep.TxCount == 0 && strings.HasPrefix(rep.NativeBalance, "0 ") && len(rep.Tokens) == 0 {
		rep.RiskFlags = append(rep.RiskFlags, "Fresh/unactivated wallet with no on-chain history (0 transactions)")
	} else if rep.WalletAgeDays > 0 && rep.WalletAgeDays <= 3 && rep.TxCount >= 5 {
		if rep.RiskLevel == "CLEAN" {
			rep.RiskLevel = "WARN"
		}
		rep.RiskFlags = append(rep.RiskFlags, fmt.Sprintf("Transit/fresh pattern: age %d d with %d transactions (possible mule/pass-through)", rep.WalletAgeDays, rep.TxCount))
	}

	if prog != nil {
		prog.DonePhase("chain", fmt.Sprintf("balance: %s · tx: %d", rep.NativeBalance, rep.TxCount))
	}
	rep.DurationMS = time.Since(t0).Milliseconds()
	return rep, nil
}

func RenderWalletReport(w io.Writer, rep WalletReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "OK"
	switch rep.RiskLevel {
	case "CRITICAL":
		badge = "SANCTIONED"
	case "WARN":
		badge = "WARN"
	case "INFO":
		badge = "INFO"
	}

	ageTxt := "—"
	if rep.WalletAgeDays > 0 {
		ageTxt = fmt.Sprintf("%d d", rep.WalletAgeDays)
	}
	var head []string
	head = append(head, fmt.Sprintf("%s  Chain: %s   Balance: %s   Transactions: %s   Age: %s   Time: %.1f s",
		st.Badge(badge),
		st.BoldWhite(rep.Chain),
		st.BoldWhite(rep.NativeBalance),
		st.BoldWhite(strconv.Itoa(rep.TxCount)),
		ageTxt,
		float64(rep.DurationMS)/1000.0,
	))
	head = append(head, fmt.Sprintf("Address: %s", st.BoldWhite(rep.NormalizedAddr)))
	head = append(head, fmt.Sprintf("Format: %s   Smart Contract: %v   Checksum: %v",
		st.Text(rep.AddressFormat), rep.IsContract, rep.ChecksumValid,
	))
	if rep.DomainAlias != "" {
		head = append(head, "Web3 Domain (ENS / TON DNS): "+st.BoldWhite(rep.DomainAlias))
	}
	if len(rep.EntityLabels) > 0 {
		head = append(head, "Attribution / Labels: "+st.BoldWhite(strings.Join(rep.EntityLabels, " · ")))
	}
	head = append(head, fmt.Sprintf("Source: %s   OPSEC: %s", st.Muted(rep.ExplorerSource), st.Muted(rep.TunnelMode)))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("CRYPTO WALLET REPORT (ON-CHAIN & AML/KYT INTEL)"), head, width, st.Dim)

	sec := 0
	nextSec := func() string {
		sec++
		return fmt.Sprintf("%02d", sec)
	}

	flowTxt := ""
	if rep.TotalReceived != "" || rep.TotalSent != "" {
		flowTxt = firstNonEmpty(rep.TotalReceived, "—") + "  /  " + firstNonEmpty(rep.TotalSent, "—")
	}

	printSectionHeader(w, st, nextSec(), "On-Chain Telemetry & Address Lifecycle", width)
	printKV(w, st, []kvPair{
		{Key: "Native Balance", Val: st.BoldWhite(rep.NativeBalance)},
		{Key: "Total In / Out", Val: flowTxt},
		{Key: "First Activity", Val: firstNonEmpty(rep.FirstTxUTC, "—")},
		{Key: "Last Activity", Val: firstNonEmpty(rep.LastTxUTC, "—")},
		{Key: "Recent Counterparties", Val: strings.Join(rep.Counterparties, "\n")},
	}, 25, width)

	if len(rep.Tokens) > 0 {
		printSectionHeader(w, st, nextSec(), fmt.Sprintf("Token Balances (%d)", len(rep.Tokens)), width)
		var rows [][]string
		for _, tk := range rep.Tokens {
			rows = append(rows, []string{
				st.BoldWhite(tk.Symbol),
				st.Bold(tk.Balance),
				firstNonEmpty(tk.Name, "—"),
				st.Muted(tk.Contract),
			})
		}
		printTable(w, st, []colSpec{
			{Title: "Ticker", Width: 14},
			{Title: "Balance", Width: 20, RightAlign: true},
			{Title: "Asset Name", Width: 26},
			{Title: "Contract / Mint", Width: maxInt(24, width-74)},
		}, rows, width)
	}

	if len(rep.RiskFlags) > 0 {
		printSectionHeader(w, st, nextSec(), "AML / OFAC / Anti-Fraud Indicators", width)
		for _, fl := range rep.RiskFlags {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("•"), st.Text(fl))
		}
	}
	fmt.Fprintln(w)
}

var _ = hex.EncodeToString
var _ = json.Marshal
