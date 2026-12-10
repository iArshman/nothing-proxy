package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"math/bits"
	"strings"
	"sync"

	"nothing-proxy/internal/domain"
)

//go:embed url_keys.json
var embeddedHappURLKeysJSON []byte

const incyK1Hex = "f6d40ea0c8a8899d7c682d09ba0d4165dfe2b3dd45e6bb3e25cb233cf00c2462"

type happKeyring struct {
	crypt5  map[string]*rsa.PrivateKey
	ordinal map[int]*rsa.PrivateKey
}

var (
	happKR     *happKeyring
	happKROnce sync.Once
)

func loadBuiltinHappKeyring() *happKeyring {
	happKROnce.Do(func() {
		kr := &happKeyring{
			crypt5:  map[string]*rsa.PrivateKey{},
			ordinal: map[int]*rsa.PrivateKey{},
		}
		var raw map[string]string
		if err := json.Unmarshal(embeddedHappURLKeysJSON, &raw); err == nil {
			for k, b64DER := range raw {
				der, err := decodeBase64Lenient(b64DER)
				if err != nil {
					continue
				}
				priv, err := parseRSAPrivateDER(der)
				if err != nil {
					continue
				}
				if strings.HasPrefix(k, "pkcs1_") {
					var ord int
					if _, scanErr := fmt.Sscanf(strings.TrimPrefix(k, "pkcs1_"), "%d", &ord); scanErr == nil {
						kr.ordinal[ord] = priv
						continue
					}
				}
				kr.crypt5[k] = priv
			}
		}
		happKR = kr
	})
	return happKR
}

func parseRSAPrivateDER(der []byte) (*rsa.PrivateKey, error) {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	kAny, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	if rk, ok := kAny.(*rsa.PrivateKey); ok {
		return rk, nil
	}
	return nil, fmt.Errorf("not an RSA private key")
}

func decodeBase64Lenient(s string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if cleaned == "" {
		return nil, fmt.Errorf("empty base64")
	}
	// Try standard and URL-safe variants with and without padding.
	trimmed := strings.TrimRight(cleaned, "=")
	for _, enc := range []*base64.Encoding{
		base64.RawStdEncoding,
		base64.RawURLEncoding,
		base64.StdEncoding,
		base64.URLEncoding,
	} {
		cand := trimmed
		if enc == base64.StdEncoding || enc == base64.URLEncoding {
			cand = cleaned
			if rem := len(cand) % 4; rem != 0 {
				cand += strings.Repeat("=", 4-rem)
			}
		}
		if out, err := enc.DecodeString(cand); err == nil {
			return out, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 payload")
}

func swapAdjacentBytes(in []byte) []byte {
	out := make([]byte, len(in))
	copy(out, in)
	limit := len(out) - (len(out) % 2)
	for i := 0; i < limit; i += 2 {
		out[i], out[i+1] = out[i+1], out[i]
	}
	return out
}

func swapBlockHalves(in []byte) []byte {
	out := make([]byte, len(in))
	copy(out, in)
	limit := len(out) - (len(out) % 4)
	for i := 0; i < limit; i += 4 {
		out[i], out[i+1], out[i+2], out[i+3] = out[i+2], out[i+3], out[i], out[i+1]
	}
	return out
}

// IsEncryptedSubLink reports whether raw is a happ://crypt* or incy://crypt1/ link.
func IsEncryptedSubLink(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "happ://crypt/") ||
		strings.HasPrefix(lower, "happ://crypt2/") ||
		strings.HasPrefix(lower, "happ://crypt3/") ||
		strings.HasPrefix(lower, "happ://crypt4/") ||
		strings.HasPrefix(lower, "happ://crypt5/") ||
		strings.HasPrefix(lower, "incy://crypt1/")
}

// DecryptSubLink decrypts happ://crypt..crypt5 and incy://crypt1/ links into plain subscription URLs.
func DecryptSubLink(link string) (string, error) {
	trimmed := strings.TrimSpace(link)
	lower := strings.ToLower(trimmed)

	if strings.HasPrefix(lower, "incy://crypt1/") {
		return decryptIncyCrypt1(trimmed[len("incy://crypt1/"):])
	}
	kr := loadBuiltinHappKeyring()
	if strings.HasPrefix(lower, "happ://crypt5/") {
		return decryptHappCrypt5(trimmed[len("happ://crypt5/"):], kr)
	}
	for _, item := range []struct {
		prefix string
		ord    int
	}{
		{"happ://crypt4/", 3},
		{"happ://crypt3/", 2},
		{"happ://crypt2/", 1},
		{"happ://crypt/", 0},
	} {
		if strings.HasPrefix(lower, item.prefix) {
			return decryptHappCrypt1to4(item.ord, trimmed[len(item.prefix):], kr)
		}
	}
	return "", fmt.Errorf("unsupported encrypted link scheme")
}

func decryptIncyCrypt1(payload string) (string, error) {
	raw, err := decodeBase64Lenient(payload)
	if err != nil {
		return "", fmt.Errorf("incy://crypt1 base64 decode failed: %w", err)
	}
	if len(raw) < 12+16+1 {
		return "", fmt.Errorf("incy://crypt1 payload too short (%d bytes)", len(raw))
	}
	key, err := hex.DecodeString(incyK1Hex)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := raw[:12]
	ct := raw[12:]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("incy://crypt1 AES-GCM authentication failed")
	}
	text := strings.TrimSpace(string(plain))
	if strings.HasPrefix(text, "{") {
		var obj struct {
			URL  string `json:"url"`
			Link string `json:"link"`
		}
		if json.Unmarshal([]byte(text), &obj) == nil {
			if strings.TrimSpace(obj.URL) != "" {
				return strings.TrimSpace(obj.URL), nil
			}
			if strings.TrimSpace(obj.Link) != "" {
				return strings.TrimSpace(obj.Link), nil
			}
		}
	}
	if text == "" {
		return "", fmt.Errorf("incy://crypt1 decrypted payload is empty")
	}
	return text, nil
}

func decryptHappCrypt1to4(ord int, payloadB64 string, kr *happKeyring) (string, error) {
	priv, ok := kr.ordinal[ord]
	if !ok || priv == nil {
		return "", fmt.Errorf("missing RSA key pkcs1_%d", ord)
	}
	ct, err := decodeBase64Lenient(payloadB64)
	if err != nil {
		return "", fmt.Errorf("happ crypt%d base64 error: %w", ord+1, err)
	}
	kSize := priv.Size()
	if len(ct) == 0 || len(ct)%kSize != 0 {
		return "", fmt.Errorf("happ crypt%d ciphertext length %d is not a multiple of %d", ord+1, len(ct), kSize)
	}
	var out []byte
	for off := 0; off < len(ct); off += kSize {
		pt, err := rsa.DecryptPKCS1v15(rand.Reader, priv, ct[off:off+kSize])
		if err != nil {
			return "", fmt.Errorf("happ crypt%d RSA decrypt failed: %w", ord+1, err)
		}
		out = append(out, pt...)
	}
	return strings.TrimSpace(string(out)), nil
}

func decryptHappCrypt5(payload string, kr *happKeyring) (string, error) {
	payload = strings.TrimSpace(payload)
	if payload == "" {
		return "", fmt.Errorf("empty happ://crypt5 payload")
	}
	swapped := swapBlockHalves([]byte(payload))
	if len(swapped) < 8 {
		return "", fmt.Errorf("happ://crypt5 payload too short")
	}
	marker := string(swapped[:4]) + string(swapped[len(swapped)-4:])
	priv, ok := kr.crypt5[marker]
	if !ok || priv == nil {
		return "", fmt.Errorf("happ://crypt5 unknown key marker %q", marker)
	}
	body := swapped[4 : len(swapped)-4]
	if len(body) < 13 {
		return "", fmt.Errorf("happ://crypt5 body too short")
	}
	preferSalted := len(body) > 22 && (body[12] < '0' || body[12] > '9')
	res, err := decryptHappCrypt5Body(body, priv, preferSalted)
	if err == nil {
		return res, nil
	}
	if res2, err2 := decryptHappCrypt5Body(body, priv, !preferSalted); err2 == nil {
		return res2, nil
	}
	return "", err
}

func decryptHappCrypt5Body(body []byte, priv *rsa.PrivateKey, salted bool) (string, error) {
	nonce := body[0:12]
	var salt []byte
	pos := 12
	if salted {
		if len(body) < 22 {
			return "", fmt.Errorf("crypt5 body too short for salt")
		}
		salt = body[14:22]
		pos = 22
	}
	p := pos
	for p < len(body) && body[p] >= '0' && body[p] <= '9' {
		p++
	}
	if p == pos {
		return "", fmt.Errorf("crypt5 missing segment length")
	}
	segLen := 0
	for _, b := range body[pos:p] {
		segLen = segLen*10 + int(b-'0')
		if segLen > len(body) {
			return "", fmt.Errorf("crypt5 segment length overflow")
		}
	}
	packed := body[p:]
	if segLen+1 > len(packed) {
		return "", fmt.Errorf("crypt5 segment truncated")
	}
	encURL := string(packed[1 : 1+segLen])
	encSKey := string(packed[1+segLen:])

	rawSKeyCT, err := decodeBase64Lenient(encSKey)
	if err != nil {
		return "", fmt.Errorf("crypt5 session key base64 error: %w", err)
	}
	rawSKeyPT, err := rsa.DecryptPKCS1v15(rand.Reader, priv, rawSKeyCT)
	if err != nil {
		return "", fmt.Errorf("crypt5 session key RSA decrypt failed: %w", err)
	}
	swappedSKey := swapAdjacentBytes(rawSKeyPT)
	sessionKey, err := decodeBase64Lenient(string(swappedSKey))
	if err != nil || len(sessionKey) != 32 {
		return "", fmt.Errorf("crypt5 invalid decrypted session key length (%d)", len(sessionKey))
	}
	chachaKey := make([]byte, 32)
	copy(chachaKey, sessionKey)
	if len(salt) == 8 {
		for i := range chachaKey {
			chachaKey[i] ^= salt[i%8]
		}
	}

	ctWithTag, err := decodeBase64Lenient(encURL)
	if err != nil {
		return "", fmt.Errorf("crypt5 ciphertext base64 error: %w", err)
	}
	intermediate, err := chacha20Poly1305Open(chachaKey, nonce, ctWithTag, nil)
	if err != nil {
		return "", err
	}
	swappedInner := swapAdjacentBytes(intermediate)
	decodedURL, err := decodeBase64Lenient(string(swappedInner))
	if err != nil {
		return "", fmt.Errorf("crypt5 inner URL base64 error: %w", err)
	}
	return strings.TrimSpace(string(decodedURL)), nil
}

// ---- Pure-Go RFC 8439 ChaCha20-Poly1305 (zero external dependencies) ----

func chachaQuarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chacha20Block(key []byte, counter uint32, nonce []byte) [64]byte {
	var init [16]uint32
	init[0] = 0x61707865
	init[1] = 0x3320646e
	init[2] = 0x79622d32
	init[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		init[4+i] = binary.LittleEndian.Uint32(key[4*i : 4*i+4])
	}
	init[12] = counter
	init[13] = binary.LittleEndian.Uint32(nonce[0:4])
	init[14] = binary.LittleEndian.Uint32(nonce[4:8])
	init[15] = binary.LittleEndian.Uint32(nonce[8:12])

	work := init
	for i := 0; i < 10; i++ {
		chachaQuarterRound(&work, 0, 4, 8, 12)
		chachaQuarterRound(&work, 1, 5, 9, 13)
		chachaQuarterRound(&work, 2, 6, 10, 14)
		chachaQuarterRound(&work, 3, 7, 11, 15)
		chachaQuarterRound(&work, 0, 5, 10, 15)
		chachaQuarterRound(&work, 1, 6, 11, 12)
		chachaQuarterRound(&work, 2, 7, 8, 13)
		chachaQuarterRound(&work, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[4*i:4*i+4], work[i]+init[i])
	}
	return out
}

func chacha20XOR(key []byte, counter uint32, nonce, in []byte) []byte {
	out := make([]byte, len(in))
	for off := 0; off < len(in); off += 64 {
		ks := chacha20Block(key, counter, nonce)
		counter++
		n := 64
		if rem := len(in) - off; rem < n {
			n = rem
		}
		for i := 0; i < n; i++ {
			out[off+i] = in[off+i] ^ ks[i]
		}
	}
	return out
}

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}

func poly1305Sum(msg []byte, otk []byte) [16]byte {
	var rBytes [16]byte
	copy(rBytes[:], otk[:16])
	rBytes[3] &= 15
	rBytes[7] &= 15
	rBytes[11] &= 15
	rBytes[15] &= 15
	rBytes[4] &= 252
	rBytes[8] &= 252
	rBytes[12] &= 252

	r := new(big.Int).SetBytes(reverseBytes(rBytes[:]))
	s := new(big.Int).SetBytes(reverseBytes(otk[16:32]))
	p := new(big.Int).Lsh(big.NewInt(1), 130)
	p.Sub(p, big.NewInt(5))

	acc := big.NewInt(0)
	for off := 0; off < len(msg); off += 16 {
		end := off + 16
		if end > len(msg) {
			end = len(msg)
		}
		chunk := make([]byte, (end-off)+1)
		copy(chunk, msg[off:end])
		chunk[len(chunk)-1] = 0x01
		n := new(big.Int).SetBytes(reverseBytes(chunk))
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, p)
	}
	acc.Add(acc, s)
	mask128 := new(big.Int).Lsh(big.NewInt(1), 128)
	mask128.Sub(mask128, big.NewInt(1))
	acc.And(acc, mask128)

	be := acc.Bytes()
	var tag [16]byte
	for i := 0; i < len(be) && i < 16; i++ {
		tag[i] = be[len(be)-1-i]
	}
	return tag
}

func chacha20Poly1305Open(key, nonce, ctWithTag, aad []byte) ([]byte, error) {
	if len(key) != 32 || len(nonce) != 12 || len(ctWithTag) < 16 {
		return nil, fmt.Errorf("chacha20-poly1305 invalid input lengths")
	}
	ct := ctWithTag[:len(ctWithTag)-16]
	tag := ctWithTag[len(ctWithTag)-16:]

	otkBlock := chacha20Block(key, 0, nonce)
	var macData []byte
	macData = append(macData, aad...)
	if pad := (16 - (len(aad) % 16)) % 16; pad > 0 {
		macData = append(macData, make([]byte, pad)...)
	}
	macData = append(macData, ct...)
	if pad := (16 - (len(ct) % 16)) % 16; pad > 0 {
		macData = append(macData, make([]byte, pad)...)
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	macData = append(macData, lens[:]...)

	expected := poly1305Sum(macData, otkBlock[:32])
	if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
		return nil, fmt.Errorf("chacha20-poly1305 authentication failed")
	}
	return chacha20XOR(key, 1, nonce, ct), nil
}

// ---- happ://routing/{add,onadd} Parser ----

// HappRoutingProfile represents a decoded happ://routing/add or onadd routing configuration.
type HappRoutingProfile struct {
	Name              string   `json:"Name"`
	GlobalProxy       string   `json:"GlobalProxy"`
	RemoteDnsType     string   `json:"RemoteDnsType"`
	RemoteDnsDomain   string   `json:"RemoteDnsDomain"`
	RemoteDnsIP       string   `json:"RemoteDnsIp"`
	DomesticDnsType   string   `json:"DomesticDnsType"`
	DomesticDnsDomain string   `json:"DomesticDnsDomain"`
	DomesticDnsIP     string   `json:"DomesticDnsIp"`
	GeoIPURL          string   `json:"Geoipurl"`
	GeoSiteURL        string   `json:"Geositeurl"`
	DirectSites       []string `json:"DirectSites"`
	DirectIP          []string `json:"DirectIp"`
	ProxySites        []string `json:"ProxySites"`
	ProxyIP           []string `json:"ProxyIp"`
	BlockSites        []string `json:"BlockSites"`
	BlockIP           []string `json:"BlockIp"`
	DomainStrategy    string   `json:"DomainStrategy"`
}

// IsHappRoutingLink reports whether raw is a happ://routing/add or happ://routing/onadd link.
func IsHappRoutingLink(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "happ://routing/add/") ||
		strings.HasPrefix(lower, "happ://routing/onadd/")
}

// ParseHappRoutingLink decodes a happ://routing/{add,onadd}/<base64> routing profile.
func ParseHappRoutingLink(raw string) (*HappRoutingProfile, error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	var b64Part string
	switch {
	case strings.HasPrefix(lower, "happ://routing/onadd/"):
		b64Part = trimmed[len("happ://routing/onadd/"):]
	case strings.HasPrefix(lower, "happ://routing/add/"):
		b64Part = trimmed[len("happ://routing/add/"):]
	default:
		return nil, fmt.Errorf("not a happ://routing link")
	}
	decoded, err := decodeBase64Lenient(b64Part)
	if err != nil {
		return nil, fmt.Errorf("invalid happ://routing base64: %w", err)
	}
	var prof HappRoutingProfile
	if err := json.Unmarshal(decoded, &prof); err != nil {
		return nil, fmt.Errorf("invalid happ://routing JSON: %w", err)
	}
	return &prof, nil
}

// ApplyHappRoutingToState merges a decoded HappRoutingProfile into PanelState Geo/DNS/ProxyMode.
func ApplyHappRoutingToState(st *domain.PanelState, prof *HappRoutingProfile) {
	if st == nil || prof == nil {
		return
	}
	if strings.EqualFold(strings.TrimSpace(prof.GlobalProxy), "true") {
		st.ProxyMode = "global"
	} else if strings.EqualFold(strings.TrimSpace(prof.GlobalProxy), "false") {
		st.ProxyMode = "rule"
	}
	if len(prof.DirectSites) > 0 {
		st.Geo.DirectDomains = domain.SanitizeStringList(append(st.Geo.DirectDomains, prof.DirectSites...))
	}
	if len(prof.DirectIP) > 0 {
		st.Geo.DirectIPs = domain.SanitizeStringList(append(st.Geo.DirectIPs, prof.DirectIP...))
	}
	if len(prof.ProxySites) > 0 {
		st.Geo.ProxyDomains = domain.SanitizeStringList(append(st.Geo.ProxyDomains, prof.ProxySites...))
	}
	if len(prof.ProxyIP) > 0 {
		st.Geo.ProxyIPs = domain.SanitizeStringList(append(st.Geo.ProxyIPs, prof.ProxyIP...))
	}
	if len(prof.BlockSites) > 0 {
		st.Geo.BlockDomains = domain.SanitizeStringList(append(st.Geo.BlockDomains, prof.BlockSites...))
	}
	if len(prof.BlockIP) > 0 {
		st.Geo.BlockIPs = domain.SanitizeStringList(append(st.Geo.BlockIPs, prof.BlockIP...))
	}
	if ds := strings.TrimSpace(prof.DomainStrategy); domain.IsValidDomainStrategy(ds) {
		st.Geo.DomainStrategy = ds
	}
	if u := strings.TrimSpace(prof.GeoIPURL); strings.HasPrefix(strings.ToLower(u), "http") {
		st.Geo.GeoIPURL = u
	}
	if u := strings.TrimSpace(prof.GeoSiteURL); strings.HasPrefix(strings.ToLower(u), "http") {
		st.Geo.GeoSiteURL = u
	}
	if rDNS := strings.TrimSpace(prof.RemoteDnsDomain); strings.HasPrefix(strings.ToLower(rDNS), "http") || strings.HasPrefix(strings.ToLower(rDNS), "tcp://") {
		st.DNS.RemoteDNS = rDNS
	} else if rIP := strings.TrimSpace(prof.RemoteDnsIP); rIP != "" {
		st.DNS.RemoteDNS = "tcp://" + rIP
	}
	if dIP := strings.TrimSpace(prof.DomesticDnsIP); dIP != "" {
		st.DNS.DirectDNS = dIP
	}
}
