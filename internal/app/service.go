package app

import (
	"archive/zip"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"nothing-proxy/internal/domain"
	"nothing-proxy/internal/protocol"
	"nothing-proxy/internal/sys"
	"nothing-proxy/internal/xray"
)

// SubFetchMeta holds parsed HTTP metadata returned by a subscription feed server.
type SubFetchMeta struct {
	UsedBytes    int64
	TotalBytes   int64
	ExpireAt     string
	ProfileTitle string
	Announcement string
}

func decodeSubHeaderText(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), "base64:") {
		b64 := strings.TrimSpace(s[7:])
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
			base64.RawURLEncoding,
		} {
			if decoded, err := enc.DecodeString(b64); err == nil {
				return strings.TrimSpace(string(decoded))
			}
		}
	}
	if strings.Contains(s, "%") {
		if unesc, err := url.QueryUnescape(s); err == nil && unesc != "" {
			return strings.TrimSpace(unesc)
		}
	}
	return s
}

func parseSubscriptionUserinfo(raw string) (usedBytes, totalBytes int64, expireAt string) {
	if strings.TrimSpace(raw) == "" {
		return 0, 0, ""
	}
	var upload, download int64
	for _, part := range strings.Split(raw, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		vStr := strings.TrimSpace(kv[1])
		v, err := strconv.ParseInt(vStr, 10, 64)
		if err != nil {
			continue
		}
		switch k {
		case "upload":
			if v > 0 {
				upload = v
			}
		case "download":
			if v > 0 {
				download = v
			}
		case "total":
			if v > 0 {
				totalBytes = v
			}
		case "expire":
			if v > 0 {
				expireAt = time.Unix(v, 0).UTC().Format("2006-01-02")
			}
		}
	}
	return upload + download, totalBytes, expireAt
}

func resolveSubSchemeURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	var rest string
	switch {
	case strings.HasPrefix(lower, "happ://"):
		rest = strings.TrimSpace(trimmed[7:])
	case strings.HasPrefix(lower, "incy://"):
		rest = strings.TrimSpace(trimmed[7:])
	default:
		return trimmed, nil
	}

	if rest == "" {
		return "", fmt.Errorf("empty subscription link after scheme")
	}
	lowerRest := strings.ToLower(rest)
	if protocol.IsEncryptedSubLink(trimmed) {
		return protocol.DecryptSubLink(trimmed)
	}
	if strings.HasPrefix(lowerRest, "http://") || strings.HasPrefix(lowerRest, "https://") {
		return rest, nil
	}
	if u, err := url.Parse(trimmed); err == nil {
		for _, key := range []string{"url", "sub", "link"} {
			if candidate := strings.TrimSpace(u.Query().Get(key)); candidate != "" {
				if strings.HasPrefix(strings.ToLower(candidate), "http://") || strings.HasPrefix(strings.ToLower(candidate), "https://") {
					return candidate, nil
				}
			}
		}
	}
	if unesc, err := url.QueryUnescape(rest); err == nil {
		lu := strings.ToLower(strings.TrimSpace(unesc))
		if strings.HasPrefix(lu, "http://") || strings.HasPrefix(lu, "https://") {
			return strings.TrimSpace(unesc), nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(rest); err == nil {
			cand := strings.TrimSpace(string(decoded))
			lc := strings.ToLower(cand)
			if strings.HasPrefix(lc, "http://") || strings.HasPrefix(lc, "https://") {
				return cand, nil
			}
		}
	}
	return "https://" + strings.TrimLeft(rest, "/"), nil
}

func resolveSubUserAgent(identity, customUA string) string {
	switch strings.ToLower(strings.TrimSpace(identity)) {
	case "incy":
		return "Incy/1.9 (Android)"
	case "custom":
		if u := strings.TrimSpace(customUA); u != "" {
			return u
		}
		return "Happ/2.4.1 (Android)"
	default:
		return "Happ/2.4.1 (Android)"
	}
}

func deviceHWIDHeaderValue() string {
	for _, p := range []string{"/etc/machine-id", "/data/adb/nothing-proxy/.hwid"} {
		if data, err := os.ReadFile(p); err == nil {
			s := strings.TrimSpace(string(data))
			if s != "" {
				if len(s) > 24 {
					s = s[:24]
				}
				return strings.ToUpper(s)
			}
		}
	}
	return "NOTHING-ANDROID-01"
}

// FetchSubscriptionNodes fetches a subscription URL over direct WAN and parses all proxy nodes.
func FetchSubscriptionNodes(subURL string, insecure bool, subID string) ([]NodeProfile, error) {
	nodes, _, err := FetchSubscriptionNodesWithOptions(subURL, insecure, subID, "happ", "", true)
	return nodes, err
}

// FetchSubscriptionNodesWithOptions fetches a subscription URL with identity headers and parses node & header metadata.
func FetchSubscriptionNodesWithOptions(subURL string, insecure bool, subID, identity, userAgent string, sendHWID bool) ([]NodeProfile, SubFetchMeta, error) {
	var meta SubFetchMeta
	resolvedURL, err := resolveSubSchemeURL(subURL)
	if err != nil {
		return nil, meta, err
	}
	if resolvedURL == "" {
		return nil, meta, fmt.Errorf("subscription URL is empty")
	}

	tr := &http.Transport{
		DialContext: sys.DirectDialer(12 * time.Second).DialContext,
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	client := &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
	}

	req, err := http.NewRequest(http.MethodGet, resolvedURL, nil)
	if err != nil {
		return nil, meta, err
	}
	req.Header.Set("User-Agent", resolveSubUserAgent(identity, userAgent))
	if sendHWID {
		req.Header.Set("X-HWID", deviceHWIDHeaderValue())
		req.Header.Set("X-Device-OS", "Android")
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, meta, fmt.Errorf("fetch failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, meta, fmt.Errorf("HTTP %d from subscription server", resp.StatusCode)
	}

	meta.UsedBytes, meta.TotalBytes, meta.ExpireAt = parseSubscriptionUserinfo(resp.Header.Get("Subscription-Userinfo"))
	meta.ProfileTitle = decodeSubHeaderText(resp.Header.Get("Profile-Title"))
	meta.Announcement = decodeSubHeaderText(resp.Header.Get("Announce"))

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, meta, err
	}

	nodes, err := protocol.ParseSubscriptionContent(rawBody, subID)
	return nodes, meta, err
}

// UpdateSubscriptionByID refreshes nodes for the subscription identified by subID.
func UpdateSubscriptionByID(subID string) (int, error) {
	st := LoadState()
	targetIdx := findSubscriptionIndex(st.Subscriptions, subID)
	if targetIdx == -1 {
		return 0, fmt.Errorf("subscription %q not found", subID)
	}
	sub := st.Subscriptions[targetIdx]
	sendHWID := st.IsSubSendHWID() && sub.IsSendHWID()
	parsedNodes, meta, err := FetchSubscriptionNodesWithOptions(sub.URL, sub.Insecure, sub.ID, sub.EffectiveIdentity(), sub.UserAgent, sendHWID)
	if err != nil {
		st = LoadState()
		if idx := findSubscriptionIndex(st.Subscriptions, subID); idx != -1 {
			st.Subscriptions[idx].FailedPulls++
			st.Subscriptions[idx].LastError = err.Error()
			_ = SaveState(st)
		}
		return 0, err
	}

	// Reload fresh state before merging in case concurrent edits occurred during HTTP fetch.
	st = LoadState()
	targetIdx = findSubscriptionIndex(st.Subscriptions, subID)
	if targetIdx == -1 {
		return 0, fmt.Errorf("subscription %q was removed during update", subID)
	}

	protocol.ApplySubscriptionNodes(&st, subID, parsedNodes)
	nowStr := time.Now().Format("2006-01-02 15:04")
	st.Subscriptions[targetIdx].LastUpdate = nowStr
	st.Subscriptions[targetIdx].SuccessPulls++
	st.Subscriptions[targetIdx].LastError = ""
	st.Subscriptions[targetIdx].UsedBytes = meta.UsedBytes
	st.Subscriptions[targetIdx].TotalBytes = meta.TotalBytes
	if meta.ExpireAt != "" {
		st.Subscriptions[targetIdx].ExpireAt = meta.ExpireAt
	}
	if meta.Announcement != "" {
		st.Subscriptions[targetIdx].Announcement = meta.Announcement
	}
	if meta.ProfileTitle != "" && (strings.TrimSpace(st.Subscriptions[targetIdx].Name) == "" ||
		strings.HasPrefix(st.Subscriptions[targetIdx].Name, "Sub ")) {
		st.Subscriptions[targetIdx].Name = meta.ProfileTitle
	}
	st.LastSubUpdate = nowStr
	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		return 0, err
	}
	log.Printf("[nothing-proxy] subscription %q updated: %d nodes imported (active_node=%s)", st.Subscriptions[targetIdx].Name, len(parsedNodes), st.ActiveNode)
	return len(parsedNodes), nil
}

// UpdateAllSubscriptions updates every enabled subscription feed sequentially ordered by reliability score.
func UpdateAllSubscriptions() (int, []string, error) {
	st := LoadState()
	if len(st.Subscriptions) == 0 {
		return 0, nil, fmt.Errorf("no subscriptions configured")
	}
	var enabledSubs []SubProfile
	for _, s := range st.Subscriptions {
		if s.IsEnabled() && strings.TrimSpace(s.URL) != "" {
			enabledSubs = append(enabledSubs, s)
		}
	}
	if len(enabledSubs) == 0 {
		return 0, nil, fmt.Errorf("no enabled subscriptions to update")
	}

	// Order by Laplace-smoothed Beta reliability score descending
	sort.SliceStable(enabledSubs, func(i, j int) bool {
		return enabledSubs[i].BetaReliabilityScore() > enabledSubs[j].BetaReliabilityScore()
	})

	total := 0
	var errs []string
	for _, s := range enabledSubs {
		count, err := UpdateSubscriptionByID(s.ID)
		if err != nil {
			errs = append(errs, err.Error())
		} else {
			total += count
		}
	}
	if total == 0 && len(errs) > 0 {
		return 0, errs, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return total, errs, nil
}

// UpdateSubscription updates or creates a primary subscription matching subURL and imports its nodes.
func UpdateSubscription(subURL string, insecure bool) (int, error) {
	subURL = strings.TrimSpace(subURL)
	if subURL == "" {
		return 0, fmt.Errorf("subscription URL is empty")
	}

	st := LoadState()
	targetID := ""
	for i := range st.Subscriptions {
		if st.Subscriptions[i].URL == subURL {
			targetID = st.Subscriptions[i].ID
			st.Subscriptions[i].Insecure = insecure
			break
		}
	}
	if targetID == "" {
		if len(st.Subscriptions) == 0 {
			bTrue := true
			targetID = "sub-default"
			st.Subscriptions = []SubProfile{{
				ID:       targetID,
				Name:     protocol.DeriveSubName(subURL, 1),
				URL:      subURL,
				Insecure: insecure,
				Enabled:  &bTrue,
			}}
		} else {
			targetID = st.Subscriptions[0].ID
			st.Subscriptions[0].URL = subURL
			st.Subscriptions[0].Insecure = insecure
		}
	}
	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		return 0, err
	}
	return UpdateSubscriptionByID(targetID)
}

// SubscriptionAutoUpdater periodically refreshes subscriptions whose AutoUpdateHours interval has elapsed.
func SubscriptionAutoUpdater() {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		st := LoadState()
		updatedAny := false
		for _, sub := range st.Subscriptions {
			if !sub.IsEnabled() || sub.AutoUpdateHours <= 0 || strings.TrimSpace(sub.URL) == "" {
				continue
			}
			needUpdate := true
			if sub.LastUpdate != "" {
				if last, err := time.ParseInLocation("2006-01-02 15:04", sub.LastUpdate, time.Local); err == nil {
					if time.Since(last) < time.Duration(sub.AutoUpdateHours)*time.Hour {
						needUpdate = false
					}
				}
			}
			if needUpdate {
				if count, err := UpdateSubscriptionByID(sub.ID); err == nil && count > 0 {
					updatedAny = true
				}
			}
		}
		if updatedAny {
			_ = RestartEngineIfActive()
		}
	}
}

// MeasureHysteriaLatency probes Hysteria/QUIC reachability and RTT in milliseconds.
func MeasureHysteriaLatency(n NodeProfile, dialer *net.Dialer) int {
	target := net.JoinHostPort(n.Address, strconv.Itoa(n.Port))
	start := time.Now()

	uConn, err := dialer.Dial("udp", target)
	if err != nil {
		return -1
	}
	defer uConn.Close()

	probe := make([]byte, 1200)
	probe[0] = 0xc0
	probe[1], probe[2], probe[3], probe[4] = 0x1a, 0x2a, 0x3a, 0x4a
	probe[5] = 8
	copy(probe[6:14], []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
	probe[14] = 8
	copy(probe[15:23], []byte{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01})

	_ = uConn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if _, err := uConn.Write(probe); err != nil {
		return -1
	}

	buf := make([]byte, 1500)
	if nBytes, err := uConn.Read(buf); err == nil && nBytes > 0 {
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return ms
	}

	tcpDialer := sys.DirectDialer(1500 * time.Millisecond)
	tcpStart := time.Now()
	if tConn, tErr := tcpDialer.Dial("tcp", target); tErr == nil {
		_ = tConn.Close()
		ms := int(time.Since(tcpStart).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return ms
	}

	return -1
}

// MeasureWireGuardLatency sends a WireGuard UDP probe and measures reachable RTT in milliseconds.
func MeasureWireGuardLatency(n NodeProfile, dialer *net.Dialer) int {
	target := net.JoinHostPort(n.Address, strconv.Itoa(n.Port))
	start := time.Now()

	uConn, err := dialer.Dial("udp", target)
	if err != nil {
		return -1
	}
	defer uConn.Close()

	probe := make([]byte, 148)
	probe[0] = 0x01 // Type 1: Handshake Initiation
	_ = uConn.SetDeadline(time.Now().Add(800 * time.Millisecond))
	if _, err := uConn.Write(probe); err != nil {
		return -1
	}

	buf := make([]byte, 256)
	nBytes, readErr := uConn.Read(buf)
	if readErr != nil || nBytes <= 0 {
		return -1
	}

	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

// MeasureNodeLatency measures node reachability/latency in milliseconds, or -1 if unreachable.
func MeasureNodeLatency(n NodeProfile) int {
	ms, _ := MeasureNodeLatencyWithError(n)
	return ms
}

// MeasureNodeLatencyWithError measures TCP/TLS/UDP reachability and returns a detailed failure reason on error.
func MeasureNodeLatencyWithError(n NodeProfile) (int, string) {
	dialer := sys.DirectDialer(4 * time.Second)
	if n.Protocol == "hysteria2" || n.Protocol == "hysteria" {
		ms := MeasureHysteriaLatency(n, dialer)
		if ms < 0 {
			return -1, fmt.Sprintf("Hysteria2 UDP/QUIC probe to %s:%d timed out or unreachable", n.Address, n.Port)
		}
		return ms, ""
	}
	if n.Protocol == "wireguard" {
		ms := MeasureWireGuardLatency(n, dialer)
		if ms < 0 {
			return -1, fmt.Sprintf("WireGuard UDP probe to %s:%d failed or refused", n.Address, n.Port)
		}
		return ms, ""
	}

	target := net.JoinHostPort(n.Address, strconv.Itoa(n.Port))
	start := time.Now()
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return -1, fmt.Sprintf("TCP dial %s failed: %v", target, err)
	}
	defer conn.Close()

	if ss, ok := n.Outbound["streamSettings"].(map[string]interface{}); ok {
		sec, _ := ss["security"].(string)
		if sec == "tls" || sec == "reality" {
			sni := n.Address
			if tlsSet, ok := ss["tlsSettings"].(map[string]interface{}); ok {
				if sn, _ := tlsSet["serverName"].(string); sn != "" {
					sni = sn
				}
			} else if realSet, ok := ss["realitySettings"].(map[string]interface{}); ok {
				if sn, _ := realSet["serverName"].(string); sn != "" {
					sni = sn
				}
			}
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			tlsConn := tls.Client(conn, &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: true,
			})
			if err := tlsConn.Handshake(); err != nil {
				return -1, fmt.Sprintf("TLS/REALITY handshake (SNI=%s) failed: %v", sni, err)
			}
		}
	}

	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, ""
}

var ephemeralPortMu sync.Mutex

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			c.buf.Write(p[:rem])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.TrimSpace(c.buf.String())
}

func startEphemeralProbeXray(node NodeProfile, allowInsecureVless bool) (socksPort int, stderrFn func() string, cleanup func(), err error) {
	if _, statErr := os.Stat(XrayBin); statErr != nil {
		return 0, func() string { return "" }, func() {}, fmt.Errorf("xray binary unavailable")
	}
	ephemeralPortMu.Lock()
	socksPort = xray.AllocateFreeLoopbackPort(19100, nil)
	ephemeralPortMu.Unlock()

	cfgBytes, err := xray.BuildSingleNodeProbeConfig(node, socksPort, allowInsecureVless)
	if err != nil {
		return 0, func() string { return "" }, func() {}, err
	}
	tmpFile, err := os.CreateTemp("", "nothing-proxy-probe-*.json")
	if err != nil {
		return 0, func() string { return "" }, func() {}, err
	}
	tmpPath := tmpFile.Name()
	if _, wErr := tmpFile.Write(cfgBytes); wErr != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return 0, func() string { return "" }, func() {}, wErr
	}
	_ = tmpFile.Close()

	assetDir := GetAssetDir()
	outBuf := &cappedBuffer{max: 4096}
	cmd := exec.Command(XrayBin, "run", "-c", tmpPath)
	cmd.Dir = assetDir
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	cmd.Env = append(os.Environ(),
		"XRAY_LOCATION_ASSET="+assetDir,
		"xray.location.asset="+assetDir,
		"V2RAY_LOCATION_ASSET="+assetDir,
		"v2ray.location.asset="+assetDir,
	)
	sys.ConfigureProcessCredentials(cmd, 0, domain.XrayGID)
	if err := cmd.Start(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, outBuf.String, func() {}, err
	}

	cleanupFn := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = os.Remove(tmpPath)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", socksPort)
	ready := false
	deadline := time.Now().Add(1800 * time.Millisecond)
	for time.Now().Before(deadline) {
		c, dErr := net.DialTimeout("tcp", addr, 120*time.Millisecond)
		if dErr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		cleanupFn()
		detail := outBuf.String()
		if detail != "" {
			return 0, outBuf.String, func() {}, fmt.Errorf("xray probe exited: %s", detail)
		}
		return 0, outBuf.String, func() {}, fmt.Errorf("ephemeral xray listener timeout")
	}
	return socksPort, outBuf.String, cleanupFn, nil
}

func startBatchProbeXray(nodes []NodeProfile, allowInsecureVless bool) (portsByID map[string]int, stderrFn func() string, cleanup func(), err error) {
	if _, statErr := os.Stat(XrayBin); statErr != nil {
		return nil, func() string { return "" }, func() {}, fmt.Errorf("xray binary unavailable")
	}
	if len(nodes) == 0 {
		return nil, func() string { return "" }, func() {}, fmt.Errorf("no nodes for batch probe")
	}

	ephemeralPortMu.Lock()
	portsByID = make(map[string]int, len(nodes))
	used := make(map[int]bool, len(nodes))
	for _, n := range nodes {
		p := xray.AllocateFreeLoopbackPort(19200, used)
		used[p] = true
		portsByID[n.ID] = p
	}
	ephemeralPortMu.Unlock()

	cfgBytes, err := xray.BuildBatchProbeConfig(nodes, portsByID, allowInsecureVless)
	if err != nil {
		return nil, func() string { return "" }, func() {}, err
	}
	tmpFile, err := os.CreateTemp("", "nothing-proxy-batch-probe-*.json")
	if err != nil {
		return nil, func() string { return "" }, func() {}, err
	}
	tmpPath := tmpFile.Name()
	if _, wErr := tmpFile.Write(cfgBytes); wErr != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, func() string { return "" }, func() {}, wErr
	}
	_ = tmpFile.Close()

	assetDir := GetAssetDir()
	outBuf := &cappedBuffer{max: 4096}
	cmd := exec.Command(XrayBin, "run", "-c", tmpPath)
	cmd.Dir = assetDir
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	cmd.Env = append(os.Environ(),
		"XRAY_LOCATION_ASSET="+assetDir,
		"xray.location.asset="+assetDir,
		"V2RAY_LOCATION_ASSET="+assetDir,
		"v2ray.location.asset="+assetDir,
	)
	sys.ConfigureProcessCredentials(cmd, 0, domain.XrayGID)
	if err := cmd.Start(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, outBuf.String, func() {}, err
	}

	cleanupFn := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = os.Remove(tmpPath)
	}

	// Wait until the first and last batch SOCKS5 listeners accept connections.
	firstPort := portsByID[nodes[0].ID]
	lastPort := portsByID[nodes[len(nodes)-1].ID]
	ready := false
	deadline := time.Now().Add(2200 * time.Millisecond)
	for time.Now().Before(deadline) {
		c1, e1 := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", firstPort), 120*time.Millisecond)
		if e1 == nil {
			_ = c1.Close()
			if lastPort == firstPort {
				ready = true
				break
			}
			c2, e2 := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", lastPort), 120*time.Millisecond)
			if e2 == nil {
				_ = c2.Close()
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		cleanupFn()
		detail := outBuf.String()
		if detail != "" {
			return nil, outBuf.String, func() {}, fmt.Errorf("xray batch probe exited: %s", detail)
		}
		return nil, outBuf.String, func() {}, fmt.Errorf("ephemeral batch xray listener timeout")
	}
	return portsByID, outBuf.String, cleanupFn, nil
}

func probeSocksDelay(socksPort int, delayURL string) (int, error) {
	if strings.TrimSpace(delayURL) == "" {
		delayURL = "https://www.gstatic.com/generate_204"
	}
	proxyURL, err := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	if err != nil {
		return -1, fmt.Errorf("invalid local SOCKS5 probe URL: %v", err)
	}
	client := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
	}

	tryOnce := func(targetURL string) (int, error) {
		req, err := http.NewRequest(http.MethodGet, targetURL, nil)
		if err != nil {
			return -1, fmt.Errorf("invalid delay URL %q: %v", targetURL, err)
		}
		req.Header.Set("User-Agent", "Nothing-Proxy/Probe")
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return -1, fmt.Errorf("URL test (%s) failed: %v", targetURL, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			return -1, fmt.Errorf("Unexpected HTTP %d from %s", resp.StatusCode, targetURL)
		}
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return ms, nil
	}

	ms, err := tryOnce(delayURL)
	if err != nil && delayURL == "https://www.gstatic.com/generate_204" {
		if fbMs, fbErr := tryOnce("https://cp.cloudflare.com/generate_204"); fbErr == nil {
			return fbMs, nil
		}
	}
	return ms, err
}

// MeasureNodeURLDelay benchmarks real end-to-end HTTP 204 latency through an ephemeral Xray SOCKS5 probe.
func MeasureNodeURLDelay(n NodeProfile, delayURL string, allowInsecureVless bool) (int, string) {
	ms, kind, _ := MeasureNodeURLDelayWithError(n, delayURL, allowInsecureVless)
	return ms, kind
}

// MeasureNodeURLDelayWithError benchmarks HTTP 204 latency via ephemeral Xray and captures exact failure details.
func MeasureNodeURLDelayWithError(n NodeProfile, delayURL string, allowInsecureVless bool) (int, string, string) {
	socksPort, stderrFn, cleanup, err := startEphemeralProbeXray(n, allowInsecureVless)
	if err != nil {
		// Fall back to direct TCP/TLS probe if Xray binary isn't available; otherwise report real Xray startup error.
		if strings.Contains(err.Error(), "xray binary unavailable") {
			ms, tcpErr := MeasureNodeLatencyWithError(n)
			return ms, "tcp", tcpErr
		}
		return -1, "url", err.Error()
	}
	defer cleanup()

	ms, probeErr := probeSocksDelay(socksPort, delayURL)
	if probeErr != nil {
		detail := probeErr.Error()
		if xrayLog := stderrFn(); xrayLog != "" {
			detail += "\n\nXray core output:\n" + xrayLog
		}
		return -1, "url", detail
	}
	return ms, "url", ""
}

// MeasureNodeSpeedMbps downloads up to 10MB from speedURL via local SOCKS5 or ephemeral Xray to measure Mbps.
func MeasureNodeSpeedMbps(n NodeProfile, speedURL string, st PanelState) float64 {
	if strings.TrimSpace(speedURL) == "" {
		speedURL = "https://speed.cloudflare.com/__down?bytes=10000000"
	}
	active, _ := IsEngineActive()
	var proxyStr string
	cleanup := func() {}
	if active && n.ID == st.ActiveNode {
		if st.LocalProxyAuth && strings.TrimSpace(st.LocalProxyPass) != "" {
			proxyStr = fmt.Sprintf("socks5://%s:%s@127.0.0.1:%d",
				url.QueryEscape(st.EffectiveLocalProxyUser()), url.QueryEscape(st.LocalProxyPass), st.EffectiveLocalSocksPort())
		} else {
			proxyStr = fmt.Sprintf("socks5://127.0.0.1:%d", st.EffectiveLocalSocksPort())
		}
	} else {
		port, _, cFn, err := startEphemeralProbeXray(n, st.AllowInsecureVless)
		if err != nil {
			return 0
		}
		cleanup = cFn
		proxyStr = fmt.Sprintf("socks5://127.0.0.1:%d", port)
	}
	defer cleanup()

	proxyURL, err := url.Parse(proxyStr)
	if err != nil {
		return 0
	}
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequest(http.MethodGet, speedURL, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "Nothing-Proxy/SpeedTest")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return 0
	}
	written, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 10*1024*1024))
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 || written <= 0 {
		return 0
	}
	mbps := (float64(written) * 8.0) / (elapsed * 1000000.0)
	return math.Round(mbps*100) / 100
}

// PingNodes benchmarks either a single targetID or all configured nodes concurrently and optionally selects the fastest.
func PingNodes(targetID string, selectFastest bool) {
	PingNodesWithOptions(targetID, nil, selectFastest, "tcp")
}

// PingNodesWithOptions benchmarks targeted or all nodes with configurable mode ("url" or "tcp") and concurrency.
func PingNodesWithOptions(targetID string, targetIDs []string, selectFastest bool, kind string) {
	st := LoadState()
	if len(st.Nodes) == 0 {
		return
	}
	pingKind := "tcp"
	if strings.EqualFold(strings.TrimSpace(kind), "url") {
		pingKind = "url"
	}
	idFilter := map[string]bool{}
	for _, id := range targetIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			idFilter[trimmed] = true
		}
	}

	conc := st.EffectivePingConcurrency()
	if pingKind == "url" && conc > 6 {
		conc = 6
	}
	delayURL := st.EffectiveDelayTestURL()

	var targets []NodeProfile
	for _, n := range st.Nodes {
		if targetID != "" && n.ID != targetID {
			continue
		}
		if len(idFilter) > 0 && !idFilter[n.ID] {
			continue
		}
		targets = append(targets, n)
	}

	var wg sync.WaitGroup
	var resMu sync.Mutex
	sem := make(chan struct{}, conc)
	latByID := map[string]int{}
	kindByID := map[string]string{}
	errByID := map[string]string{}

	_, xrayErr := os.Stat(XrayBin)
	if pingKind == "url" && xrayErr == nil && len(targets) > 1 {
		var batchEligible []NodeProfile
		var standalone []NodeProfile
		for _, n := range targets {
			if n.HasFullConfig() || n.Outbound == nil {
				standalone = append(standalone, n)
			} else {
				batchEligible = append(batchEligible, n)
			}
		}

		const maxBatchSize = 10
		for start := 0; start < len(batchEligible); start += maxBatchSize {
			end := start + maxBatchSize
			if end > len(batchEligible) {
				end = len(batchEligible)
			}
			chunk := batchEligible[start:end]
			if len(chunk) == 1 {
				standalone = append(standalone, chunk[0])
				continue
			}
			portsByID, stderrFn, cleanup, batchErr := startBatchProbeXray(chunk, st.AllowInsecureVless)
			if batchErr != nil {
				// Bad node outbound in batch falls back safely to isolated per-node URL probe.
				standalone = append(standalone, chunk...)
				continue
			}
			var batchWG sync.WaitGroup
			for _, n := range chunk {
				batchWG.Add(1)
				go func(node NodeProfile, socksPort int) {
					defer batchWG.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					ms, pErr := probeSocksDelay(socksPort, delayURL)
					errMsg := ""
					if pErr != nil {
						errMsg = pErr.Error()
						if xLog := stderrFn(); xLog != "" {
							errMsg += "\n\nXray core output:\n" + xLog
						}
					}
					resMu.Lock()
					latByID[node.ID] = ms
					kindByID[node.ID] = "url"
					errByID[node.ID] = errMsg
					resMu.Unlock()
				}(n, portsByID[n.ID])
			}
			batchWG.Wait()
			cleanup()
		}

		for _, n := range standalone {
			wg.Add(1)
			go func(node NodeProfile) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ms, usedKind, errMsg := MeasureNodeURLDelayWithError(node, delayURL, st.AllowInsecureVless)
				resMu.Lock()
				latByID[node.ID] = ms
				kindByID[node.ID] = usedKind
				errByID[node.ID] = errMsg
				resMu.Unlock()
			}(n)
		}
		wg.Wait()
	} else {
		for _, n := range targets {
			wg.Add(1)
			go func(node NodeProfile) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ms := -1
				usedKind := "tcp"
				errMsg := ""
				if pingKind == "url" {
					ms, usedKind, errMsg = MeasureNodeURLDelayWithError(node, delayURL, st.AllowInsecureVless)
				} else {
					ms, errMsg = MeasureNodeLatencyWithError(node)
				}
				resMu.Lock()
				latByID[node.ID] = ms
				kindByID[node.ID] = usedKind
				errByID[node.ID] = errMsg
				resMu.Unlock()
			}(n)
		}
		wg.Wait()
	}

	st = LoadState()
	bestID := ""
	bestMs := 999999
	bestTier := 999
	for i := range st.Nodes {
		if ms, ok := latByID[st.Nodes[i].ID]; ok {
			st.Nodes[i].LatencyMs = ms
			st.Nodes[i].PingKind = kindByID[st.Nodes[i].ID]
			if ms > 0 {
				st.Nodes[i].LastError = ""
			} else {
				st.Nodes[i].LastError = errByID[st.Nodes[i].ID]
			}
		}
		if st.Nodes[i].LatencyMs > 0 {
			if st.Nodes[i].LatencyMs < bestMs || (st.Nodes[i].LatencyMs == bestMs && st.Nodes[i].ProtocolTier < bestTier) {
				bestMs = st.Nodes[i].LatencyMs
				bestTier = st.Nodes[i].ProtocolTier
				bestID = st.Nodes[i].ID
			}
		}
	}

	switched := false
	if selectFastest && bestID != "" && st.ActiveNode != bestID {
		st.ActiveNode = bestID
		switched = true
	}
	_ = SaveState(st)
	BroadcastSSE("nodes", map[string]interface{}{
		"active_node": st.ActiveNode,
		"nodes":       st.Nodes,
	})
	if switched {
		log.Printf("[nothing-proxy] auto-selected fastest node (%d ms)", bestMs)
		_ = RestartEngineIfActive()
	}
}

var (
	bgPingMu      sync.Mutex
	bgPingRunning bool
	bgPingLastRun time.Time
)

func runBackgroundPingOnce(minGap time.Duration) {
	bgPingMu.Lock()
	if bgPingRunning || (minGap > 0 && !bgPingLastRun.IsZero() && time.Since(bgPingLastRun) < minGap) {
		bgPingMu.Unlock()
		return
	}
	bgPingRunning = true
	bgPingMu.Unlock()

	defer func() {
		bgPingMu.Lock()
		bgPingRunning = false
		bgPingLastRun = time.Now()
		bgPingMu.Unlock()
	}()

	st := LoadState()
	if !st.IsAutoPingEnabled() || len(st.Nodes) == 0 {
		return
	}
	kind := "url"
	if _, err := os.Stat(XrayBin); err != nil {
		kind = "tcp"
	}
	PingNodesWithOptions("", nil, false, kind)
}

// TriggerBackgroundPingAsync asynchronously refreshes server latencies in the background (debounced).
func TriggerBackgroundPingAsync() {
	go runBackgroundPingOnce(20 * time.Second)
}

// BackgroundAutoPingLoop periodically tests server latencies in the background so fastest servers stay on top.
func BackgroundAutoPingLoop() {
	// Initial gentle ping shortly after daemon boot if nodes exist.
	time.Sleep(8 * time.Second)
	runBackgroundPingOnce(0)

	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		st := LoadState()
		if !st.IsAutoPingEnabled() || len(st.Nodes) == 0 {
			continue
		}
		interval := time.Duration(st.EffectiveAutoPingMinutes()) * time.Minute
		runBackgroundPingOnce(interval)
	}
}

// SpeedTestNodes runs download speed benchmarks on targetID ("all" for all nodes, "" for active node).
func SpeedTestNodes(targetID string) (map[string]float64, error) {
	st := LoadState()
	if len(st.Nodes) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}
	speedURL := st.EffectiveSpeedTestURL()
	wantID := strings.TrimSpace(targetID)
	testAll := strings.EqualFold(wantID, "all")
	if wantID == "" {
		wantID = st.ActiveNode
		if wantID == "" {
			wantID = st.Nodes[0].ID
		}
	}

	results := map[string]float64{}
	for _, n := range st.Nodes {
		if !testAll && n.ID != wantID {
			continue
		}
		results[n.ID] = MeasureNodeSpeedMbps(n, speedURL, st)
	}

	st = LoadState()
	for i := range st.Nodes {
		if mbps, ok := results[st.Nodes[i].ID]; ok {
			st.Nodes[i].SpeedMbps = mbps
		}
	}
	if err := SaveState(st); err != nil {
		return results, err
	}
	return results, nil
}

// CheckTargetConnectivity issues a GET probe against targetURL using client and records reachability and latency.
func CheckTargetConnectivity(client *http.Client, targetURL string) TargetStatus {
	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return TargetStatus{Reachable: false, LatencyMs: -1, Status: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return TargetStatus{Reachable: false, LatencyMs: -1, Status: "Connection error"}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return TargetStatus{Reachable: true, LatencyMs: ms, Status: fmt.Sprintf("%d OK", resp.StatusCode)}
	}
	return TargetStatus{Reachable: false, LatencyMs: ms, Status: fmt.Sprintf("HTTP %d", resp.StatusCode)}
}

// CheckConnectivity tests Google and GitHub reachability through the local SOCKS5 inbound when active.
func CheckConnectivity() ConnectivityStatus {
	active, _ := IsEngineActive()
	if !active {
		SetProbeState("untested")
		return ConnectivityStatus{
			Google: TargetStatus{Reachable: false, LatencyMs: -1, Status: "Proxy stopped"},
			Github: TargetStatus{Reachable: false, LatencyMs: -1, Status: "Proxy stopped"},
		}
	}

	st := LoadState()
	socksAddr := fmt.Sprintf("socks5://127.0.0.1:%d", st.EffectiveLocalSocksPort())
	if st.LocalProxyAuth && strings.TrimSpace(st.LocalProxyPass) != "" {
		socksAddr = fmt.Sprintf("socks5://%s:%s@127.0.0.1:%d",
			url.QueryEscape(st.EffectiveLocalProxyUser()), url.QueryEscape(st.LocalProxyPass), st.EffectiveLocalSocksPort())
	}

	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	if proxyURL, err := url.Parse(socksAddr); err == nil {
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   6 * time.Second,
	}

	var res ConnectivityStatus
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		res.Google = CheckTargetConnectivity(client, "https://www.google.com/generate_204")
	}()
	go func() {
		defer wg.Done()
		res.Github = CheckTargetConnectivity(client, "https://github.com")
	}()
	wg.Wait()

	if res.Google.Reachable || res.Github.Reachable {
		SetProbeState("verified")
	} else if res.Google.LatencyMs < 0 && res.Github.LatencyMs < 0 {
		SetProbeState("failed")
	} else {
		SetProbeState("no_internet")
	}
	return res
}

func expectedXrayArchiveName() string {
	switch runtime.GOARCH {
	case "arm64":
		return "Xray-android-arm64-v8a.zip"
	case "arm":
		return "Xray-android-arm32-v7a.zip"
	case "amd64":
		return "Xray-linux-64.zip"
	case "386":
		return "Xray-linux-32.zip"
	default:
		return "Xray-android-arm64-v8a.zip"
	}
}

// CheckAndUpdateXray queries GitHub XTLS/Xray-core releases and optionally downloads/swaps XrayBin atomically.
func CheckAndUpdateXray(apply bool) (domain.XrayUpdateStatus, error) {
	currentVer := GetXrayVersion()
	status := domain.XrayUpdateStatus{
		CurrentVersion: currentVer,
		CheckedAt:      time.Now().Format("2006-01-02 15:04:05"),
	}

	tr := &http.Transport{
		DialContext: sys.DirectDialer(15 * time.Second).DialContext,
	}
	client := &http.Client{Timeout: 25 * time.Second, Transport: tr}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/XTLS/Xray-core/releases/latest", nil)
	if err != nil {
		return status, err
	}
	req.Header.Set("User-Agent", "Nothing-Proxy/"+GetModuleVersion())
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return status, fmt.Errorf("release check failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return status, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	var rel struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		return status, fmt.Errorf("invalid GitHub release JSON: %w", err)
	}
	latestVer := strings.TrimSpace(rel.TagName)
	if latestVer != "" && !strings.HasPrefix(strings.ToLower(latestVer), "v") {
		latestVer = "v" + latestVer
	}
	status.LatestVersion = latestVer

	wantAsset := expectedXrayArchiveName()
	for _, a := range rel.Assets {
		if a.Name == wantAsset {
			status.DownloadURL = a.BrowserDownloadURL
			break
		}
	}

	normCur := strings.TrimPrefix(strings.ToLower(currentVer), "v")
	normLat := strings.TrimPrefix(strings.ToLower(latestVer), "v")
	status.UpdateAvailable = normLat != "" && normLat != normCur

	if !apply {
		return status, nil
	}
	if status.DownloadURL == "" {
		return status, fmt.Errorf("no matching release archive (%s) found", wantAsset)
	}
	if !status.UpdateAvailable && normCur != "" && normCur != "unknown" {
		return status, nil
	}

	dlClient := &http.Client{Timeout: 120 * time.Second, Transport: tr}
	dlReq, err := http.NewRequest(http.MethodGet, status.DownloadURL, nil)
	if err != nil {
		return status, err
	}
	dlReq.Header.Set("User-Agent", "Nothing-Proxy/"+GetModuleVersion())
	dlResp, err := dlClient.Do(dlReq)
	if err != nil {
		return status, fmt.Errorf("download archive failed: %w", err)
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		return status, fmt.Errorf("archive download HTTP %d", dlResp.StatusCode)
	}
	zipBytes, err := io.ReadAll(io.LimitReader(dlResp.Body, 64*1024*1024))
	if err != nil {
		return status, fmt.Errorf("read archive failed: %w", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return status, fmt.Errorf("invalid zip archive: %w", err)
	}
	var xrayFile *zip.File
	for _, f := range zr.File {
		if filepath.Base(f.Name) == "xray" {
			xrayFile = f
			break
		}
	}
	if xrayFile == nil {
		return status, fmt.Errorf("archive does not contain xray binary")
	}

	rc, err := xrayFile.Open()
	if err != nil {
		return status, err
	}
	defer rc.Close()

	_ = os.MkdirAll(filepath.Dir(XrayBin), 0755)
	stagePath := XrayBin + ".new"
	bakPath := XrayBin + ".bak"
	outFile, err := os.OpenFile(stagePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return status, fmt.Errorf("create staged binary failed: %w", err)
	}
	n, err := io.Copy(outFile, io.LimitReader(rc, 96*1024*1024))
	_ = outFile.Close()
	if err != nil || n < 1024*1024 {
		_ = os.Remove(stagePath)
		if err != nil {
			return status, fmt.Errorf("extract xray failed: %w", err)
		}
		return status, fmt.Errorf("extracted xray binary too small (%d bytes)", n)
	}
	_ = os.Chmod(stagePath, 0755)

	if oldData, err := os.ReadFile(XrayBin); err == nil && len(oldData) > 0 {
		_ = os.WriteFile(bakPath, oldData, 0755)
	}
	if err := ReplaceFileFromStage(stagePath, XrayBin); err != nil {
		_ = os.Remove(stagePath)
		return status, fmt.Errorf("replace xray binary failed: %w", err)
	}
	_ = os.Chmod(XrayBin, 0755)

	InvalidateXrayVersion()
	active, _ := IsEngineActive()
	if active {
		if err := RestartProxyEngine(); err != nil {
			// Roll back if new binary fails to start.
			if bakData, bakErr := os.ReadFile(bakPath); bakErr == nil && len(bakData) > 0 {
				_ = os.WriteFile(XrayBin, bakData, 0755)
				_ = os.Chmod(XrayBin, 0755)
				InvalidateXrayVersion()
				_ = RestartProxyEngine()
			}
			return status, fmt.Errorf("new xray binary failed to start (rolled back): %w", err)
		}
	}
	status.CurrentVersion = GetXrayVersion()
	status.UpdateAvailable = false
	status.Updated = true
	status.Restarted = active
	log.Printf("[nothing-proxy] updated Xray-core to %s (restarted=%v)", status.CurrentVersion, active)
	return status, nil
}

// ImportClashRuleSet fetches a Clash YAML/plain rule-set URL over direct WAN and converts entries to Xray domain/IP rules.
func ImportClashRuleSet(ruleURL string, insecure bool) ([]string, []string, error) {
	u := strings.TrimSpace(ruleURL)
	if u == "" {
		return nil, nil, fmt.Errorf("rule-set URL is required")
	}
	tr := &http.Transport{
		DialContext: sys.DirectDialer(12 * time.Second).DialContext,
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{Timeout: 25 * time.Second, Transport: tr}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "Nothing-Proxy/"+GetModuleVersion())

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("HTTP %d from rule-set host", resp.StatusCode)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, nil, err
	}

	var domains, ips []string
	for _, rawLine := range strings.Split(string(rawBody), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.EqualFold(line, "payload:") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
		line = strings.Trim(line, `"'`)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			// Handle bare classical domain/cidr lines if provided in a text list
			if strings.HasPrefix(line, "+.") {
				domains = append(domains, "domain:"+strings.TrimPrefix(line, "+."))
			} else if strings.HasPrefix(line, ".") {
				domains = append(domains, "domain:"+strings.TrimPrefix(line, "."))
			}
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		if val == "" {
			continue
		}
		switch kind {
		case "DOMAIN":
			domains = append(domains, "full:"+val)
		case "DOMAIN-SUFFIX":
			domains = append(domains, "domain:"+val)
		case "DOMAIN-KEYWORD":
			domains = append(domains, "keyword:"+val)
		case "IP-CIDR", "IP-CIDR6":
			ips = append(ips, val)
		}
	}
	return domain.SanitizeStringList(domains), domain.SanitizeStringList(ips), nil
}
