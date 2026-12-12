package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"nothing-proxy/internal/app"
	"nothing-proxy/internal/domain"
	"nothing-proxy/internal/sys"
	"nothing-proxy/internal/xray"
	"nothing-proxy/web"
)

func TestSubReliabilityScoringAndPullTracking(t *testing.T) {
	setupIsolatedTestEnv(t)

	fresh := domain.SubProfile{}
	if s := fresh.BetaReliabilityScore(); s != 0.50 {
		t.Fatalf("expected fresh Beta(1,1) prior 0.50, got %.3f", s)
	}
	if pct := fresh.ReliabilityPercent(); pct != 50 {
		t.Fatalf("expected fresh ReliabilityPercent=50, got %d", pct)
	}

	healthy := domain.SubProfile{SuccessPulls: 17, FailedPulls: 0}
	flaky := domain.SubProfile{SuccessPulls: 1, FailedPulls: 9}
	if healthy.BetaReliabilityScore() <= flaky.BetaReliabilityScore() {
		t.Fatalf("expected healthy sub score > flaky sub score: %.3f vs %.3f",
			healthy.BetaReliabilityScore(), flaky.BetaReliabilityScore())
	}

	var muOrder []string
	srvGood := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		muOrder = append(muOrder, "good")
		_, _ = w.Write([]byte("vless://11111111-1111-1111-1111-111111111111@good.example.com:443?type=tcp#Good-Node\n"))
	}))
	defer srvGood.Close()

	srvBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		muOrder = append(muOrder, "bad")
		http.Error(w, "upstream error", http.StatusBadGateway)
	}))
	defer srvBad.Close()

	bTrue := true
	st := domain.PanelState{
		ProxyMode: "rule",
		Subscriptions: []domain.SubProfile{
			{ID: "sub-flaky", Name: "Flaky", URL: srvBad.URL, Enabled: &bTrue, SuccessPulls: 0, FailedPulls: 10},
			{ID: "sub-healthy", Name: "Healthy", URL: srvGood.URL, Enabled: &bTrue, SuccessPulls: 10, FailedPulls: 0},
		},
	}
	if err := app.SaveState(st); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}

	updated, failedMsgs, err := app.UpdateAllSubscriptions()
	if err != nil {
		t.Fatalf("unexpected error on partial UpdateAllSubscriptions success: %v", err)
	}
	if updated != 1 || len(failedMsgs) != 1 {
		t.Fatalf("expected 1 node imported and 1 failed message, got nodes=%d errs=%v", updated, failedMsgs)
	}
	if len(muOrder) != 2 || muOrder[0] != "good" || muOrder[1] != "bad" {
		t.Fatalf("expected healthy subscription polled before flaky one, got order %v", muOrder)
	}

	after := app.LoadState()
	subByID := map[string]domain.SubProfile{}
	for _, s := range after.Subscriptions {
		subByID[s.ID] = s
	}
	if subByID["sub-healthy"].SuccessPulls != 11 || subByID["sub-healthy"].LastError != "" {
		t.Fatalf("expected sub-healthy SuccessPulls=11 & cleared error, got %+v", subByID["sub-healthy"])
	}
	if subByID["sub-bad"].FailedPulls == 0 && subByID["sub-flaky"].FailedPulls != 11 {
		t.Fatalf("expected sub-flaky FailedPulls=11, got %+v", subByID["sub-flaky"])
	}
	if subByID["sub-flaky"].LastError == "" {
		t.Fatalf("expected sub-flaky LastError populated after HTTP 502")
	}
}

func TestProtocolTierRankingAndPingTieBreak(t *testing.T) {
	setupIsolatedTestEnv(t)

	vlessReality := domain.NodeProfile{
		Protocol: "vless",
		Outbound: map[string]interface{}{
			"settings": map[string]interface{}{
				"vnext": []interface{}{
					map[string]interface{}{
						"users": []interface{}{
							map[string]interface{}{"flow": "xtls-rprx-vision"},
						},
					},
				},
			},
			"streamSettings": map[string]interface{}{"security": "reality"},
		},
	}
	vlessWS := domain.NodeProfile{Protocol: "vless"}
	trojan := domain.NodeProfile{Protocol: "trojan"}
	hy2 := domain.NodeProfile{Protocol: "hysteria2"}
	vmess := domain.NodeProfile{Protocol: "vmess"}
	wg := domain.NodeProfile{Protocol: "wireguard"}

	if got := domain.ProtocolTierForNode(vlessReality); got != 0 {
		t.Errorf("expected VLESS+Reality/Vision tier 0, got %d", got)
	}
	if got := domain.ProtocolTierForNode(vlessWS); got != 1 {
		t.Errorf("expected VLESS tier 1, got %d", got)
	}
	if got := domain.ProtocolTierForNode(trojan); got != 1 {
		t.Errorf("expected Trojan tier 1, got %d", got)
	}
	if got := domain.ProtocolTierForNode(hy2); got != 2 {
		t.Errorf("expected Hysteria2 tier 2, got %d", got)
	}
	if got := domain.ProtocolTierForNode(vmess); got != 3 {
		t.Errorf("expected VMess tier 3, got %d", got)
	}
	if got := domain.ProtocolTierForNode(wg); got != 5 {
		t.Errorf("expected WireGuard tier 5, got %d", got)
	}

	// Verify PingNodes picks a reachable node and populates LatencyMs
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	st := domain.PanelState{
		ProxyMode: "rule",
		Nodes: []domain.NodeProfile{
			{ID: "n-vmess", Name: "VMess-Node", Protocol: "vmess", Address: host, Port: port},
			{ID: "n-vless", Name: "VLESS-Node", Protocol: "vless", Address: host, Port: port},
		},
	}
	_ = app.SaveState(st)
	app.PingNodes("", true)

	after := app.LoadState()
	for _, n := range after.Nodes {
		if n.LatencyMs < 1 {
			t.Fatalf("expected positive ping latency for %s, got %d (%s)", n.Name, n.LatencyMs, n.LastError)
		}
	}
	if after.ActiveNode != "n-vless" && after.ActiveNode != "n-vmess" {
		t.Fatalf("expected PingNodes to select an active reachable node, got %q", after.ActiveNode)
	}
}

func TestUsageStorePersistenceCapsAndAPI(t *testing.T) {
	setupIsolatedTestEnv(t)

	store := app.NewUsageStore(app.UsageFile)
	// Seed >90 daily records & >100 sessions by direct calls to test trimming
	for i := 0; i < 95; i++ {
		store.RecordSessionStart(fmt.Sprintf("Node-%d", i), "rule", "tproxy")
		store.UpdateActiveUsage(1024*uint64(i+1), 512*uint64(i+1))
		store.CloseActiveSession(2048*uint64(i+1), 1024*uint64(i+1))
	}

	// Verify singleton reloads seeded data and enforces <=100 sessions & <=90 days
	app.GetUsageStore().SetPath(app.UsageFile)
	sum := app.GetUsageStore().GetSummary()
	if sum.TodayRx == 0 || sum.TodayTx == 0 || sum.WeekRx < sum.TodayRx || sum.MonthTx < sum.TodayTx {
		t.Fatalf("unexpected usage aggregates: %+v", sum)
	}
	if len(sum.Sessions) != 95 {
		t.Fatalf("expected 95 sessions logged, got %d", len(sum.Sessions))
	}

	for i := 0; i < 15; i++ {
		app.GetUsageStore().RecordSessionStart("Extra", "global", "tun")
		app.GetUsageStore().CloseActiveSession(100, 50)
	}
	if capped := app.GetUsageStore().GetSummary(); len(capped.Sessions) != 100 {
		t.Fatalf("expected sessions capped at 100, got %d", len(capped.Sessions))
	}

	// Verify GET /api/usage and POST /api/usage
	mux := app.BuildWebMux()
	rrGet := httptest.NewRecorder()
	mux.ServeHTTP(rrGet, httptest.NewRequest(http.MethodGet, "/api/usage", nil))
	if rrGet.Code != http.StatusOK {
		t.Fatalf("GET /api/usage failed: %d %s", rrGet.Code, rrGet.Body.String())
	}
	var apiSum domain.UsageSummary
	if err := json.Unmarshal(rrGet.Body.Bytes(), &apiSum); err != nil {
		t.Fatalf("decode GET /api/usage: %v", err)
	}
	if len(apiSum.Sessions) != 100 || apiSum.MonthRx == 0 {
		t.Fatalf("unexpected GET /api/usage summary: %+v", apiSum)
	}

	rrBad := httptest.NewRecorder()
	mux.ServeHTTP(rrBad, httptest.NewRequest(http.MethodPost, "/api/usage", strings.NewReader(`{"action":"bogus"}`)))
	if rrBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bogus usage action, got %d", rrBad.Code)
	}

	rrClr := httptest.NewRecorder()
	mux.ServeHTTP(rrClr, httptest.NewRequest(http.MethodPost, "/api/usage", strings.NewReader(`{"action":"clear"}`)))
	if rrClr.Code != http.StatusOK {
		t.Fatalf("POST /api/usage clear failed: %d %s", rrClr.Code, rrClr.Body.String())
	}
	if cleared := app.GetUsageStore().GetSummary(); len(cleared.Sessions) != 0 || len(cleared.Daily) != 0 || cleared.TodayRx != 0 {
		t.Fatalf("expected zeroed usage summary after clear, got %+v", cleared)
	}

	// Also verify 90-day daily trim explicitly via pre-populated JSON
	var seedData domain.UsageStoreData
	baseDay := time.Now().AddDate(0, 0, -120)
	for d := 0; d < 95; d++ {
		seedData.Daily = append(seedData.Daily, domain.DailyUsage{
			Date:    baseDay.AddDate(0, 0, d).Format("2006-01-02"),
			RxBytes: 1000,
			TxBytes: 500,
		})
	}
	rawSeed, _ := json.Marshal(seedData)
	_ = os.WriteFile(app.UsageFile, rawSeed, 0644)
	app.GetUsageStore().SetPath(app.UsageFile)
	app.GetUsageStore().RecordSessionStart("TrimDay", "rule", "tproxy")
	app.GetUsageStore().CloseActiveSession(200, 100)
	if trimmed := app.GetUsageStore().GetSummary(); len(trimmed.Daily) > 90 {
		t.Fatalf("expected daily records capped at 90 days, got %d", len(trimmed.Daily))
	}
}

func TestPrivateDNSConflictDetectionAndNetShield(t *testing.T) {
	setupIsolatedTestEnv(t)

	strict := sys.ParsePrivateDNSOutput("hostname", "dns.adguard.com")
	if !strict.Available || !strict.Conflict || strict.Specifier != "dns.adguard.com" {
		t.Fatalf("expected strict private DNS conflict, got %+v", strict)
	}
	opportunistic := sys.ParsePrivateDNSOutput("opportunistic", "null")
	if !opportunistic.Available || opportunistic.Conflict {
		t.Fatalf("expected opportunistic private DNS not to conflict, got %+v", opportunistic)
	}
	absent := sys.ParsePrivateDNSOutput("null", "null")
	if absent.Available || absent.Conflict {
		t.Fatalf("expected null private DNS mode to report Available=false, got %+v", absent)
	}

	mux := app.BuildWebMux()
	// Apply NetShield "family"
	rrDNS := httptest.NewRecorder()
	mux.ServeHTTP(rrDNS, httptest.NewRequest(http.MethodPost, "/api/dns", strings.NewReader(`{"netshield_mode":"family"}`)))
	if rrDNS.Code != http.StatusOK {
		t.Fatalf("POST /api/dns netshield family failed: %d %s", rrDNS.Code, rrDNS.Body.String())
	}
	st := app.LoadState()
	if st.DNS.NetShieldMode != "family" || !strings.Contains(st.DNS.RemoteDNS, "family.adguard-dns.com") {
		t.Fatalf("expected NetShield family to configure family.adguard-dns.com DoH, got %+v", st.DNS)
	}

	// Verify static DoH host mapping for family.adguard-dns.com exists in runtime config
	st.Nodes = []domain.NodeProfile{{ID: "n1", Name: "N1", Protocol: "vless", Address: "1.2.3.4", Port: 443, Outbound: map[string]interface{}{"tag": "proxy", "protocol": "vless"}}}
	st.ActiveNode = "n1"
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}
	rtRaw, _ := os.ReadFile(app.RuntimeConfig)
	if !strings.Contains(string(rtRaw), "family.adguard-dns.com") {
		t.Fatalf("expected family.adguard-dns.com static DoH host in runtime config")
	}

	// Verify GET /api/status returns private_dns object
	rrStatus := httptest.NewRecorder()
	mux.ServeHTTP(rrStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rrStatus.Code != http.StatusOK {
		t.Fatalf("GET /api/status failed: %d", rrStatus.Code)
	}
	var statusResp map[string]interface{}
	_ = json.Unmarshal(rrStatus.Body.Bytes(), &statusResp)
	if _, ok := statusResp["private_dns"]; !ok {
		t.Fatalf("expected GET /api/status to include private_dns")
	}
}

func TestBypassIPsRoutingAndFavoritesPersistence(t *testing.T) {
	setupIsolatedTestEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("vless://11111111-1111-1111-1111-111111111111@fav.example.com:443?type=tcp#Fav-Node\n"))
	}))
	defer srv.Close()

	mux := app.BuildWebMux()
	// Add subscription and node
	addSubBody, _ := json.Marshal(map[string]interface{}{"action": "add", "name": "FavSub", "url": srv.URL, "fetch_now": true})
	rrSub := httptest.NewRecorder()
	mux.ServeHTTP(rrSub, httptest.NewRequest(http.MethodPost, "/api/sub", bytes.NewReader(addSubBody)))
	if rrSub.Code != http.StatusOK {
		t.Fatalf("add sub failed: %d %s", rrSub.Code, rrSub.Body.String())
	}

	st := app.LoadState()
	if len(st.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(st.Nodes))
	}
	nodeID := st.Nodes[0].ID

	// Toggle favorite on
	rrFav := httptest.NewRecorder()
	favBody, _ := json.Marshal(map[string]string{"action": "toggle_favorite", "id": nodeID})
	mux.ServeHTTP(rrFav, httptest.NewRequest(http.MethodPost, "/api/nodes", bytes.NewReader(favBody)))
	if rrFav.Code != http.StatusOK {
		t.Fatalf("toggle_favorite failed: %d %s", rrFav.Code, rrFav.Body.String())
	}
	stFav := app.LoadState()
	if !stFav.Nodes[0].Favorite || len(stFav.FavoriteKeys) != 1 || stFav.FavoriteKeys[0] != "fav.example.com:443" {
		t.Fatalf("expected Favorite persisted in node and FavoriteKeys, got node=%+v keys=%v", stFav.Nodes[0], stFav.FavoriteKeys)
	}

	// Refresh subscription -> favorite must survive across sub reload!
	rrFetch := httptest.NewRecorder()
	fetchBody, _ := json.Marshal(map[string]string{"action": "fetch", "id": stFav.Subscriptions[0].ID})
	mux.ServeHTTP(rrFetch, httptest.NewRequest(http.MethodPost, "/api/sub", bytes.NewReader(fetchBody)))
	if rrFetch.Code != http.StatusOK {
		t.Fatalf("refetch failed: %d", rrFetch.Code)
	}
	if stAfter := app.LoadState(); !stAfter.Nodes[0].Favorite {
		t.Fatalf("expected Favorite preserved after subscription refresh, got %+v", stAfter.Nodes[0])
	}

	// Set BypassIPs via POST /api/geo and verify presence in rule & global runtime configs
	rrGeo := httptest.NewRecorder()
	mux.ServeHTTP(rrGeo, httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(`{"bypass_ips":["10.99.0.0/16","10.99.0.0/16","192.168.50.10"]}`)))
	if rrGeo.Code != http.StatusOK {
		t.Fatalf("POST /api/geo bypass_ips failed: %d %s", rrGeo.Code, rrGeo.Body.String())
	}
	stBypass := app.LoadState()
	if len(stBypass.BypassIPs) != 2 || stBypass.BypassIPs[0] != "10.99.0.0/16" {
		t.Fatalf("expected deduped BypassIPs, got %v", stBypass.BypassIPs)
	}

	for _, mode := range []string{"rule", "global"} {
		stBypass.ProxyMode = mode
		_ = app.SaveState(stBypass)
		if err := app.PrepareRuntimeConfig(true); err != nil {
			t.Fatalf("PrepareRuntimeConfig(%s) failed: %v", mode, err)
		}
		rtRaw, _ := os.ReadFile(app.RuntimeConfig)
		if !strings.Contains(string(rtRaw), "10.99.0.0/16") || !strings.Contains(string(rtRaw), "192.168.50.10") {
			t.Fatalf("expected BypassIPs embedded in %s mode runtime config", mode)
		}
	}
}

func TestProbeConfigHelpersAndV120WebUIMarkers(t *testing.T) {
	setupIsolatedTestEnv(t)

	fullNode := domain.NodeProfile{
		ID:       "full-1",
		Name:     "FullNode",
		Protocol: "vless",
		Address:  "full.example.com",
		Port:     443,
		FullConfig: map[string]interface{}{
			"outbounds": []interface{}{
				map[string]interface{}{"tag": "custom-out", "protocol": "vless"},
				map[string]interface{}{"tag": "direct", "protocol": "freedom"},
			},
			"routing": map[string]interface{}{
				"rules": []interface{}{
					map[string]interface{}{"type": "field", "domain": []string{"example.org"}, "outboundTag": "direct"},
				},
			},
		},
	}
	singleBytes, err := xray.BuildSingleNodeProbeConfig(fullNode, 19111, false)
	if err != nil {
		t.Fatalf("BuildSingleNodeProbeConfig failed: %v", err)
	}
	var singleCfg map[string]interface{}
	if err := json.Unmarshal(singleBytes, &singleCfg); err != nil {
		t.Fatalf("unmarshal single probe config: %v", err)
	}
	if singleCfg["dns"] == nil {
		t.Fatalf("expected BuildSingleNodeProbeConfig to guarantee dns block for FullConfig")
	}
	firstRule := singleCfg["routing"].(map[string]interface{})["rules"].([]interface{})[0].(map[string]interface{})
	if firstRule["outboundTag"] != "custom-out" {
		t.Fatalf("expected probe-socks-in priority rule first pointing to custom-out, got %+v", firstRule)
	}

	batchNodes := []domain.NodeProfile{
		{ID: "n1", Name: "N1", Protocol: "vless", Address: "1.1.1.1", Port: 443, Outbound: map[string]interface{}{"protocol": "vless"}},
		{ID: "n2", Name: "N2", Protocol: "trojan", Address: "2.2.2.2", Port: 443, Outbound: map[string]interface{}{"protocol": "trojan"}},
	}
	batchBytes, err := xray.BuildBatchProbeConfig(batchNodes, map[string]int{"n1": 19201, "n2": 19202}, false)
	if err != nil {
		t.Fatalf("BuildBatchProbeConfig failed: %v", err)
	}
	var batchCfg map[string]interface{}
	_ = json.Unmarshal(batchBytes, &batchCfg)
	if len(batchCfg["inbounds"].([]interface{})) != 2 || len(batchCfg["outbounds"].([]interface{})) != 3 {
		t.Fatalf("expected 2 inbounds and 3 outbounds (direct+2 nodes) in batch config, got in=%d out=%d",
			len(batchCfg["inbounds"].([]interface{})), len(batchCfg["outbounds"].([]interface{})))
	}

	// Verify WebUI markers and untouched Home layout
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`class="home home-mobile"`,
		`id="usageSummaryCards"`,
		`id="usageChartBars"`,
		`id="usageSessionList"`,
		`id="privateDnsWarn"`,
		`id="netshieldSeg"`,
		`id="bypassIpsInput"`,
		`id="qrModal"`,
		`id="qrSvgWrap"`,
		`id="btnShowEditQr"`,
	})
	assertContainsAll(t, "web.DashboardCSS", web.DashboardCSS, []string{
		`.country-grid`,
		`.country-card`,
		`.fastest-prompt-banner`,
		`.node-fav-btn`,
		`.qr-svg-wrap`,
		`.sub-rel-badge`,
		`.usage-chart-bars`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`Fastest 10`,
		`function selectCountryGroup(`,
		`function toggleFavoriteNode(`,
		`function generateQrSvg(`,
		`function openNodeQrModal(`,
		`function openEditNodeQrModal(`,
		`function loadUsage(`,
		`function clearUsageHistory(`,
		`function applyNetShield(`,
		`function saveBypassIPs(`,
		`v1.2.0`,
	})
}
