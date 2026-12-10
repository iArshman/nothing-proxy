package tests

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nothing-proxy/internal/app"
	"nothing-proxy/internal/domain"
	"nothing-proxy/internal/protocol"
	"nothing-proxy/internal/sys"
	"nothing-proxy/internal/xray"
)

func TestZeroServerStartGuard(t *testing.T) {
	setupIsolatedTestEnv(t)
	_ = app.SaveState(domain.PanelState{
		ProxyMode: "rule",
		Nodes:     []domain.NodeProfile{},
	})

	if err := app.StartProxyEngine(); err == nil {
		t.Fatal("expected StartProxyEngine to fail when 0 servers are configured in rule mode")
	}

	mux := app.BuildWebMux()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/control", bytes.NewBufferString(`{"action":"start"}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 starting proxy with 0 servers, got %d (%s)", rr.Code, rr.Body.String())
	}
}

func TestIncyCrypt1RoundTripAndHappRouting(t *testing.T) {
	if !protocol.IsEncryptedSubLink("happ://crypt5/abc") {
		t.Fatal("expected IsEncryptedSubLink true for happ://crypt5/")
	}
	if !protocol.IsEncryptedSubLink("incy://crypt1/abc") {
		t.Fatal("expected IsEncryptedSubLink true for incy://crypt1/")
	}
	if protocol.IsEncryptedSubLink("https://example.com/sub") {
		t.Fatal("expected IsEncryptedSubLink false for plain https URL")
	}

	// Build a valid incy://crypt1/ payload using the known AES-256-GCM key.
	key, err := hex.DecodeString("f6d40ea0c8a8899d7c682d09ba0d4165dfe2b3dd45e6bb3e25cb233cf00c2462")
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte("0123456789ab")
	wantURL := "https://sub.example.org/feed/token123"
	sealed := gcm.Seal(nil, nonce, []byte(`{"url":"`+wantURL+`"}`), nil)
	raw := append(append([]byte{}, nonce...), sealed...)
	link := "incy://crypt1/" + base64.RawURLEncoding.EncodeToString(raw)

	got, err := protocol.DecryptSubLink(link)
	if err != nil {
		t.Fatalf("DecryptSubLink(incy://crypt1) failed: %v", err)
	}
	if got != wantURL {
		t.Fatalf("expected %q, got %q", wantURL, got)
	}

	// Test happ://routing/add/<base64>
	routingJSON := `{
		"Name": "Smart Split",
		"GlobalProxy": "false",
		"RemoteDnsIp": "1.1.1.1",
		"DomesticDnsIp": "223.5.5.5",
		"DirectSites": ["domain:local.test"],
		"ProxySites": ["domain:blocked.example"],
		"BlockSites": ["geosite:category-ads-all"],
		"DomainStrategy": "IPIfNonMatch"
	}`
	rLink := "happ://routing/add/" + base64.RawURLEncoding.EncodeToString([]byte(routingJSON))
	if !protocol.IsHappRoutingLink(rLink) {
		t.Fatal("expected IsHappRoutingLink true")
	}
	prof, err := protocol.ParseHappRoutingLink(rLink)
	if err != nil {
		t.Fatalf("ParseHappRoutingLink failed: %v", err)
	}
	st := domain.PanelState{ProxyMode: "global"}
	protocol.ApplyHappRoutingToState(&st, prof)
	if st.ProxyMode != "rule" {
		t.Fatalf("expected ProxyMode=rule, got %q", st.ProxyMode)
	}
	if st.DNS.RemoteDNS != "tcp://1.1.1.1" || st.DNS.DirectDNS != "223.5.5.5" {
		t.Fatalf("unexpected DNS after routing import: %+v", st.DNS)
	}
	if len(st.Geo.DirectDomains) != 1 || st.Geo.DirectDomains[0] != "domain:local.test" {
		t.Fatalf("unexpected DirectDomains: %v", st.Geo.DirectDomains)
	}
	if len(st.Geo.ProxyDomains) != 1 || st.Geo.ProxyDomains[0] != "domain:blocked.example" {
		t.Fatalf("unexpected ProxyDomains: %v", st.Geo.ProxyDomains)
	}
}

func TestBuildRuntimeConfigForceProxyAndFullJSON(t *testing.T) {
	baseCfg := []byte(`{
		"log": {"loglevel": "warning"},
		"inbounds": [],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}],
		"routing": {"rules": []}
	}`)

	fullCfg := map[string]interface{}{
		"dns": map[string]interface{}{
			"servers": []interface{}{"1.1.1.1"},
		},
		"outbounds": []interface{}{
			map[string]interface{}{
				"tag":      "provider-edge",
				"protocol": "vless",
				"settings": map[string]interface{}{
					"vnext": []interface{}{
						map[string]interface{}{
							"address": "edge.example.com",
							"port":    443,
							"users":   []interface{}{map[string]interface{}{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}},
						},
					},
				},
				"streamSettings": map[string]interface{}{"network": "tcp", "security": "tls"},
			},
			map[string]interface{}{
				"tag":      "direct",
				"protocol": "freedom",
			},
		},
		"routing": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{
					"type":        "field",
					"domain":      []interface{}{"geosite:private"},
					"outboundTag": "direct",
				},
			},
		},
	}

	st := domain.PanelState{
		ProxyMode:      "rule",
		ActiveNode:     "node-full",
		ForceProxyUIDs: []int{10123},
		Nodes: []domain.NodeProfile{
			{
				ID:         "node-full",
				Name:       "Provider Full JSON",
				Protocol:   "vless",
				Address:    "edge.example.com",
				Port:       443,
				FullConfig: fullCfg,
			},
		},
	}

	outBytes, err := xray.BuildRuntimeConfig(baseCfg, st, true)
	if err != nil {
		t.Fatalf("BuildRuntimeConfig failed: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(outBytes, &parsed); err != nil {
		t.Fatalf("unmarshal runtime config failed: %v", err)
	}

	// Verify force-proxy-in inbound on port 12346 exists.
	inbounds, _ := parsed["inbounds"].([]interface{})
	foundForceIn := false
	for _, raw := range inbounds {
		m, _ := raw.(map[string]interface{})
		if m["tag"] == "force-proxy-in" && int(m["port"].(float64)) == domain.ForceProxyPort {
			foundForceIn = true
		}
	}
	if !foundForceIn {
		t.Fatalf("expected force-proxy-in inbound on port %d", domain.ForceProxyPort)
	}

	// Verify provider-edge outbound received BypassMark sockopt.
	outbounds, _ := parsed["outbounds"].([]interface{})
	foundEdgeMark := false
	for _, raw := range outbounds {
		m, _ := raw.(map[string]interface{})
		if m["tag"] == "provider-edge" {
			ss, _ := m["streamSettings"].(map[string]interface{})
			so, _ := ss["sockopt"].(map[string]interface{})
			if so != nil && int(so["mark"].(float64)) == domain.BypassMark {
				foundEdgeMark = true
			}
		}
	}
	if !foundEdgeMark {
		t.Fatalf("expected provider-edge outbound to carry sockopt.mark=%d", domain.BypassMark)
	}

	// Verify first routing rule routes force-proxy-in to provider-edge.
	routing, _ := parsed["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	if len(rules) == 0 {
		t.Fatal("expected routing rules")
	}
	firstRule, _ := rules[0].(map[string]interface{})
	if firstRule["outboundTag"] != "provider-edge" {
		t.Fatalf("expected first force-proxy rule outboundTag=provider-edge, got %v", firstRule["outboundTag"])
	}
}

func TestHevTunConfigYAMLAndMultiUserPmParsing(t *testing.T) {
	yaml := app.BuildHevTunConfigYAML(domain.PanelState{
		TunMTU:         8500,
		LocalSocksPort: 10808,
		IPv6Mode:       "proxy",
		LocalProxyAuth: true,
		LocalProxyUser: "alice",
		LocalProxyPass: "secret",
	})
	for _, want := range []string{
		"name: tun0",
		"mtu: 8500",
		"ipv4: 198.18.0.1",
		"ipv6: 'fc00::1'",
		"port: 10808",
		`username: "alice"`,
		`password: "secret"`,
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("BuildHevTunConfigYAML missing %q in:\n%s", want, yaml)
		}
	}

	pmRaw := "package:com.whatsapp uid:10245,1010245\npackage:org.telegram.messenger uid:10300\n"
	apps := sys.ParsePmPackagesOutput(pmRaw)
	if len(apps) != 3 {
		t.Fatalf("expected 3 multi-user apps, got %d: %+v", len(apps), apps)
	}
	foundWork := false
	for _, a := range apps {
		if a.Package == "com.whatsapp" && a.UID == 1010245 && a.UserID == 10 {
			foundWork = true
		}
	}
	if !foundWork {
		t.Fatalf("expected Work Profile WhatsApp uid=1010245 user_id=10 in %+v", apps)
	}
}

func TestDiagnosticsSSEAndAppsProEndpoints(t *testing.T) {
	setupIsolatedTestEnv(t)
	mux := app.BuildWebMux()

	// 1. Diagnostics endpoint
	rrDiag := httptest.NewRecorder()
	mux.ServeHTTP(rrDiag, httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil))
	if rrDiag.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics expected 200, got %d", rrDiag.Code)
	}
	var rep domain.DiagnosticsReport
	if err := json.Unmarshal(rrDiag.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode diagnostics report failed: %v", err)
	}
	if len(rep.Checks) == 0 {
		t.Fatal("expected diagnostic checks to be populated")
	}

	// 2. Apps Pro POST/GET (force_proxy_uids + app_leak_guard)
	rrApps := httptest.NewRecorder()
	mux.ServeHTTP(rrApps, httptest.NewRequest(http.MethodPost, "/api/apps", bytes.NewBufferString(`{
		"app_filter_mode":"bypass",
		"selected_uids":[10200],
		"force_proxy_uids":[10300,1010300],
		"app_leak_guard":true
	}`)))
	if rrApps.Code != http.StatusOK {
		t.Fatalf("POST /api/apps expected 200, got %d (%s)", rrApps.Code, rrApps.Body.String())
	}
	st := app.LoadState()
	if st.AppLeakGuard == nil || !*st.AppLeakGuard || len(st.ForceProxyUIDs) != 2 {
		t.Fatalf("expected AppLeakGuard=true and 2 ForceProxyUIDs, got %+v", st)
	}

	// 3. SSE /api/events emits Content-Type: text/event-stream and initial status snapshot
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	reqSSE := httptest.NewRequest(http.MethodGet, "/api/events", nil).WithContext(ctx)
	rrSSE := httptest.NewRecorder()
	mux.ServeHTTP(rrSSE, reqSSE)
	if ct := rrSSE.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream header, got %q", ct)
	}
	if !strings.Contains(rrSSE.Body.String(), "event: status") {
		t.Fatalf("expected initial SSE status event, got: %s", rrSSE.Body.String())
	}
}
