package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"nothing-proxy/internal/domain"
	"nothing-proxy/internal/protocol"
	"nothing-proxy/internal/sys"
	"nothing-proxy/web"
)

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeStaticAsset(w http.ResponseWriter, contentType, body string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(body))
}

func findSubscriptionIndex(subs []SubProfile, id string) int {
	for i := range subs {
		if subs[i].ID == id {
			return i
		}
	}
	return -1
}

func findNodeIndex(nodes []NodeProfile, id string) int {
	for i := range nodes {
		if nodes[i].ID == id {
			return i
		}
	}
	return -1
}

func removeSubNodesAndUpdateActive(st *PanelState, subID string, isPrimary bool) (activeDeleted bool) {
	var kept []NodeProfile
	for _, n := range st.Nodes {
		belongs := (n.SubID == subID) || (n.Group == "sub" && n.SubID == "" && isPrimary)
		if belongs {
			if n.ID == st.ActiveNode {
				activeDeleted = true
			}
			continue
		}
		kept = append(kept, n)
	}
	st.Nodes = kept
	if len(st.Subscriptions) == 0 {
		st.SubURL = ""
		st.SubInsecure = false
		st.AutoUpdateHours = 0
		st.LastSubUpdate = ""
	}
	if activeDeleted {
		st.ActiveNode = ""
		if len(st.Nodes) > 0 {
			st.ActiveNode = st.Nodes[0].ID
		}
	}
	return activeDeleted
}

// BuildWebMux constructs the HTTP router for the Web UI static assets and REST API endpoints.
func BuildWebMux() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeStaticAsset(w, "text/html; charset=utf-8", web.DashboardHTML)
	})
	mux.HandleFunc("/static/styles.css", func(w http.ResponseWriter, r *http.Request) {
		writeStaticAsset(w, "text/css; charset=utf-8", web.DashboardCSS)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		writeStaticAsset(w, "application/javascript; charset=utf-8", web.DashboardJS)
	})

	mux.HandleFunc("/api/status", handleStatus)
	mux.HandleFunc("/api/traffic", handleTraffic)
	mux.HandleFunc("/api/control", handleControl)
	mux.HandleFunc("/api/mode", handleMode)
	mux.HandleFunc("/api/localhost_proxy", handleLocalhostProxy)
	mux.HandleFunc("/api/vless_insecure", handleVlessInsecure)
	mux.HandleFunc("/api/preferences", handlePreferences)
	mux.HandleFunc("/api/fix_gms", handleFixGMS)
	mux.HandleFunc("/api/xray/update", handleXrayUpdate)
	mux.HandleFunc("/api/backup", handleBackup)
	mux.HandleFunc("/api/restore", handleRestore)
	mux.HandleFunc("/api/connectivity", handleConnectivity)
	mux.HandleFunc("/api/dns", handleDNS)
	mux.HandleFunc("/api/geo", handleGeo)
	mux.HandleFunc("/api/geo/update", handleGeoUpdate)
	mux.HandleFunc("/api/geo/import_clash", handleGeoImportClash)
	mux.HandleFunc("/api/sub", handleSubscriptions)
	mux.HandleFunc("/api/ping", handlePing)
	mux.HandleFunc("/api/speedtest", handleSpeedTest)
	mux.HandleFunc("/api/nodes", handleNodes)
	mux.HandleFunc("/api/apps", handleApps)
	mux.HandleFunc("/api/clients", handleClients)
	mux.HandleFunc("/api/config", handleConfig)
	mux.HandleFunc("/api/config/reset", handleConfigReset)
	mux.HandleFunc("/api/logs", handleLogs)
	mux.HandleFunc("/api/events", handleEvents)
	mux.HandleFunc("/api/diagnostics", handleDiagnostics)
	mux.HandleFunc("/api/usage", handleUsage)

	return mux
}

func buildStatusPayload() map[string]interface{} {
	active, tproxy := IsEngineActive()
	st := LoadState()
	curStack := GetActiveStack()
	netMode := "REDIRECT (nat)"
	if curStack == "tun" {
		netMode = "TUN (" + domain.TunIface + ")"
	} else if curStack == "tproxy" || (curStack == "" && tproxy) {
		netMode = "TPROXY (mangle)"
	}

	daemonPID := os.Getpid()
	currentXrayPID := GetXrayPID()
	batPct, batStatus := sys.GetBatteryStatus()
	modCPU := sys.GetProcessCPU(daemonPID)
	modRAMBytes, modRAMStr := sys.GetProcessRAM(daemonPID)
	traffic := TrafficMonitor.GetLiveTrafficStats(ProcNetDevPath, ProcNetRoutePath)

	var xrayCPU float64
	var xrayRAMBytes int64
	xrayRAMStr := "0 B"
	if currentXrayPID > 0 {
		xrayCPU = sys.GetProcessCPU(currentXrayPID)
		xrayRAMBytes, xrayRAMStr = sys.GetProcessRAM(currentXrayPID)
	}

	return map[string]interface{}{
		"running":               active,
		"uptime_sec":            GetConnectedUptimeSec(),
		"probe_state":           GetProbeState(),
		"daemon_pid":            daemonPID,
		"net_mode":              netMode,
		"proxy_stack":           st.EffectiveProxyStack(),
		"active_stack":          curStack,
		"tun_mtu":               st.EffectiveTunMTU(),
		"tun_available":         IsHevTunAvailable(),
		"has_active_server":     HasValidActiveNode(st),
		"proxy_mode":            st.ProxyMode,
		"active_node":           st.ActiveNode,
		"sub_url":               st.SubURL,
		"sub_insecure":          st.SubInsecure,
		"auto_update_hours":     st.AutoUpdateHours,
		"last_sub_update":       st.LastSubUpdate,
		"subscriptions":         st.Subscriptions,
		"app_filter_mode":       st.AppFilterMode,
		"selected_uids":         st.SelectedUIDs,
		"force_proxy_uids":      st.ForceProxyUIDs,
		"app_leak_guard":        st.IsAppLeakGuard(),
		"auto_ping_enabled":     st.IsAutoPingEnabled(),
		"auto_ping_minutes":     st.EffectiveAutoPingMinutes(),
		"localhost_proxy":       st.LocalhostProxy,
		"allow_insecure_vless":  st.AllowInsecureVless,
		"vless_insecure_needed": protocol.ActiveNodeNeedsVlessSecurityBypass(st),
		"auto_start":            st.IsAutoStart(),
		"ipv6_mode":             st.EffectiveIPv6Mode(),
		"block_quic":            st.IsBlockQUIC(),
		"oneplus_fix":           st.OnePlusFix,
		"kill_switch":           st.KillSwitch,
		"network_reapply":       st.IsNetworkReapply(),
		"fragment_enabled":      st.FragmentEnabled,
		"fragment_packets":      st.EffectiveFragmentPackets(),
		"fragment_length":       st.EffectiveFragmentLength(),
		"fragment_interval":     st.EffectiveFragmentInterval(),
		"mux_enabled":           st.MuxEnabled,
		"mux_concurrency":       st.EffectiveMuxConcurrency(),
		"mux_xudp_concurrency":  st.EffectiveMuxXudpConcurrency(),
		"mux_quic_policy":       st.EffectiveMuxQuicPolicy(),
		"local_socks_port":      st.EffectiveLocalSocksPort(),
		"local_http_port":       st.EffectiveLocalHttpPort(),
		"local_proxy_lan":       st.LocalProxyLan,
		"local_proxy_auth":      st.LocalProxyAuth,
		"local_proxy_user":      st.EffectiveLocalProxyUser(),
		"local_proxy_pass":      st.LocalProxyPass,
		"delay_test_url":        st.EffectiveDelayTestURL(),
		"speed_test_url":        st.EffectiveSpeedTestURL(),
		"ping_concurrency":      st.EffectivePingConcurrency(),
		"sub_send_hwid":         st.IsSubSendHWID(),
		"dns":                   st.DNS,
		"geo":                   st.Geo,
		"module_version":        GetModuleVersion(),
		"xray_version":          GetXrayVersion(),
		"nodes":                 st.Nodes,
		"battery_pct":           batPct,
		"battery_status":        batStatus,
		"module_pid":            daemonPID,
		"module_cpu":            modCPU,
		"module_ram":            modRAMBytes,
		"module_ram_str":        modRAMStr,
		"xray_pid":              currentXrayPID,
		"xray_cpu":              xrayCPU,
		"xray_ram":              xrayRAMBytes,
		"xray_ram_str":          xrayRAMStr,
		"traffic":               traffic,
		"favorite_keys":         st.FavoriteKeys,
		"bypass_ips":            st.BypassIPs,
		"private_dns":           sys.GetAndroidPrivateDNS(),
	}
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, buildStatusPayload())
}

func handleTraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var req struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Action == "reset" {
			TrafficMonitor.ResetTrafficStats(ProcNetDevPath, ProcNetRoutePath)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"traffic": TrafficMonitor.GetLiveTrafficStats(ProcNetDevPath, ProcNetRoutePath),
	})
}

func handleControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	var err error
	switch req.Action {
	case "start":
		err = StartProxyEngine()
	case "stop":
		StopProxyEngine()
	case "restart":
		err = RestartProxyEngine()
	default:
		err = fmt.Errorf("unknown action")
	}
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ProxyMode string `json:"proxy_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	st := LoadState()
	st.ProxyMode = req.ProxyMode
	_ = SaveState(st)
	log.Printf("[nothing-proxy] routing mode set to %s", req.ProxyMode)

	active, _ := IsEngineActive()
	if err := RestartEngineIfActive(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "ok",
		"mode":      req.ProxyMode,
		"restarted": active,
	})
}

func handleLocalhostProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		LocalhostProxy bool `json:"localhost_proxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	st := LoadState()
	st.LocalhostProxy = req.LocalhostProxy
	_ = SaveState(st)
	log.Printf("[nothing-proxy] localhost proxy set to %v", req.LocalhostProxy)
	_ = RestartEngineIfActive()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleVlessInsecure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AllowInsecureVless bool `json:"allow_insecure_vless"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	st := LoadState()
	st.AllowInsecureVless = req.AllowInsecureVless
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("[nothing-proxy] VLESS without TLS/encryption bypass set to %v", req.AllowInsecureVless)

	active, _ := IsEngineActive()
	if active {
		_ = RestartProxyEngine()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":               "ok",
		"allow_insecure_vless": st.AllowInsecureVless,
		"restarted":            active,
	})
}

func handlePreferences(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AutoStart          *bool   `json:"auto_start,omitempty"`
		BlockQUIC          *bool   `json:"block_quic,omitempty"`
		OnePlusFix         *bool   `json:"oneplus_fix,omitempty"`
		KillSwitch         *bool   `json:"kill_switch,omitempty"`
		LocalhostProxy     *bool   `json:"localhost_proxy,omitempty"`
		AllowInsecureVless *bool   `json:"allow_insecure_vless,omitempty"`
		IPv6Mode           string  `json:"ipv6_mode,omitempty"`
		NetworkReapply     *bool   `json:"network_reapply,omitempty"`
		FragmentEnabled    *bool   `json:"fragment_enabled,omitempty"`
		FragmentPackets    *string `json:"fragment_packets,omitempty"`
		FragmentLength     *string `json:"fragment_length,omitempty"`
		FragmentInterval   *string `json:"fragment_interval,omitempty"`
		MuxEnabled         *bool   `json:"mux_enabled,omitempty"`
		MuxConcurrency     *int    `json:"mux_concurrency,omitempty"`
		MuxXudpConcurrency *int    `json:"mux_xudp_concurrency,omitempty"`
		MuxQuicPolicy      *string `json:"mux_quic_policy,omitempty"`
		LocalSocksPort     *int    `json:"local_socks_port,omitempty"`
		LocalHttpPort      *int    `json:"local_http_port,omitempty"`
		LocalProxyLan      *bool   `json:"local_proxy_lan,omitempty"`
		LocalProxyAuth     *bool   `json:"local_proxy_auth,omitempty"`
		LocalProxyUser     *string `json:"local_proxy_user,omitempty"`
		LocalProxyPass     *string `json:"local_proxy_pass,omitempty"`
		DelayTestURL       *string `json:"delay_test_url,omitempty"`
		SpeedTestURL       *string `json:"speed_test_url,omitempty"`
		PingConcurrency    *int    `json:"ping_concurrency,omitempty"`
		SubSendHWID        *bool   `json:"sub_send_hwid,omitempty"`
		ProxyStack         string  `json:"proxy_stack,omitempty"`
		TunMTU             *int    `json:"tun_mtu,omitempty"`
		AutoPingEnabled    *bool     `json:"auto_ping_enabled,omitempty"`
		AutoPingMinutes    *int      `json:"auto_ping_minutes,omitempty"`
		AppLeakGuard       *bool     `json:"app_leak_guard,omitempty"`
		BypassIPs          *[]string `json:"bypass_ips,omitempty"`
		FavoriteKeys       *[]string `json:"favorite_keys,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if m := strings.TrimSpace(req.IPv6Mode); m != "" && !domain.IsValidIPv6Mode(m) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipv6_mode %q (expected disable, bypass, or proxy)", m))
		return
	}
	if ps := strings.TrimSpace(req.ProxyStack); ps != "" && !domain.IsValidProxyStack(ps) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid proxy_stack %q (expected tproxy or tun)", ps))
		return
	}
	if req.TunMTU != nil && (*req.TunMTU < 1280 || *req.TunMTU > 9000) {
		writeJSONError(w, http.StatusBadRequest, "tun_mtu must be between 1280 and 9000")
		return
	}
	if req.LocalSocksPort != nil && (*req.LocalSocksPort < 1 || *req.LocalSocksPort > 65535) {
		writeJSONError(w, http.StatusBadRequest, "local_socks_port must be between 1 and 65535")
		return
	}
	if req.LocalHttpPort != nil && (*req.LocalHttpPort < 1 || *req.LocalHttpPort > 65535) {
		writeJSONError(w, http.StatusBadRequest, "local_http_port must be between 1 and 65535")
		return
	}

	st := LoadState()
	needRestart := false
	if req.AutoStart != nil {
		v := *req.AutoStart
		st.AutoStart = &v
	}
	if req.BlockQUIC != nil && *req.BlockQUIC != st.IsBlockQUIC() {
		v := *req.BlockQUIC
		st.BlockQUIC = &v
		needRestart = true
	}
	if req.OnePlusFix != nil {
		if *req.OnePlusFix != st.OnePlusFix && *req.OnePlusFix {
			ApplyVendorGMSFix()
		}
		st.OnePlusFix = *req.OnePlusFix
	}
	if req.KillSwitch != nil {
		st.KillSwitch = *req.KillSwitch
	}
	if req.LocalhostProxy != nil && *req.LocalhostProxy != st.LocalhostProxy {
		st.LocalhostProxy = *req.LocalhostProxy
		needRestart = true
	}
	if req.AllowInsecureVless != nil && *req.AllowInsecureVless != st.AllowInsecureVless {
		st.AllowInsecureVless = *req.AllowInsecureVless
		needRestart = true
	}
	if m := strings.TrimSpace(req.IPv6Mode); m != "" {
		norm := domain.NormalizeIPv6Mode(m)
		if norm != st.EffectiveIPv6Mode() {
			st.IPv6Mode = norm
			needRestart = true
		}
	}
	if ps := strings.TrimSpace(req.ProxyStack); ps != "" {
		norm := domain.NormalizeProxyStack(ps)
		if norm != st.EffectiveProxyStack() {
			st.ProxyStack = norm
			needRestart = true
		}
	}
	if req.TunMTU != nil && *req.TunMTU != st.EffectiveTunMTU() {
		st.TunMTU = *req.TunMTU
		if st.EffectiveProxyStack() == "tun" {
			needRestart = true
		}
	}
	if req.AutoPingEnabled != nil {
		v := *req.AutoPingEnabled
		st.AutoPingEnabled = &v
	}
	if req.AutoPingMinutes != nil {
		st.AutoPingMinutes = *req.AutoPingMinutes
	}
	if req.AppLeakGuard != nil && *req.AppLeakGuard != st.IsAppLeakGuard() {
		v := *req.AppLeakGuard
		st.AppLeakGuard = &v
		needRestart = true
	}
	if req.NetworkReapply != nil {
		v := *req.NetworkReapply
		st.NetworkReapply = &v
	}
	if req.FragmentEnabled != nil && *req.FragmentEnabled != st.FragmentEnabled {
		st.FragmentEnabled = *req.FragmentEnabled
		needRestart = true
	}
	if req.FragmentPackets != nil {
		st.FragmentPackets = strings.TrimSpace(*req.FragmentPackets)
		if st.FragmentEnabled {
			needRestart = true
		}
	}
	if req.FragmentLength != nil {
		st.FragmentLength = strings.TrimSpace(*req.FragmentLength)
		if st.FragmentEnabled {
			needRestart = true
		}
	}
	if req.FragmentInterval != nil {
		st.FragmentInterval = strings.TrimSpace(*req.FragmentInterval)
		if st.FragmentEnabled {
			needRestart = true
		}
	}
	if req.MuxEnabled != nil && *req.MuxEnabled != st.MuxEnabled {
		st.MuxEnabled = *req.MuxEnabled
		needRestart = true
	}
	if req.MuxConcurrency != nil {
		st.MuxConcurrency = *req.MuxConcurrency
		if st.MuxEnabled {
			needRestart = true
		}
	}
	if req.MuxXudpConcurrency != nil {
		st.MuxXudpConcurrency = *req.MuxXudpConcurrency
		if st.MuxEnabled {
			needRestart = true
		}
	}
	if req.MuxQuicPolicy != nil {
		st.MuxQuicPolicy = strings.TrimSpace(*req.MuxQuicPolicy)
		if st.MuxEnabled {
			needRestart = true
		}
	}
	if req.LocalSocksPort != nil && *req.LocalSocksPort != st.EffectiveLocalSocksPort() {
		st.LocalSocksPort = *req.LocalSocksPort
		needRestart = true
	}
	if req.LocalHttpPort != nil && *req.LocalHttpPort != st.EffectiveLocalHttpPort() {
		st.LocalHttpPort = *req.LocalHttpPort
		needRestart = true
	}
	if req.LocalProxyLan != nil && *req.LocalProxyLan != st.LocalProxyLan {
		st.LocalProxyLan = *req.LocalProxyLan
		needRestart = true
	}
	if req.LocalProxyAuth != nil && *req.LocalProxyAuth != st.LocalProxyAuth {
		st.LocalProxyAuth = *req.LocalProxyAuth
		needRestart = true
	}
	if req.LocalProxyUser != nil {
		u := strings.TrimSpace(*req.LocalProxyUser)
		if u != "" && u != st.EffectiveLocalProxyUser() {
			st.LocalProxyUser = u
			if st.LocalProxyAuth {
				needRestart = true
			}
		}
	}
	if req.LocalProxyPass != nil && *req.LocalProxyPass != st.LocalProxyPass {
		st.LocalProxyPass = *req.LocalProxyPass
		if st.LocalProxyAuth {
			needRestart = true
		}
	}
	if req.DelayTestURL != nil {
		st.DelayTestURL = strings.TrimSpace(*req.DelayTestURL)
	}
	if req.SpeedTestURL != nil {
		st.SpeedTestURL = strings.TrimSpace(*req.SpeedTestURL)
	}
	if req.PingConcurrency != nil {
		st.PingConcurrency = *req.PingConcurrency
	}
	if req.SubSendHWID != nil {
		v := *req.SubSendHWID
		st.SubSendHWID = &v
	}
	if req.BypassIPs != nil {
		st.BypassIPs = domain.SanitizeStringList(*req.BypassIPs)
		needRestart = true
	}
	if req.FavoriteKeys != nil {
		st.FavoriteKeys = *req.FavoriteKeys
	}

	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.KillSwitch != nil {
		active, _ := IsEngineActive()
		if !st.KillSwitch {
			cleanupKillSwitchIptables()
		} else if !active {
			applyKillSwitchIptables()
		}
	}
	log.Printf("[nothing-proxy] updated preferences (stack=%s mtu=%d auto_start=%v ipv6=%s block_quic=%v oneplus_fix=%v kill_switch=%v frag=%v mux=%v auto_ping=%v/%dm)",
		st.EffectiveProxyStack(), st.EffectiveTunMTU(), st.IsAutoStart(), st.EffectiveIPv6Mode(), st.IsBlockQUIC(), st.OnePlusFix, st.KillSwitch, st.FragmentEnabled, st.MuxEnabled, st.IsAutoPingEnabled(), st.EffectiveAutoPingMinutes())

	restarted := false
	if needRestart {
		active, _ := IsEngineActive()
		if active {
			_ = RestartProxyEngine()
			restarted = true
		}
	}
	go BroadcastStatusSnapshot()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":               "ok",
		"proxy_stack":          st.EffectiveProxyStack(),
		"tun_mtu":              st.EffectiveTunMTU(),
		"tun_available":        IsHevTunAvailable(),
		"auto_ping_enabled":    st.IsAutoPingEnabled(),
		"auto_ping_minutes":    st.EffectiveAutoPingMinutes(),
		"app_leak_guard":       st.IsAppLeakGuard(),
		"auto_start":           st.IsAutoStart(),
		"ipv6_mode":            st.EffectiveIPv6Mode(),
		"block_quic":           st.IsBlockQUIC(),
		"oneplus_fix":          st.OnePlusFix,
		"kill_switch":          st.KillSwitch,
		"network_reapply":      st.IsNetworkReapply(),
		"localhost_proxy":      st.LocalhostProxy,
		"allow_insecure_vless": st.AllowInsecureVless,
		"fragment_enabled":     st.FragmentEnabled,
		"fragment_packets":     st.EffectiveFragmentPackets(),
		"fragment_length":      st.EffectiveFragmentLength(),
		"fragment_interval":    st.EffectiveFragmentInterval(),
		"mux_enabled":          st.MuxEnabled,
		"mux_concurrency":      st.EffectiveMuxConcurrency(),
		"mux_xudp_concurrency": st.EffectiveMuxXudpConcurrency(),
		"mux_quic_policy":      st.EffectiveMuxQuicPolicy(),
		"local_socks_port":     st.EffectiveLocalSocksPort(),
		"local_http_port":      st.EffectiveLocalHttpPort(),
		"local_proxy_lan":      st.LocalProxyLan,
		"local_proxy_auth":     st.LocalProxyAuth,
		"local_proxy_user":     st.EffectiveLocalProxyUser(),
		"local_proxy_pass":     st.LocalProxyPass,
		"delay_test_url":       st.EffectiveDelayTestURL(),
		"speed_test_url":       st.EffectiveSpeedTestURL(),
		"ping_concurrency":     st.EffectivePingConcurrency(),
		"sub_send_hwid":        st.IsSubSendHWID(),
		"restarted":            restarted,
	})
}

func handleFixGMS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	removed, chains := ApplyVendorGMSFix()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"removed": removed,
		"chains":  chains,
	})
}

func handleXrayUpdate(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		res, err := CheckAndUpdateXray(false)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	case http.MethodPost:
		var req struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		apply := strings.ToLower(strings.TrimSpace(req.Action)) != "check"
		res, err := CheckAndUpdateXray(apply)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	default:
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
	}
}

func handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	data, err := CreateBackupBundle()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if dl := r.URL.Query().Get("download"); dl == "1" || dl == "true" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"nothing-proxy-backup-%s.json\"", time.Now().Format("20060102-150405")))
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	}
	_, _ = w.Write(data)
}

func handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}

	var rawData []byte
	var err error
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err = r.ParseMultipartForm(16 << 20); err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid multipart upload: "+err.Error())
			return
		}
		f, _, formErr := r.FormFile("file")
		if formErr != nil {
			writeJSONError(w, http.StatusBadRequest, "Missing backup file field: "+formErr.Error())
			return
		}
		defer f.Close()
		rawData, err = io.ReadAll(io.LimitReader(f, 16<<20))
	} else {
		rawData, err = io.ReadAll(io.LimitReader(r.Body, 16<<20))
	}
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	restoredState, configRestored, err := RestoreBackupBundle(rawData)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	active, _ := IsEngineActive()
	if active {
		_ = RestartProxyEngine()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":          "ok",
		"nodes":           len(restoredState.Nodes),
		"config_restored": configRestored,
		"restarted":       active,
	})
}

func handleConnectivity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, CheckConnectivity())
}

func handleDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"remote_dns":            st.DNS.RemoteDNS,
			"direct_dns":            st.DNS.DirectDNS,
			"query_strategy":        st.DNS.QueryStrategy,
			"direct_query_strategy": st.DNS.DirectQueryStrategy,
			"remote_query_strategy": st.DNS.RemoteQueryStrategy,
			"dns_redirect":          st.DNS.IsDNSRedirect(),
			"netshield_mode":        st.DNS.EffectiveNetShieldMode(),
			"private_dns":           sys.GetAndroidPrivateDNS(),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}

	var req DNSConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, field := range []struct {
		name string
		val  string
	}{
		{"query_strategy", req.QueryStrategy},
		{"direct_query_strategy", req.DirectQueryStrategy},
		{"remote_query_strategy", req.RemoteQueryStrategy},
	} {
		if s := strings.TrimSpace(field.val); s != "" && !domain.IsValidQueryStrategy(s) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid %s %q (expected UseIP, UseIPv4, or UseIPv6)", field.name, s))
			return
		}
	}

	st := LoadState()
	if s := strings.TrimSpace(req.NetShieldMode); s != "" {
		mode := domain.NormalizeNetShieldMode(s)
		st.DNS.NetShieldMode = mode
		if mode == "ads" {
			st.DNS.RemoteDNS = "https://dns.adguard-dns.com/dns-query"
			bTrue := true
			st.Geo.BlockAds = &bTrue
		} else if mode == "family" {
			st.DNS.RemoteDNS = "https://family.adguard-dns.com/dns-query"
			bTrue := true
			st.Geo.BlockAds = &bTrue
		} else if mode == "off" {
			bFalse := false
			st.Geo.BlockAds = &bFalse
		}
	}
	if s := strings.TrimSpace(req.RemoteDNS); s != "" {
		st.DNS.RemoteDNS = s
	}
	if s := strings.TrimSpace(req.DirectDNS); s != "" {
		st.DNS.DirectDNS = s
	}
	legacyQS := strings.TrimSpace(req.QueryStrategy)
	if s := strings.TrimSpace(req.DirectQueryStrategy); s != "" {
		st.DNS.DirectQueryStrategy = s
	} else if legacyQS != "" {
		st.DNS.DirectQueryStrategy = legacyQS
	}
	if s := strings.TrimSpace(req.RemoteQueryStrategy); s != "" {
		st.DNS.RemoteQueryStrategy = s
	} else if legacyQS != "" {
		st.DNS.RemoteQueryStrategy = legacyQS
	}
	if req.DNSRedirect != nil {
		v := *req.DNSRedirect
		st.DNS.DNSRedirect = &v
	}

	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("[nothing-proxy] updated DNS settings: remote=%s (%s) direct=%s (%s) dns_redirect=%v netshield=%s",
		st.DNS.RemoteDNS, st.DNS.EffectiveRemoteQueryStrategy(),
		st.DNS.DirectDNS, st.DNS.EffectiveDirectQueryStrategy(),
		st.DNS.IsDNSRedirect(), st.DNS.EffectiveNetShieldMode())

	active, _ := IsEngineActive()
	if active {
		_ = RestartProxyEngine()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":      "ok",
		"dns":         st.DNS,
		"private_dns": sys.GetAndroidPrivateDNS(),
		"restarted":   active,
	})
}

func handleGeo(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"bypass_iran":          st.Geo.IsBypassIran(),
			"bypass_cn":            st.Geo.IsBypassCN(),
			"block_ads":            st.Geo.IsBlockAds(),
			"domain_strategy":      st.Geo.EffectiveDomainStrategy(),
			"domain_matcher":       st.Geo.EffectiveDomainMatcher(),
			"direct_domains":       st.Geo.DirectDomains,
			"direct_ips":           st.Geo.DirectIPs,
			"proxy_domains":        st.Geo.ProxyDomains,
			"proxy_ips":            st.Geo.ProxyIPs,
			"block_domains":        st.Geo.BlockDomains,
			"block_ips":            st.Geo.BlockIPs,
			"bypass_ips":           st.BypassIPs,
			"geo_source":           st.Geo.EffectiveGeoSource(),
			"installed_geo_source": st.Geo.EffectiveInstalledGeoSourceFor(DefaultGeoSource),
			"geo_presets":          domain.BuiltinGeoPresets,
			"geoip_url":            st.Geo.GeoIPURL,
			"geosite_url":          st.Geo.GeoSiteURL,
			"insecure":             st.Geo.Insecure,
			"last_geo_update":      st.Geo.LastGeoUpdate,
			"assets":               GetGeoAssetInfo(),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		BypassIran     *bool    `json:"bypass_iran"`
		BypassCN       *bool    `json:"bypass_cn"`
		BlockAds       *bool    `json:"block_ads"`
		DomainStrategy string   `json:"domain_strategy"`
		DomainMatcher  string   `json:"domain_matcher"`
		DirectDomains  []string `json:"direct_domains"`
		DirectIPs      []string `json:"direct_ips"`
		ProxyDomains   []string `json:"proxy_domains"`
		ProxyIPs       []string `json:"proxy_ips"`
		BlockDomains   []string  `json:"block_domains"`
		BlockIPs       []string  `json:"block_ips"`
		BypassIPs      *[]string `json:"bypass_ips,omitempty"`
		GeoSource      string    `json:"geo_source"`
		GeoIPURL       string   `json:"geoip_url"`
		GeoSiteURL     string   `json:"geosite_url"`
		Insecure       *bool    `json:"insecure,omitempty"`
		GeoInsecure    *bool    `json:"geo_insecure,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid request body: "+err.Error())
		return
	}
	if s := strings.TrimSpace(req.DomainStrategy); s != "" && !domain.IsValidDomainStrategy(s) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid domain_strategy %q (expected AsIs, IPIfNonMatch, or IPOnDemand)", s))
		return
	}
	if s := strings.TrimSpace(req.DomainMatcher); s != "" && !domain.IsValidDomainMatcher(s) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid domain_matcher %q (expected hybrid or linear)", s))
		return
	}

	st := LoadState()
	resolvedSource, resolvedIPURL, resolvedSiteURL, err := domain.ResolveGeoTargets(req.GeoSource, req.GeoIPURL, req.GeoSiteURL, st.Geo, DefaultGeoSource)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.BypassIran != nil {
		st.Geo.BypassIran = req.BypassIran
	}
	if req.BypassCN != nil {
		st.Geo.BypassCN = req.BypassCN
	}
	if req.BlockAds != nil {
		st.Geo.BlockAds = req.BlockAds
	}
	if s := strings.TrimSpace(req.DomainStrategy); s != "" {
		st.Geo.DomainStrategy = s
	}
	if s := strings.TrimSpace(req.DomainMatcher); s != "" {
		st.Geo.DomainMatcher = s
	}
	if req.DirectDomains != nil {
		st.Geo.DirectDomains = domain.SanitizeStringList(req.DirectDomains)
	}
	if req.DirectIPs != nil {
		st.Geo.DirectIPs = domain.SanitizeStringList(req.DirectIPs)
	}
	if req.ProxyDomains != nil {
		st.Geo.ProxyDomains = domain.SanitizeStringList(req.ProxyDomains)
	}
	if req.ProxyIPs != nil {
		st.Geo.ProxyIPs = domain.SanitizeStringList(req.ProxyIPs)
	}
	if req.BlockDomains != nil {
		st.Geo.BlockDomains = domain.SanitizeStringList(req.BlockDomains)
	}
	if req.BlockIPs != nil {
		st.Geo.BlockIPs = domain.SanitizeStringList(req.BlockIPs)
	}
	if req.BypassIPs != nil {
		st.BypassIPs = domain.SanitizeStringList(*req.BypassIPs)
	}
	st.Geo.GeoSource = resolvedSource
	st.Geo.GeoIPURL = resolvedIPURL
	st.Geo.GeoSiteURL = resolvedSiteURL
	if req.Insecure != nil {
		st.Geo.Insecure = *req.Insecure
	} else if req.GeoInsecure != nil {
		st.Geo.Insecure = *req.GeoInsecure
	}
	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("[nothing-proxy] updated geo routing rules (bypass_iran=%v bypass_cn=%v block_ads=%v domain_strategy=%s domain_matcher=%s geo_source=%s)",
		st.Geo.IsBypassIran(), st.Geo.IsBypassCN(), st.Geo.IsBlockAds(),
		st.Geo.EffectiveDomainStrategy(), st.Geo.EffectiveDomainMatcher(), st.Geo.EffectiveGeoSource())

	_ = RestartEngineIfActive()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":               "ok",
		"geo_source":           st.Geo.EffectiveGeoSource(),
		"installed_geo_source": st.Geo.EffectiveInstalledGeoSourceFor(DefaultGeoSource),
		"geoip_url":            st.Geo.GeoIPURL,
		"geosite_url":          st.Geo.GeoSiteURL,
		"insecure":             st.Geo.Insecure,
	})
}

func handleGeoUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		GeoSource   string `json:"geo_source"`
		GeoIPURL    string `json:"geoip_url"`
		GeoSiteURL  string `json:"geosite_url"`
		Insecure    *bool  `json:"insecure,omitempty"`
		GeoInsecure *bool  `json:"geo_insecure,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "Invalid request body: "+err.Error())
		return
	}
	if s := strings.TrimSpace(req.GeoSource); s != "" && domain.NormalizeGeoPresetID(s) == "" {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid geo_source %q (expected chocolate4u, fdeghy, loyalsoldier, or custom)", s))
		return
	}
	insecPtr := req.Insecure
	if insecPtr == nil {
		insecPtr = req.GeoInsecure
	}

	if err := UpdateGeoAssetsWithOptions(req.GeoSource, req.GeoIPURL, req.GeoSiteURL, insecPtr); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	st := LoadState()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":               "ok",
		"geo_source":           st.Geo.EffectiveGeoSource(),
		"installed_geo_source": st.Geo.EffectiveInstalledGeoSourceFor(DefaultGeoSource),
		"geoip_url":            st.Geo.GeoIPURL,
		"geosite_url":          st.Geo.GeoSiteURL,
		"insecure":             st.Geo.Insecure,
		"last_geo_update":      st.Geo.LastGeoUpdate,
		"assets":               GetGeoAssetInfo(),
	})
}

func handleGeoImportClash(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		URL      string `json:"url"`
		Target   string `json:"target"` // "proxy", "direct", "block", or "preview"
		Insecure bool   `json:"insecure"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	domains, ips, err := ImportClashRuleSet(req.URL, req.Insecure)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target == "proxy" || target == "direct" || target == "block" {
		st := LoadState()
		switch target {
		case "proxy":
			st.Geo.ProxyDomains = domain.SanitizeStringList(append(st.Geo.ProxyDomains, domains...))
			st.Geo.ProxyIPs = domain.SanitizeStringList(append(st.Geo.ProxyIPs, ips...))
		case "direct":
			st.Geo.DirectDomains = domain.SanitizeStringList(append(st.Geo.DirectDomains, domains...))
			st.Geo.DirectIPs = domain.SanitizeStringList(append(st.Geo.DirectIPs, ips...))
		case "block":
			st.Geo.BlockDomains = domain.SanitizeStringList(append(st.Geo.BlockDomains, domains...))
			st.Geo.BlockIPs = domain.SanitizeStringList(append(st.Geo.BlockIPs, ips...))
		}
		SanitizePanelState(&st)
		if err := SaveState(st); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = RestartEngineIfActive()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":           "ok",
		"imported_domains": len(domains),
		"imported_ips":     len(ips),
		"domains":          domains,
		"ips":              ips,
	})
}

type subRequestPayload struct {
	Action          string `json:"action"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	URL             string `json:"url"`
	SubURL          string `json:"sub_url"`
	AutoUpdateHours int    `json:"auto_update_hours"`
	Insecure        *bool  `json:"insecure,omitempty"`
	SubInsecure     *bool  `json:"sub_insecure,omitempty"`
	Enabled         *bool  `json:"enabled,omitempty"`
	ClientIdentity  string `json:"client_identity,omitempty"`
	UserAgent       string `json:"user_agent,omitempty"`
	SendHWID        *bool  `json:"send_hwid,omitempty"`
	FetchNow        bool   `json:"fetch_now"`
}

func handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"subscriptions": LoadState().Subscriptions,
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}
	var req subRequestPayload
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	subURL := strings.TrimSpace(req.URL)
	if subURL == "" {
		subURL = strings.TrimSpace(req.SubURL)
	}
	var insecureVal, hasInsecure bool
	if req.Insecure != nil {
		insecureVal, hasInsecure = *req.Insecure, true
	} else if req.SubInsecure != nil {
		insecureVal, hasInsecure = *req.SubInsecure, true
	}

	st := LoadState()
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "":
		handleSubLegacyUpsert(w, &st, req, subURL, insecureVal, hasInsecure)
	case "add", "create":
		handleSubCreate(w, &st, req, subURL, insecureVal)
	case "edit", "update":
		handleSubEdit(w, &st, req, subURL, insecureVal, hasInsecure)
	case "toggle":
		handleSubToggle(w, &st, req)
	case "fetch", "sync", "refresh":
		handleSubFetch(w, req)
	case "delete", "remove":
		handleSubDelete(w, &st, req)
	default:
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported subscription action %q", req.Action))
	}
}

func handleSubLegacyUpsert(w http.ResponseWriter, st *PanelState, req subRequestPayload, subURL string, insecureVal, hasInsecure bool) {
	if subURL == "" {
		if len(st.Subscriptions) > 0 {
			targetID := st.Subscriptions[0].ID
			st.Subscriptions = st.Subscriptions[1:]
			activeDeleted := removeSubNodesAndUpdateActive(st, targetID, true)
			SanitizePanelState(st)
			_ = SaveState(*st)
			if activeDeleted {
				_ = RestartEngineIfActive()
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
		return
	}

	var targetID string
	if len(st.Subscriptions) == 0 {
		bTrue := true
		targetID = fmt.Sprintf("sub-%d", time.Now().UnixNano())
		st.Subscriptions = []SubProfile{{
			ID:              targetID,
			Name:            protocol.DeriveSubName(subURL, 1),
			URL:             subURL,
			Insecure:        insecureVal,
			AutoUpdateHours: req.AutoUpdateHours,
			Enabled:         &bTrue,
		}}
	} else {
		targetID = st.Subscriptions[0].ID
		st.Subscriptions[0].URL = subURL
		if name := strings.TrimSpace(req.Name); name != "" {
			st.Subscriptions[0].Name = name
		}
		st.Subscriptions[0].AutoUpdateHours = req.AutoUpdateHours
		if hasInsecure {
			st.Subscriptions[0].Insecure = insecureVal
		}
		if idt := strings.TrimSpace(req.ClientIdentity); idt != "" {
			st.Subscriptions[0].ClientIdentity = idt
		}
		if req.ClientIdentity != "" || req.UserAgent != "" {
			st.Subscriptions[0].UserAgent = strings.TrimSpace(req.UserAgent)
		}
		if req.SendHWID != nil {
			v := *req.SendHWID
			st.Subscriptions[0].SendHWID = &v
		}
	}
	SanitizePanelState(st)
	_ = SaveState(*st)
	if req.FetchNow {
		count, err := UpdateSubscriptionByID(targetID)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = RestartEngineIfActive()
		stUpdated := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "imported": count, "subscriptions": stUpdated.Subscriptions})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
}

func handleSubCreate(w http.ResponseWriter, st *PanelState, req subRequestPayload, subURL string, insecureVal bool) {
	if subURL == "" {
		writeJSONError(w, http.StatusBadRequest, "subscription URL is required")
		return
	}
	bTrue := true
	enabledPtr := &bTrue
	if req.Enabled != nil {
		v := *req.Enabled
		enabledPtr = &v
	}
	bHWID := true
	hwidPtr := &bHWID
	if req.SendHWID != nil {
		v := *req.SendHWID
		hwidPtr = &v
	}
	newID := protocol.NextNodeID("subfeed")
	subName := strings.TrimSpace(req.Name)
	if subName == "" {
		subName = protocol.DeriveSubName(subURL, len(st.Subscriptions)+1)
	}
	st.Subscriptions = append(st.Subscriptions, SubProfile{
		ID:              newID,
		Name:            subName,
		URL:             subURL,
		Insecure:        insecureVal,
		AutoUpdateHours: req.AutoUpdateHours,
		Enabled:         enabledPtr,
		ClientIdentity:  strings.TrimSpace(req.ClientIdentity),
		UserAgent:       strings.TrimSpace(req.UserAgent),
		SendHWID:        hwidPtr,
	})
	SanitizePanelState(st)
	if err := SaveState(*st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.FetchNow {
		count, err := UpdateSubscriptionByID(newID)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = RestartEngineIfActive()
		TriggerBackgroundPingAsync()
		stUpdated := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "id": newID, "imported": count, "subscriptions": stUpdated.Subscriptions})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "id": newID, "subscriptions": st.Subscriptions})
}

func handleSubEdit(w http.ResponseWriter, st *PanelState, req subRequestPayload, subURL string, insecureVal, hasInsecure bool) {
	foundIdx := findSubscriptionIndex(st.Subscriptions, req.ID)
	if foundIdx == -1 {
		writeJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}
	if subURL != "" {
		st.Subscriptions[foundIdx].URL = subURL
	}
	if name := strings.TrimSpace(req.Name); name != "" {
		st.Subscriptions[foundIdx].Name = name
	}
	st.Subscriptions[foundIdx].AutoUpdateHours = req.AutoUpdateHours
	if hasInsecure {
		st.Subscriptions[foundIdx].Insecure = insecureVal
	}
	if req.Enabled != nil {
		v := *req.Enabled
		st.Subscriptions[foundIdx].Enabled = &v
	}
	if idt := strings.TrimSpace(req.ClientIdentity); idt != "" {
		st.Subscriptions[foundIdx].ClientIdentity = idt
	}
	if req.ClientIdentity != "" || req.UserAgent != "" {
		st.Subscriptions[foundIdx].UserAgent = strings.TrimSpace(req.UserAgent)
	}
	if req.SendHWID != nil {
		v := *req.SendHWID
		st.Subscriptions[foundIdx].SendHWID = &v
	}
	SanitizePanelState(st)
	_ = SaveState(*st)
	if req.FetchNow {
		count, err := UpdateSubscriptionByID(req.ID)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = RestartEngineIfActive()
		TriggerBackgroundPingAsync()
		stUpdated := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "imported": count, "subscriptions": stUpdated.Subscriptions})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
}

func handleSubToggle(w http.ResponseWriter, st *PanelState, req subRequestPayload) {
	foundIdx := findSubscriptionIndex(st.Subscriptions, req.ID)
	if foundIdx == -1 {
		writeJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}
	nextVal := !st.Subscriptions[foundIdx].IsEnabled()
	if req.Enabled != nil {
		nextVal = *req.Enabled
	}
	st.Subscriptions[foundIdx].Enabled = &nextVal
	SanitizePanelState(st)
	_ = SaveState(*st)
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
}

func handleSubFetch(w http.ResponseWriter, req subRequestPayload) {
	if id := strings.TrimSpace(req.ID); id != "" {
		count, err := UpdateSubscriptionByID(id)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = RestartEngineIfActive()
		TriggerBackgroundPingAsync()
		stUpdated := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "imported": count, "subscriptions": stUpdated.Subscriptions})
		return
	}
	total, errs, err := UpdateAllSubscriptions()
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = RestartEngineIfActive()
	TriggerBackgroundPingAsync()
	stUpdated := LoadState()
	resp := map[string]interface{}{"status": "ok", "imported": total, "subscriptions": stUpdated.Subscriptions}
	if len(errs) > 0 {
		resp["warnings"] = errs
	}
	writeJSON(w, http.StatusOK, resp)
}

func handleSubDelete(w http.ResponseWriter, st *PanelState, req subRequestPayload) {
	foundIdx := findSubscriptionIndex(st.Subscriptions, req.ID)
	if foundIdx == -1 {
		writeJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}
	isPrimary := foundIdx == 0
	st.Subscriptions = append(st.Subscriptions[:foundIdx], st.Subscriptions[foundIdx+1:]...)
	activeDeleted := removeSubNodesAndUpdateActive(st, req.ID, isPrimary)
	SanitizePanelState(st)
	_ = SaveState(*st)
	if len(st.Nodes) == 0 && st.ProxyMode != "direct" {
		StopProxyEngine()
	} else if activeDeleted {
		_ = RestartEngineIfActive()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
}

func handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID            string   `json:"id"`
		IDs           []string `json:"ids"`
		Kind          string   `json:"kind"`
		SelectFastest bool     `json:"select_fastest"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	PingNodesWithOptions(req.ID, req.IDs, req.SelectFastest, req.Kind)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleSpeedTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	results, err := SpeedTestNodes(req.ID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"results": results,
	})
}

func handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	st := LoadState()
	var req NodeEditRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	switch req.Action {
	case "parse_uri":
		node, err := protocol.ParseShareURI(req.URI, "manual")
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "node": node})
	case "export_uri":
		handleNodeExportURI(w, st, req)
	case "import":
		handleNodeImport(w, &st, req)
	case "create", "add":
		handleNodeCreate(w, &st, req)
	case "edit", "update":
		handleNodeEdit(w, &st, req)
	case "select":
		st.ActiveNode = req.ID
		_ = SaveState(st)
		SetProbeState("untested")
		log.Printf("[nothing-proxy] active node switched: %s", req.ID)
		_ = RestartEngineIfActive()
		go BroadcastStatusSnapshot()
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case "toggle_favorite":
		nodeIdx := -1
		for i, n := range st.Nodes {
			if n.ID == req.ID {
				nodeIdx = i
				break
			}
		}
		if nodeIdx == -1 {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		targetNode := st.Nodes[nodeIdx]
		newFav := !targetNode.Favorite
		targetKey := domain.FavoriteKey(targetNode)

		for i := range st.Nodes {
			k := domain.FavoriteKey(st.Nodes[i])
			if st.Nodes[i].ID == req.ID || (targetKey != "" && k == targetKey) {
				st.Nodes[i].Favorite = newFav
			}
		}

		if targetKey != "" {
			var updatedFavs []string
			for _, k := range st.FavoriteKeys {
				if strings.ToLower(strings.TrimSpace(k)) != targetKey {
					updatedFavs = append(updatedFavs, k)
				}
			}
			if newFav {
				updatedFavs = append(updatedFavs, targetKey)
			}
			st.FavoriteKeys = updatedFavs
		}

		SanitizePanelState(&st)
		_ = SaveState(st)
		BroadcastSSE("nodes", map[string]interface{}{
			"active_node":   st.ActiveNode,
			"nodes":         st.Nodes,
			"favorite_keys": st.FavoriteKeys,
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":        "ok",
			"favorite":      newFav,
			"favorite_keys": st.FavoriteKeys,
			"nodes":         st.Nodes,
		})
	case "delete":
		activeRemoved := st.ActiveNode == req.ID
		filtered := []NodeProfile{}
		for _, n := range st.Nodes {
			if n.ID != req.ID {
				filtered = append(filtered, n)
			}
		}
		st.Nodes = filtered
		if activeRemoved {
			st.ActiveNode = ""
		}
		ensureValidActiveNode(&st)
		SanitizePanelState(&st)
		_ = SaveState(st)
		if len(st.Nodes) == 0 && st.ProxyMode != "direct" {
			StopProxyEngine()
		} else if activeRemoved {
			_ = RestartEngineIfActive()
		}
		go BroadcastStatusSnapshot()
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case "bulk_delete":
		delMap := map[string]bool{}
		for _, id := range req.IDs {
			if trimmed := strings.TrimSpace(id); trimmed != "" {
				delMap[trimmed] = true
			}
		}
		if req.ID != "" {
			delMap[req.ID] = true
		}
		filtered := []NodeProfile{}
		activeRemoved := false
		for _, n := range st.Nodes {
			if delMap[n.ID] {
				if n.ID == st.ActiveNode {
					activeRemoved = true
				}
				continue
			}
			filtered = append(filtered, n)
		}
		st.Nodes = filtered
		if activeRemoved {
			st.ActiveNode = ""
		}
		ensureValidActiveNode(&st)
		SanitizePanelState(&st)
		_ = SaveState(st)
		if len(st.Nodes) == 0 && st.ProxyMode != "direct" {
			StopProxyEngine()
		} else if activeRemoved {
			_ = RestartEngineIfActive()
		}
		go BroadcastStatusSnapshot()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "deleted": len(delMap), "nodes": st.Nodes})
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func handleNodeExportURI(w http.ResponseWriter, st PanelState, req NodeEditRequest) {
	var targetNode NodeProfile
	found := false
	if req.ID != "" {
		if idx := findNodeIndex(st.Nodes, req.ID); idx != -1 {
			targetNode = st.Nodes[idx]
			found = true
		}
	}
	if !found && req.Outbound != nil {
		targetNode = NodeProfile{
			Name:     req.Name,
			Protocol: req.Protocol,
			Address:  req.Address,
			Port:     req.Port,
			Outbound: req.Outbound,
		}
		protocol.SyncNodeProfileFromOutbound(&targetNode)
		found = true
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}
	uri := protocol.BuildShareURI(targetNode)
	if uri == "" {
		writeJSONError(w, http.StatusBadRequest, "unable to build share URI for this node")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "uri": uri})
}

func handleNodeImport(w http.ResponseWriter, st *PanelState, req NodeEditRequest) {
	rawTrim := strings.TrimSpace(req.URI)
	if protocol.IsHappRoutingLink(rawTrim) {
		profile, err := protocol.ParseHappRoutingLink(rawTrim)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		protocol.ApplyHappRoutingToState(st, profile)
		SanitizePanelState(st)
		if err := SaveState(*st); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		log.Printf("[nothing-proxy] imported happ routing profile %q", profile.Name)
		_ = RestartEngineIfActive()
		go BroadcastStatusSnapshot()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":           "ok",
			"routing_imported": true,
			"name":             profile.Name,
		})
		return
	}

	if protocol.IsEncryptedSubLink(rawTrim) {
		decrypted, err := protocol.DecryptSubLink(rawTrim)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if strings.HasPrefix(strings.ToLower(decrypted), "http://") || strings.HasPrefix(strings.ToLower(decrypted), "https://") {
			count, fetchErr := UpdateSubscription(decrypted, false)
			if fetchErr != nil {
				writeJSONError(w, http.StatusBadRequest, fetchErr.Error())
				return
			}
			_ = RestartEngineIfActive()
			TriggerBackgroundPingAsync()
			go BroadcastStatusSnapshot()
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":       "ok",
				"imported":     count,
				"sub_imported": true,
			})
			return
		}
		rawTrim = decrypted
	}

	var importedNodes []NodeProfile
	if strings.Contains(rawTrim, "\n") || strings.HasPrefix(rawTrim, "[") || strings.Contains(rawTrim, "\"outbounds\"") {
		if multi, err := protocol.ParseNodesFromText([]byte(rawTrim), "manual", ""); err == nil && len(multi) > 0 {
			importedNodes = multi
		}
	}
	if len(importedNodes) == 0 {
		single, err := protocol.ParseShareURI(rawTrim, "manual")
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		importedNodes = []NodeProfile{single}
	}
	st.Nodes = append(st.Nodes, importedNodes...)
	st.ActiveNode = importedNodes[0].ID
	SanitizePanelState(st)
	_ = SaveState(*st)
	for _, node := range importedNodes {
		log.Printf("[nothing-proxy] imported manual node: %s (%s:%d)", node.Name, node.Address, node.Port)
	}
	_ = RestartEngineIfActive()
	TriggerBackgroundPingAsync()
	go BroadcastStatusSnapshot()
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "imported": len(importedNodes)})
}

func handleNodeCreate(w http.ResponseWriter, st *PanelState, req NodeEditRequest) {
	var node NodeProfile
	if strings.TrimSpace(req.URI) != "" {
		parsed, err := protocol.ParseShareURI(req.URI, "manual")
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		node = parsed
		if name := strings.TrimSpace(req.Name); name != "" {
			node.Name = name
		}
	} else if req.Outbound != nil {
		node = NodeProfile{
			ID:       protocol.NextNodeID("manual"),
			Name:     strings.TrimSpace(req.Name),
			Group:    "manual",
			Protocol: protocol.NormalizeNodeProtocol(req.Protocol),
			Address:  strings.TrimSpace(req.Address),
			Port:     req.Port,
			Outbound: domain.DeepCloneMap(req.Outbound),
		}
		node.Outbound["tag"] = "proxy"
		protocol.SyncNodeProfileFromOutbound(&node)
		if node.Address == "" || node.Port <= 0 {
			writeJSONError(w, http.StatusBadRequest, "outbound must include valid server address and port")
			return
		}
		if node.Name == "" {
			node.Name = fmt.Sprintf("%s-%s:%d", node.Protocol, node.Address, node.Port)
		}
	} else {
		node = NodeProfile{
			ID:    protocol.NextNodeID("manual"),
			Group: "manual",
		}
		if err := protocol.ApplyNodeEditRequest(&node, req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	st.Nodes = append(st.Nodes, node)
	if req.Activate || st.ActiveNode == "" {
		st.ActiveNode = node.ID
	}
	SanitizePanelState(st)
	_ = SaveState(*st)
	log.Printf("[nothing-proxy] created manual node: %s (%s, %s:%d)", node.Name, node.Protocol, node.Address, node.Port)
	if st.ActiveNode == node.ID {
		_ = RestartEngineIfActive()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "id": node.ID, "node": node})
}

func handleNodeEdit(w http.ResponseWriter, st *PanelState, req NodeEditRequest) {
	foundIdx := findNodeIndex(st.Nodes, req.ID)
	if foundIdx == -1 {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}

	if strings.TrimSpace(req.URI) != "" {
		parsed, err := protocol.ParseShareURI(req.URI, st.Nodes[foundIdx].Group)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		parsed.ID = st.Nodes[foundIdx].ID
		parsed.SubID = st.Nodes[foundIdx].SubID
		if name := strings.TrimSpace(req.Name); name != "" {
			parsed.Name = name
		}
		st.Nodes[foundIdx] = parsed
	} else if req.Outbound != nil {
		obCopy := domain.DeepCloneMap(req.Outbound)
		obCopy["tag"] = "proxy"
		st.Nodes[foundIdx].Outbound = obCopy
		if name := strings.TrimSpace(req.Name); name != "" {
			st.Nodes[foundIdx].Name = name
		}
		protocol.SyncNodeProfileFromOutbound(&st.Nodes[foundIdx])
		if st.Nodes[foundIdx].Address == "" || st.Nodes[foundIdx].Port <= 0 {
			writeJSONError(w, http.StatusBadRequest, "outbound must include valid server address and port")
			return
		}
	} else if req.FullEdit || req.Protocol != "" {
		if err := protocol.ApplyNodeEditRequest(&st.Nodes[foundIdx], req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		if name := strings.TrimSpace(req.Name); name != "" {
			st.Nodes[foundIdx].Name = name
		}
		if addr := strings.TrimSpace(req.Address); addr != "" {
			st.Nodes[foundIdx].Address = addr
		}
		if req.Port > 0 && req.Port <= 65535 {
			st.Nodes[foundIdx].Port = req.Port
		}
		protocol.UpdateNodeOutboundAddressAndPort(&st.Nodes[foundIdx], strings.TrimSpace(req.Address), req.Port, strings.TrimSpace(req.SNI))
	}

	SanitizePanelState(st)
	_ = SaveState(*st)
	log.Printf("[nothing-proxy] updated node: %s (%s, %s:%d)", st.Nodes[foundIdx].ID, st.Nodes[foundIdx].Name, st.Nodes[foundIdx].Address, st.Nodes[foundIdx].Port)
	if st.ActiveNode == req.ID {
		_ = RestartEngineIfActive()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleApps(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"apps":             sys.ListInstalledApps(PackagesFile),
			"app_filter_mode":  st.AppFilterMode,
			"selected_uids":    st.SelectedUIDs,
			"force_proxy_uids": st.ForceProxyUIDs,
			"app_leak_guard":   st.IsAppLeakGuard(),
		})
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			AppFilterMode  string `json:"app_filter_mode"`
			SelectedUIDs   []int  `json:"selected_uids"`
			ForceProxyUIDs *[]int `json:"force_proxy_uids,omitempty"`
			AppLeakGuard   *bool  `json:"app_leak_guard,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		st := LoadState()
		if req.AppFilterMode == "whole" || req.AppFilterMode == "bypass" || req.AppFilterMode == "proxy" {
			st.AppFilterMode = req.AppFilterMode
		}
		if req.SelectedUIDs != nil {
			st.SelectedUIDs = req.SelectedUIDs
		} else if st.SelectedUIDs == nil {
			st.SelectedUIDs = []int{}
		}
		if req.ForceProxyUIDs != nil {
			if *req.ForceProxyUIDs == nil {
				st.ForceProxyUIDs = []int{}
			} else {
				st.ForceProxyUIDs = *req.ForceProxyUIDs
			}
		}
		if req.AppLeakGuard != nil {
			v := *req.AppLeakGuard
			st.AppLeakGuard = &v
		}
		SanitizePanelState(&st)
		_ = SaveState(st)
		log.Printf("[nothing-proxy] updated per-app split tunnel (%s, %d UIDs, %d force-proxy, leak_guard=%v)",
			st.AppFilterMode, len(st.SelectedUIDs), len(st.ForceProxyUIDs), st.IsAppLeakGuard())
		_ = RestartEngineIfActive()
		go BroadcastStatusSnapshot()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":           "ok",
			"app_filter_mode":  st.AppFilterMode,
			"selected_uids":    st.SelectedUIDs,
			"force_proxy_uids": st.ForceProxyUIDs,
			"app_leak_guard":   st.IsAppLeakGuard(),
		})
	}
}

// GetTetherClients returns the current snapshot of connected Wi-Fi hotspot and USB tethered devices.
func GetTetherClients() TetherClientsSnapshot {
	return sys.DiscoverTetherClients(sys.TetherDiscoveryConfig{
		ProcNetDevPath:   ProcNetDevPath,
		ProcNetRoutePath: ProcNetRoutePath,
		ProcNetArpPath:   ProcNetArpPath,
		SysClassNetDir:   SysClassNetDir,
		DHCPLeaseGlobs:   DHCPLeaseGlobs,
		RunCommand:       TetherCmdRunner,
	})
}

func handleClients(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, GetTetherClients())
}

func handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		raw, err := os.ReadFile(BaseConfig)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			Action  string `json:"action"`
			RawJSON string `json:"raw_json"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Action == "reset" {
			if err := ResetBaseConfig(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = RestartEngineIfActive()
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "Config reset to factory default"})
			return
		}
		var testObj interface{}
		if err := json.Unmarshal([]byte(req.RawJSON), &testObj); err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		var pretty bytes.Buffer
		_ = json.Indent(&pretty, []byte(req.RawJSON), "", "  ")
		if err := applyBaseConfigBytes(pretty.Bytes()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		log.Println("[nothing-proxy] updated base config.json")
		_ = RestartEngineIfActive()
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func handleConfigReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := ResetBaseConfig(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = RestartEngineIfActive()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "Config reset to factory default"})
}

func handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		_ = os.WriteFile(LogFile, []byte(""), 0644)
		writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
		return
	}
	if dl := r.URL.Query().Get("download"); dl == "1" || dl == "true" {
		data, err := os.ReadFile(LogFile)
		if err != nil {
			data = []byte("No logs recorded yet.\n")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"nothing-proxy-runtime-%s.log\"", time.Now().Format("20060102-150405")))
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
		return
	}
	data, err := os.ReadFile(LogFile)
	if err != nil {
		_, _ = w.Write([]byte("No logs yet."))
		return
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 120 {
		lines = lines[len(lines)-120:]
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(strings.Join(lines, "\n")))
}

// StartWebDashboard binds WebListenAddr and serves BuildWebMux in a background goroutine.
func StartWebDashboard() {
	mux := BuildWebMux()

	ln, err := net.Listen("tcp4", WebListenAddr)
	if err != nil {
		log.Printf("[nothing-proxy] web dashboard bind warning (%s): %v", WebListenAddr, err)
		return
	}
	log.Printf("[nothing-proxy] web control panel active at http://%s", WebListenAddr)
	srv := &http.Server{
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 0, // SSE (/api/events) streams indefinitely; short handlers complete immediately
	}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[nothing-proxy] web server error: %v", err)
		}
	}()
}

func handleUsage(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, GetUsageStore().GetSummary())
	case http.MethodPost:
		var req struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.EqualFold(strings.TrimSpace(req.Action), "clear") {
			if err := GetUsageStore().ClearHistory(); err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "ok",
				"message": "Usage history cleared",
				"summary": GetUsageStore().GetSummary(),
			})
			return
		}
		writeJSONError(w, http.StatusBadRequest, "unknown usage action (expected 'clear')")
	default:
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
	}
}
