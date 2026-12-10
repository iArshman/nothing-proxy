package app

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"nothing-proxy/internal/domain"
	"nothing-proxy/internal/xray"
)

// HasValidActiveNode reports whether st contains an active node matching st.ActiveNode.
func HasValidActiveNode(st PanelState) bool {
	if len(st.Nodes) == 0 {
		return false
	}
	if st.ActiveNode != "" {
		for _, n := range st.Nodes {
			if n.ID == st.ActiveNode {
				return true
			}
		}
	}
	return false
}

// IsHevTunAvailable reports whether the hev-socks5-tunnel binary exists on disk.
func IsHevTunAvailable() bool {
	info, err := os.Stat(HevTunBin)
	return err == nil && !info.IsDir()
}

// BuildHevTunConfigYAML builds the YAML configuration for hev-socks5-tunnel bridging tun0 -> Xray SOCKS5.
func BuildHevTunConfigYAML(st PanelState) string {
	mtu := st.EffectiveTunMTU()
	socksPort := st.EffectiveLocalSocksPort()
	var b strings.Builder
	b.WriteString("tunnel:\n")
	b.WriteString(fmt.Sprintf("  name: %s\n", domain.TunIface))
	b.WriteString(fmt.Sprintf("  mtu: %d\n", mtu))
	b.WriteString("  multi-queue: false\n")
	b.WriteString(fmt.Sprintf("  ipv4: %s\n", domain.TunIPv4))
	if st.EffectiveIPv6Mode() == "proxy" {
		b.WriteString(fmt.Sprintf("  ipv6: '%s'\n", domain.TunIPv6))
	}
	b.WriteString("\nsocks5:\n")
	b.WriteString(fmt.Sprintf("  port: %d\n", socksPort))
	b.WriteString("  address: 127.0.0.1\n")
	b.WriteString("  udp: 'udp'\n")
	if st.LocalProxyAuth && strings.TrimSpace(st.LocalProxyPass) != "" {
		b.WriteString(fmt.Sprintf("  username: %q\n", st.EffectiveLocalProxyUser()))
		b.WriteString(fmt.Sprintf("  password: %q\n", st.LocalProxyPass))
	}
	b.WriteString("\nmisc:\n")
	b.WriteString("  task-stack-size: 81920\n")
	b.WriteString("  connect-timeout: 5000\n")
	b.WriteString("  read-write-timeout: 60000\n")
	b.WriteString("  log-level: warn\n")
	return b.String()
}

// RunXrayConfigTest runs `xray run -test -c configPath` to validate runtime JSON syntax & references before start.
func RunXrayConfigTest(configPath string) (string, error) {
	if _, err := os.Stat(XrayBin); err != nil {
		return "", fmt.Errorf("xray binary not found at %s", XrayBin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	assetDir := GetAssetDir()
	cmd := exec.CommandContext(ctx, XrayBin, "run", "-test", "-c", configPath)
	cmd.Dir = assetDir
	cmd.Env = append(os.Environ(),
		"XRAY_LOCATION_ASSET="+assetDir,
		"xray.location.asset="+assetDir,
		"V2RAY_LOCATION_ASSET="+assetDir,
		"v2ray.location.asset="+assetDir,
	)
	out, err := cmd.CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		if trimmed != "" {
			// Return the most useful trailing lines from Xray stderr/stdout.
			lines := strings.Split(trimmed, "\n")
			if len(lines) > 4 {
				lines = lines[len(lines)-4:]
			}
			return trimmed, fmt.Errorf("%s", strings.Join(lines, " | "))
		}
		return "", err
	}
	return trimmed, nil
}

// RunPreStartDiagnostics verifies server selection, binaries, stack readiness, geo files, ports, and Xray config validity.
func RunPreStartDiagnostics() domain.DiagnosticsReport {
	st := LoadState()
	active, tproxy := IsEngineActive()
	var checks []domain.DiagnosticCheck
	allOK := true

	addCheck := func(id, label, status, detail string) {
		if status == "error" {
			allOK = false
		}
		checks = append(checks, domain.DiagnosticCheck{
			ID:     id,
			Label:  label,
			Status: status,
			Detail: detail,
		})
	}

	// 1. Active server check
	if st.ProxyMode == "direct" {
		addCheck("server", "Active Server", "ok", "Direct mode active (no remote proxy server required)")
	} else if HasValidActiveNode(st) {
		var activeName, activeEp string
		for _, n := range st.Nodes {
			if n.ID == st.ActiveNode {
				activeName = n.Name
				activeEp = fmt.Sprintf("%s:%d", n.Address, n.Port)
				break
			}
		}
		addCheck("server", "Active Server", "ok", fmt.Sprintf("%s (%s)", activeName, activeEp))
	} else if len(st.Nodes) == 0 {
		addCheck("server", "Active Server", "error", "No servers configured. Add or import a server first.")
	} else {
		addCheck("server", "Active Server", "error", "No active server selected.")
	}

	// 2. Xray binary check
	if info, err := os.Stat(XrayBin); err == nil && !info.IsDir() {
		addCheck("xray_bin", "Xray-core Binary", "ok", fmt.Sprintf("%s (%s)", GetXrayVersion(), XrayBin))
	} else {
		addCheck("xray_bin", "Xray-core Binary", "error", fmt.Sprintf("Missing binary at %s", XrayBin))
	}

	// 3. Proxy stack check
	wantStack := st.EffectiveProxyStack()
	if wantStack == "tun" {
		if !IsHevTunAvailable() {
			addCheck("stack", "TUN Stack (hev-socks5-tunnel)", "error", fmt.Sprintf("Missing binary at %s", HevTunBin))
		} else {
			tunDev := "/dev/tun"
			if _, err := os.Stat(tunDev); err != nil {
				if _, err2 := os.Stat("/dev/net/tun"); err2 == nil {
					tunDev = "/dev/net/tun"
				} else {
					tunDev = ""
				}
			}
			if tunDev == "" {
				addCheck("stack", "TUN Stack (hev-socks5-tunnel)", "warn", "Binary ready, but /dev/tun device not detected")
			} else {
				addCheck("stack", "TUN Stack (hev-socks5-tunnel)", "ok", fmt.Sprintf("Ready (%s, MTU %d)", tunDev, st.EffectiveTunMTU()))
			}
		}
	} else {
		if tproxy {
			addCheck("stack", "Proxy Stack", "ok", "TPROXY (mangle) supported by kernel")
		} else {
			addCheck("stack", "Proxy Stack", "warn", "Kernel TPROXY unavailable; using REDIRECT (nat) fallback")
		}
	}

	// 4. Geo assets check
	geoInfo := GetGeoAssetInfo()
	if geoInfo.GeoIP.Exists && geoInfo.GeoSite.Exists {
		addCheck("geo_assets", "GeoIP & GeoSite Databases", "ok",
			fmt.Sprintf("geoip %s · geosite %s", geoInfo.GeoIP.SizeFormatted, geoInfo.GeoSite.SizeFormatted))
	} else {
		missing := []string{}
		if !geoInfo.GeoIP.Exists {
			missing = append(missing, "geoip.dat")
		}
		if !geoInfo.GeoSite.Exists {
			missing = append(missing, "geosite.dat")
		}
		sev := "warn"
		if st.ProxyMode == "rule" && (st.Geo.IsBypassIran() || st.Geo.IsBypassCN() || st.Geo.IsBlockAds()) {
			sev = "warn"
		}
		addCheck("geo_assets", "GeoIP & GeoSite Databases", sev,
			fmt.Sprintf("Missing %s in %s", strings.Join(missing, ", "), geoInfo.AssetDir))
	}

	// 5. Local ports check
	socksPort := st.EffectiveLocalSocksPort()
	httpPort := st.EffectiveLocalHttpPort()
	if socksPort == httpPort {
		addCheck("ports", "Local Proxy Ports", "error", fmt.Sprintf("SOCKS5 and HTTP cannot share port %d", socksPort))
	} else if !active {
		busy := []string{}
		for label, p := range map[string]int{"SOCKS5": socksPort, "HTTP": httpPort} {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				busy = append(busy, fmt.Sprintf("%s:%d", label, p))
			} else {
				_ = ln.Close()
			}
		}
		if len(busy) > 0 {
			addCheck("ports", "Local Proxy Ports", "warn", fmt.Sprintf("Ports currently in use: %s", strings.Join(busy, ", ")))
		} else {
			addCheck("ports", "Local Proxy Ports", "ok", fmt.Sprintf("SOCKS5 :%d · HTTP :%d available", socksPort, httpPort))
		}
	} else {
		addCheck("ports", "Local Proxy Ports", "ok", fmt.Sprintf("SOCKS5 :%d · HTTP :%d active", socksPort, httpPort))
	}

	// 6. Xray config validation (`xray run -test`)
	rawBase, errBase := os.ReadFile(BaseConfig)
	if errBase != nil {
		rawBase, errBase = os.ReadFile(PersistBaseConfig)
	}
	if errBase != nil {
		rawBase = []byte(domain.DefaultBaseConfigJSON)
	}
	builtCfg, buildErr := xray.BuildRuntimeConfig(rawBase, st, tproxy)
	if buildErr != nil {
		addCheck("config_test", "Xray Config Validation", "error", buildErr.Error())
	} else if _, statErr := os.Stat(XrayBin); statErr != nil {
		addCheck("config_test", "Xray Config Validation", "warn", "Config JSON generated OK (xray binary unavailable for -test)")
	} else {
		tmpPath := filepath.Join(os.TempDir(), fmt.Sprintf("nothing-proxy-diag-%d.json", time.Now().UnixNano()))
		if wErr := os.WriteFile(tmpPath, builtCfg, 0644); wErr != nil {
			addCheck("config_test", "Xray Config Validation", "warn", "Could not stage temp config: "+wErr.Error())
		} else {
			defer os.Remove(tmpPath)
			if _, testErr := RunXrayConfigTest(tmpPath); testErr != nil {
				addCheck("config_test", "Xray Config Validation", "error", testErr.Error())
			} else {
				addCheck("config_test", "Xray Config Validation", "ok", "xray run -test passed")
			}
		}
	}

	return domain.DiagnosticsReport{
		OK:        allOK,
		CheckedAt: time.Now().Format("2006-01-02 15:04:05"),
		Checks:    checks,
	}
}

func handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, RunPreStartDiagnostics())
}
