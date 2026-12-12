package domain

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// DefaultGeoSource identifies the default built-in geo ruleset preset.
var DefaultGeoSource = "chocolate4u"

// SubProfile describes a subscription feed configuration.
type SubProfile struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	URL             string `json:"url"`
	Insecure        bool   `json:"insecure"`
	AutoUpdateHours int    `json:"auto_update_hours"`
	LastUpdate      string `json:"last_update"`
	NodeCount       int    `json:"node_count"`
	Enabled         *bool  `json:"enabled,omitempty"`
	UsedBytes       int64  `json:"used_bytes,omitempty"`
	TotalBytes      int64  `json:"total_bytes,omitempty"`
	ExpireAt        string `json:"expire_at,omitempty"`
	Announcement    string `json:"announcement,omitempty"`
	ClientIdentity  string `json:"client_identity,omitempty"` // "happ", "incy", "custom"
	UserAgent       string `json:"user_agent,omitempty"`
	SendHWID        *bool  `json:"send_hwid,omitempty"`
	SuccessPulls    int    `json:"success_pulls,omitempty"`
	FailedPulls     int    `json:"failed_pulls,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

// BetaReliabilityScore returns Laplace-smoothed pull success rate (unpulled default = 0.50).
func (s SubProfile) BetaReliabilityScore() float64 {
	return float64(s.SuccessPulls+1) / float64(s.SuccessPulls+s.FailedPulls+2)
}

// ReliabilityPercent returns rounded integer percentage of pull reliability (0..100).
func (s SubProfile) ReliabilityPercent() int {
	return int(math.Round(s.BetaReliabilityScore() * 100))
}

// IsEnabled reports whether this subscription participates in auto and batch updates.
func (s SubProfile) IsEnabled() bool {
	if s.Enabled == nil {
		return true
	}
	return *s.Enabled
}

// IsSendHWID reports whether HWID/OS headers are sent when fetching this subscription (defaults to true).
func (s SubProfile) IsSendHWID() bool {
	if s.SendHWID == nil {
		return true
	}
	return *s.SendHWID
}

// EffectiveIdentity returns the normalized client identity preset ("happ", "incy", or "custom").
func (s SubProfile) EffectiveIdentity() string {
	switch strings.ToLower(strings.TrimSpace(s.ClientIdentity)) {
	case "incy":
		return "incy"
	case "custom":
		return "custom"
	default:
		return "happ"
	}
}

// NodeProfile represents a single parsed or manually authored proxy node.
type NodeProfile struct {
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	Protocol     string                 `json:"protocol"`
	Address      string                 `json:"address"`
	Port         int                    `json:"port"`
	Group        string                 `json:"group"` // "sub" or "manual"
	SubID        string                 `json:"sub_id,omitempty"`
	LatencyMs    int                    `json:"latency_ms"`
	PingKind     string                 `json:"ping_kind,omitempty"`  // "url" or "tcp"
	SpeedMbps    float64                `json:"speed_mbps,omitempty"` // Last measured download speed in Mbps
	LastError    string                 `json:"last_error,omitempty"` // Last URL/TCP/speed test error detail
	Favorite     bool                   `json:"favorite,omitempty"`   // User pinned favorite
	ProtocolTier int                    `json:"protocol_tier"`        // Rank 0 (highest) to 6 (lowest)
	Outbound     map[string]interface{} `json:"outbound"`
	FullConfig   map[string]interface{} `json:"full_config,omitempty"` // Optional full provider Xray JSON config
}

// HasFullConfig reports whether this node carries a full provider Xray JSON config.
func (n NodeProfile) HasFullConfig() bool {
	return len(n.FullConfig) > 0
}

// FavoriteKey returns a normalized unique identifier (host:port) for persisting favorites across subscription refreshes.
func FavoriteKey(n NodeProfile) string {
	addr := strings.ToLower(strings.TrimSpace(n.Address))
	if addr == "" || n.Port <= 0 {
		return ""
	}
	return addr + ":" + strconv.Itoa(n.Port)
}

// ProtocolTierForNode assigns a protocol reliability tier:
// 0: VLESS Reality / Vision
// 1: VLESS (TLS/WS/xHTTP/gRPC) / Trojan
// 2: Hysteria2 / Hysteria
// 3: VMess
// 4: Shadowsocks
// 5: WireGuard
// 6: Other/Unknown
func ProtocolTierForNode(n NodeProfile) int {
	proto := strings.ToLower(strings.TrimSpace(n.Protocol))
	switch proto {
	case "vless":
		if ob := n.Outbound; len(ob) > 0 {
			if stream, ok := ob["streamSettings"].(map[string]interface{}); ok {
				if sec, _ := stream["security"].(string); strings.EqualFold(sec, "reality") {
					return 0
				}
			}
			if settings, ok := ob["settings"].(map[string]interface{}); ok {
				if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) > 0 {
					if vnMap, ok := vnext[0].(map[string]interface{}); ok {
						if users, ok := vnMap["users"].([]interface{}); ok && len(users) > 0 {
							if uMap, ok := users[0].(map[string]interface{}); ok {
								flow, _ := uMap["flow"].(string)
								if strings.Contains(strings.ToLower(flow), "vision") {
									return 0
								}
							}
						}
					}
				}
			}
		}
		return 1
	case "trojan":
		return 1
	case "hysteria2", "hy2", "hysteria":
		return 2
	case "vmess":
		return 3
	case "shadowsocks", "ss":
		return 4
	case "wireguard", "wg":
		return 5
	default:
		return 6
	}
}

// DNSConfig stores Nothing Proxy DNS resolvers, per-side query strategies, and port-53 redirect policy.
type DNSConfig struct {
	RemoteDNS           string `json:"remote_dns"`                      // e.g. "tcp://1.1.1.1", "https://dns.google/dns-query"
	DirectDNS           string `json:"direct_dns"`                      // e.g. "1.1.1.1", "10.202.10.202", "77.88.8.8"
	QueryStrategy       string `json:"query_strategy"`                  // Legacy/combined strategy: "UseIPv4", "UseIP", "UseIPv6"
	DirectQueryStrategy string `json:"direct_query_strategy,omitempty"` // "UseIP", "UseIPv4", "UseIPv6"
	RemoteQueryStrategy string `json:"remote_query_strategy,omitempty"` // "UseIP", "UseIPv4", "UseIPv6"
	DNSRedirect         *bool  `json:"dns_redirect,omitempty"`          // Redirect port 53 DNS and reject DoT/DoQ port 853
	NetShieldMode       string `json:"netshield_mode,omitempty"`        // "off", "ads", or "family"
}

// NormalizeNetShieldMode returns normalized NetShield mode ("off", "ads", "family").
func NormalizeNetShieldMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ads":
		return "ads"
	case "family":
		return "family"
	default:
		return "off"
	}
}

// EffectiveNetShieldMode returns the normalized NetShield mode.
func (d DNSConfig) EffectiveNetShieldMode() string {
	return NormalizeNetShieldMode(d.NetShieldMode)
}

// IsValidQueryStrategy reports whether s is a supported Xray DNS query strategy.
func IsValidQueryStrategy(s string) bool {
	switch strings.TrimSpace(s) {
	case "UseIP", "UseIPv4", "UseIPv6":
		return true
	}
	return false
}

// NormalizeQueryStrategy returns s if valid, otherwise fallback.
func NormalizeQueryStrategy(s, fallback string) string {
	trimmed := strings.TrimSpace(s)
	if IsValidQueryStrategy(trimmed) {
		return trimmed
	}
	return fallback
}

// EffectiveDirectQueryStrategy returns the normalized direct DNS query strategy,
// falling back to legacy QueryStrategy and then UseIPv4.
func (d DNSConfig) EffectiveDirectQueryStrategy() string {
	return NormalizeQueryStrategy(d.DirectQueryStrategy, NormalizeQueryStrategy(d.QueryStrategy, "UseIPv4"))
}

// EffectiveRemoteQueryStrategy returns the normalized remote DNS query strategy,
// falling back to legacy QueryStrategy and then UseIPv4.
func (d DNSConfig) EffectiveRemoteQueryStrategy() string {
	return NormalizeQueryStrategy(d.RemoteQueryStrategy, NormalizeQueryStrategy(d.QueryStrategy, "UseIPv4"))
}

// IsDNSRedirect reports whether port 53 DNS hijacking (and DoT/DoQ port 853 blocking) is enabled.
func (d DNSConfig) IsDNSRedirect() bool {
	if d.DNSRedirect == nil {
		return true
	}
	return *d.DNSRedirect
}

// CombinedTopLevelQueryStrategy computes Xray's top-level dns.queryStrategy from direct & remote strategies.
func CombinedTopLevelQueryStrategy(directQS, remoteQS string) string {
	d := NormalizeQueryStrategy(directQS, "UseIPv4")
	r := NormalizeQueryStrategy(remoteQS, "UseIPv4")
	if d == r {
		return d
	}
	// Xray intersects each server's queryStrategy with top-level dns.queryStrategy;
	// UseIP keeps both IPv4 and IPv6 permitted so per-server strategies never conflict.
	return "UseIP"
}

// GeoPreset identifies a bundled GeoIP/GeoSite ruleset repository preset.
type GeoPreset struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Repo       string `json:"repo"`
	GeoIPURL   string `json:"geoip_url"`
	GeoSiteURL string `json:"geosite_url"`
}

// BuiltinGeoPresets lists supported geo ruleset presets.
var BuiltinGeoPresets = []GeoPreset{
	{
		ID:         "chocolate4u",
		Label:      "Iran Rules (Chocolate4U)",
		Repo:       "Chocolate4U/Iran-v2ray-rules",
		GeoIPURL:   "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geoip.dat",
		GeoSiteURL: "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geosite.dat",
	},
	{
		ID:         "fdeghy",
		Label:      "Iran Rules (FDeghy)",
		Repo:       "FDeghy/Iran-v2ray-rules",
		GeoIPURL:   "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/geoip.dat",
		GeoSiteURL: "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/geosite.dat",
	},
	{
		ID:         "loyalsoldier",
		Label:      "Global Rules (Loyalsoldier)",
		Repo:       "Loyalsoldier/v2ray-rules-dat",
		GeoIPURL:   "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
		GeoSiteURL: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
	},
}

// NormalizeGeoPresetID normalizes aliases to canonical preset IDs.
func NormalizeGeoPresetID(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "chocolate4u", "iran":
		return "chocolate4u"
	case "fdeghy":
		return "fdeghy"
	case "loyalsoldier", "v2fly":
		return "loyalsoldier"
	case "custom":
		return "custom"
	}
	return ""
}

// LookupGeoPreset returns the matching GeoPreset if id matches a built-in preset.
func LookupGeoPreset(id string) (GeoPreset, bool) {
	norm := NormalizeGeoPresetID(id)
	for _, p := range BuiltinGeoPresets {
		if p.ID == norm {
			return p, true
		}
	}
	return GeoPreset{}, false
}

// DefaultGeoPreset returns the active default GeoPreset for defaultSource (or Chocolate4U fallback).
func DefaultGeoPreset(defaultSource string) GeoPreset {
	if p, ok := LookupGeoPreset(defaultSource); ok {
		return p
	}
	if p, ok := LookupGeoPreset(DefaultGeoSource); ok {
		return p
	}
	return BuiltinGeoPresets[0]
}

// DetectGeoSourceFromURLs infers the preset ID from GeoIP/GeoSite URLs.
func DetectGeoSourceFromURLs(geoIPURL, geoSiteURL string) string {
	ipTrim := strings.TrimSpace(geoIPURL)
	siteTrim := strings.TrimSpace(geoSiteURL)
	for _, p := range BuiltinGeoPresets {
		if ipTrim == p.GeoIPURL && siteTrim == p.GeoSiteURL {
			return p.ID
		}
	}
	return "custom"
}

// ResolveGeoTargets resolves the effective geo preset ID and download URLs from inputs and current state.
func ResolveGeoTargets(source, geoIPURL, geoSiteURL string, current GeoConfig, defaultSource string) (string, string, string, error) {
	rawSource := strings.TrimSpace(source)
	normSource := NormalizeGeoPresetID(rawSource)
	if rawSource != "" && normSource == "" {
		return "", "", "", fmt.Errorf("invalid geo_source %q (expected chocolate4u, fdeghy, loyalsoldier, or custom)", rawSource)
	}

	ipTrim := strings.TrimSpace(geoIPURL)
	siteTrim := strings.TrimSpace(geoSiteURL)
	def := DefaultGeoPreset(defaultSource)

	if ipTrim == "" && siteTrim == "" {
		if p, ok := LookupGeoPreset(normSource); ok {
			return p.ID, p.GeoIPURL, p.GeoSiteURL, nil
		}
		ipTrim = strings.TrimSpace(current.GeoIPURL)
		siteTrim = strings.TrimSpace(current.GeoSiteURL)
		if ipTrim == "" {
			ipTrim = def.GeoIPURL
		}
		if siteTrim == "" {
			siteTrim = def.GeoSiteURL
		}
		return DetectGeoSourceFromURLs(ipTrim, siteTrim), ipTrim, siteTrim, nil
	}

	if ipTrim == "" {
		if p, ok := LookupGeoPreset(normSource); ok {
			ipTrim = p.GeoIPURL
		} else if strings.TrimSpace(current.GeoIPURL) != "" {
			ipTrim = strings.TrimSpace(current.GeoIPURL)
		} else {
			ipTrim = def.GeoIPURL
		}
	}
	if siteTrim == "" {
		if p, ok := LookupGeoPreset(normSource); ok {
			siteTrim = p.GeoSiteURL
		} else if strings.TrimSpace(current.GeoSiteURL) != "" {
			siteTrim = strings.TrimSpace(current.GeoSiteURL)
		} else {
			siteTrim = def.GeoSiteURL
		}
	}
	return DetectGeoSourceFromURLs(ipTrim, siteTrim), ipTrim, siteTrim, nil
}

// GeoConfig stores geo routing policies, domain strategy/matcher, custom rule lists, and asset URLs.
type GeoConfig struct {
	BypassIran         *bool    `json:"bypass_iran,omitempty"`
	BypassCN           *bool    `json:"bypass_cn,omitempty"`
	BlockAds           *bool    `json:"block_ads,omitempty"`
	DomainStrategy     string   `json:"domain_strategy,omitempty"` // "AsIs", "IPIfNonMatch", "IPOnDemand"
	DomainMatcher      string   `json:"domain_matcher,omitempty"`  // "hybrid", "linear"
	DirectDomains      []string `json:"direct_domains"`
	DirectIPs          []string `json:"direct_ips"`
	ProxyDomains       []string `json:"proxy_domains"`
	ProxyIPs           []string `json:"proxy_ips"`
	BlockDomains       []string `json:"block_domains"`
	BlockIPs           []string `json:"block_ips"`
	GeoSource          string   `json:"geo_source,omitempty"`
	InstalledGeoSource string   `json:"installed_geo_source,omitempty"`
	GeoIPURL           string   `json:"geoip_url"`
	GeoSiteURL         string   `json:"geosite_url"`
	Insecure           bool     `json:"insecure,omitempty"`
	LastGeoUpdate      string   `json:"last_geo_update"`
}

// EffectiveGeoSource detects the configured preset ID from GeoIP/GeoSite URLs.
func (g GeoConfig) EffectiveGeoSource() string {
	return DetectGeoSourceFromURLs(g.GeoIPURL, g.GeoSiteURL)
}

// EffectiveInstalledGeoSource returns the currently installed geo ruleset source ID.
func (g GeoConfig) EffectiveInstalledGeoSource() string {
	return g.EffectiveInstalledGeoSourceFor(DefaultGeoSource)
}

// EffectiveInstalledGeoSourceFor returns the installed geo ruleset source ID using defaultSource fallback.
func (g GeoConfig) EffectiveInstalledGeoSourceFor(defaultSource string) string {
	if norm := NormalizeGeoPresetID(g.InstalledGeoSource); norm != "" {
		return norm
	}
	if strings.TrimSpace(g.LastGeoUpdate) != "" {
		return DetectGeoSourceFromURLs(g.GeoIPURL, g.GeoSiteURL)
	}
	if strings.TrimSpace(g.GeoIPURL) != "" && strings.TrimSpace(g.GeoSiteURL) != "" {
		if detected := DetectGeoSourceFromURLs(g.GeoIPURL, g.GeoSiteURL); detected != "custom" {
			return detected
		}
	}
	return DefaultGeoPreset(defaultSource).ID
}

// IsValidDomainStrategy reports whether s is a valid Xray routing domainStrategy.
func IsValidDomainStrategy(s string) bool {
	switch strings.TrimSpace(s) {
	case "AsIs", "IPIfNonMatch", "IPOnDemand":
		return true
	}
	return false
}

// NormalizeDomainStrategy returns s if valid, otherwise "IPIfNonMatch".
func NormalizeDomainStrategy(s string) string {
	trimmed := strings.TrimSpace(s)
	if IsValidDomainStrategy(trimmed) {
		return trimmed
	}
	return "IPIfNonMatch"
}

// IsValidDomainMatcher reports whether s is a valid Xray routing domainMatcher.
func IsValidDomainMatcher(s string) bool {
	switch strings.TrimSpace(s) {
	case "hybrid", "linear":
		return true
	}
	return false
}

// NormalizeDomainMatcher returns s if valid, otherwise "hybrid".
func NormalizeDomainMatcher(s string) string {
	trimmed := strings.TrimSpace(s)
	if IsValidDomainMatcher(trimmed) {
		return trimmed
	}
	return "hybrid"
}

// EffectiveDomainStrategy returns the routing domainStrategy ("AsIs", "IPIfNonMatch", or "IPOnDemand").
func (g GeoConfig) EffectiveDomainStrategy() string {
	return NormalizeDomainStrategy(g.DomainStrategy)
}

// EffectiveDomainMatcher returns the routing domainMatcher ("hybrid" or "linear").
func (g GeoConfig) EffectiveDomainMatcher() string {
	return NormalizeDomainMatcher(g.DomainMatcher)
}

// IsBypassIran reports whether Iranian domestic traffic bypass is enabled.
func (g GeoConfig) IsBypassIran() bool {
	if g.BypassIran == nil {
		return true
	}
	return *g.BypassIran
}

// IsBypassCN reports whether China mainland traffic bypass is enabled.
func (g GeoConfig) IsBypassCN() bool {
	if g.BypassCN == nil {
		return true
	}
	return *g.BypassCN
}

// IsBlockAds reports whether built-in geosite ad-blocking is enabled.
func (g GeoConfig) IsBlockAds() bool {
	if g.BlockAds == nil {
		return true
	}
	return *g.BlockAds
}

// GeoAssetFile describes metadata for an installed geo database file.
type GeoAssetFile struct {
	Name          string `json:"name"`
	Path          string `json:"path"`
	Exists        bool   `json:"exists"`
	SizeBytes     int64  `json:"size_bytes"`
	SizeFormatted string `json:"size_formatted"`
	ModTime       string `json:"mod_time"`
}

// GeoAssetsStatus describes geoip.dat and geosite.dat status in the asset directory.
type GeoAssetsStatus struct {
	AssetDir string       `json:"asset_dir"`
	GeoIP    GeoAssetFile `json:"geoip"`
	GeoSite  GeoAssetFile `json:"geosite"`
}

// IsValidIPv6Mode reports whether m is a supported IPv6 routing policy.
func IsValidIPv6Mode(m string) bool {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "disable", "bypass", "proxy":
		return true
	}
	return false
}

// NormalizeIPv6Mode normalizes an IPv6 routing policy string, defaulting to "disable".
func NormalizeIPv6Mode(m string) string {
	norm := strings.ToLower(strings.TrimSpace(m))
	if IsValidIPv6Mode(norm) {
		return norm
	}
	return "disable"
}

// IsValidProxyStack reports whether s is a supported transparent proxy data path ("tproxy" or "tun").
func IsValidProxyStack(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tproxy", "tun":
		return true
	}
	return false
}

// NormalizeProxyStack normalizes a proxy stack identifier, defaulting to "tproxy".
func NormalizeProxyStack(s string) string {
	norm := strings.ToLower(strings.TrimSpace(s))
	if IsValidProxyStack(norm) {
		return norm
	}
	return "tproxy"
}

// PanelState holds all persisted daemon, routing, subscription, DNS, geo, and node state.
type PanelState struct {
	ProxyMode          string        `json:"proxy_mode"`            // "rule", "global", "direct"
	ProxyStack         string        `json:"proxy_stack,omitempty"` // "tproxy" (with redirect fallback) or "tun" (hev-socks5-tunnel)
	TunMTU             int           `json:"tun_mtu,omitempty"`     // default 9000 (1280..65535)
	ActiveNode         string        `json:"active_node"`
	SubURL             string        `json:"sub_url"`
	SubInsecure        bool          `json:"sub_insecure"`      // Ignore SSL/TLS cert errors
	AutoUpdateHours    int           `json:"auto_update_hours"` // 0 = disabled
	LastSubUpdate      string        `json:"last_sub_update"`
	Subscriptions      []SubProfile  `json:"subscriptions,omitempty"`
	AppFilterMode      string        `json:"app_filter_mode"` // "whole", "bypass", or "proxy"
	SelectedUIDs       []int         `json:"selected_uids"`
	ForceProxyUIDs     []int         `json:"force_proxy_uids,omitempty"` // UIDs forced through proxy bypassing geo/direct rules
	AppLeakGuard       *bool         `json:"app_leak_guard,omitempty"`   // Block bypassed apps from hitting local SOCKS5/HTTP ports (default true)
	LocalhostProxy     bool          `json:"localhost_proxy"`            // Proxy local device (default true)
	AllowInsecureVless bool          `json:"allow_insecure_vless"`       // Ignore Xray VLESS without TLS/encryption error via local bridge
	AutoStart          *bool         `json:"auto_start,omitempty"`       // Start proxy engine automatically on boot (default true)
	AutoPingEnabled    *bool         `json:"auto_ping_enabled,omitempty"` // Background periodic node latency testing (default true)
	AutoPingMinutes    int           `json:"auto_ping_minutes,omitempty"` // Background ping interval in minutes (default 5, 0 = off)
	IPv6Mode           string        `json:"ipv6_mode,omitempty"`        // "disable", "bypass", or "proxy" (default "disable")
	BlockQUIC          *bool         `json:"block_quic,omitempty"`       // Block UDP port 443 QUIC for proxy reliability (default true)
	OnePlusFix         bool          `json:"oneplus_fix"`                // Strip vendor GMS REJECT/DROP firewall chains on start
	KillSwitch         bool          `json:"kill_switch"`                // Block outbound traffic if proxy stops or drops to prevent IP leaks
	NetworkReapply     *bool         `json:"network_reapply,omitempty"`  // Reapply iptables rules when WAN interface/gateway changes (default true)
	FragmentEnabled    bool          `json:"fragment_enabled,omitempty"`
	FragmentPackets    string        `json:"fragment_packets,omitempty"`  // "tlshello", "1-3", "1-5"
	FragmentLength     string        `json:"fragment_length,omitempty"`   // e.g. "10-20"
	FragmentInterval   string        `json:"fragment_interval,omitempty"` // e.g. "10-20"
	MuxEnabled         bool          `json:"mux_enabled,omitempty"`
	MuxConcurrency     int           `json:"mux_concurrency,omitempty"`      // default 8
	MuxXudpConcurrency int           `json:"mux_xudp_concurrency,omitempty"` // default 8
	MuxQuicPolicy      string        `json:"mux_quic_policy,omitempty"`      // "reject" or "proxy"
	LocalSocksPort     int           `json:"local_socks_port,omitempty"`     // default 10808
	LocalHttpPort      int           `json:"local_http_port,omitempty"`      // default 10809
	LocalProxyLan      bool          `json:"local_proxy_lan,omitempty"`      // bind 0.0.0.0 when true, else 127.0.0.1
	LocalProxyAuth     bool          `json:"local_proxy_auth,omitempty"`     // password auth on SOCKS5/HTTP listeners
	LocalProxyUser     string        `json:"local_proxy_user,omitempty"`     // default "nothing"
	LocalProxyPass     string        `json:"local_proxy_pass,omitempty"`
	DelayTestURL       string        `json:"delay_test_url,omitempty"`   // default https://www.gstatic.com/generate_204
	SpeedTestURL       string        `json:"speed_test_url,omitempty"`   // default https://speed.cloudflare.com/__down?bytes=10000000
	PingConcurrency    int           `json:"ping_concurrency,omitempty"` // default 4 (1..20)
	SubSendHWID        *bool         `json:"sub_send_hwid,omitempty"`    // default true
	FavoriteKeys       []string      `json:"favorite_keys,omitempty"`    // host:port identifiers of favorite nodes
	BypassIPs          []string      `json:"bypass_ips,omitempty"`       // Custom IP/CIDR rules routed directly
	DNS                DNSConfig     `json:"dns"`
	Geo                GeoConfig     `json:"geo"`
	Nodes              []NodeProfile `json:"nodes"`
}

// IsAutoStart reports whether boot auto-start is enabled (defaults to true).
func (p PanelState) IsAutoStart() bool {
	if p.AutoStart == nil {
		return true
	}
	return *p.AutoStart
}

// IsBlockQUIC reports whether QUIC UDP/443 blocking is enabled (defaults to true).
func (p PanelState) IsBlockQUIC() bool {
	if p.BlockQUIC == nil {
		return true
	}
	return *p.BlockQUIC
}

// IsNetworkReapply reports whether auto rule reapply on network switches is enabled (defaults to true).
func (p PanelState) IsNetworkReapply() bool {
	if p.NetworkReapply == nil {
		return true
	}
	return *p.NetworkReapply
}

// IsSubSendHWID reports whether HWID/OS headers are sent globally during subscription fetches (defaults to true).
func (p PanelState) IsSubSendHWID() bool {
	if p.SubSendHWID == nil {
		return true
	}
	return *p.SubSendHWID
}

// EffectiveProxyStack returns "tproxy" or "tun".
func (p PanelState) EffectiveProxyStack() string {
	return NormalizeProxyStack(p.ProxyStack)
}

// EffectiveTunMTU returns clamped TUN MTU (1280..65535), defaulting to 9000.
func (p PanelState) EffectiveTunMTU() int {
	if p.TunMTU >= 1280 && p.TunMTU <= 65535 {
		return p.TunMTU
	}
	return 9000
}

// IsAutoPingEnabled reports whether periodic background node pinging is enabled (defaults to true).
func (p PanelState) IsAutoPingEnabled() bool {
	if p.AutoPingEnabled == nil {
		return true
	}
	return *p.AutoPingEnabled
}

// EffectiveAutoPingMinutes returns the background ping interval in minutes (1..120, default 5).
func (p PanelState) EffectiveAutoPingMinutes() int {
	if p.AutoPingMinutes >= 1 && p.AutoPingMinutes <= 120 {
		return p.AutoPingMinutes
	}
	return 5
}

// IsAppLeakGuard reports whether bypassed apps are blocked from reaching local SOCKS5/HTTP ports (defaults to true).
func (p PanelState) IsAppLeakGuard() bool {
	if p.AppLeakGuard == nil {
		return true
	}
	return *p.AppLeakGuard
}

// EffectiveIPv6Mode returns the normalized IPv6 routing policy ("disable", "bypass", or "proxy").
func (p PanelState) EffectiveIPv6Mode() string {
	return NormalizeIPv6Mode(p.IPv6Mode)
}

// EffectiveLocalSocksPort returns the configured SOCKS5 port (1..65535), defaulting to 10808.
func (p PanelState) EffectiveLocalSocksPort() int {
	if p.LocalSocksPort >= 1 && p.LocalSocksPort <= 65535 {
		return p.LocalSocksPort
	}
	return 10808
}

// EffectiveLocalHttpPort returns the configured HTTP proxy port (1..65535), defaulting to 10809.
func (p PanelState) EffectiveLocalHttpPort() int {
	if p.LocalHttpPort >= 1 && p.LocalHttpPort <= 65535 {
		return p.LocalHttpPort
	}
	return 10809
}

// EffectiveLocalProxyListen returns "0.0.0.0" when LAN access is enabled, otherwise "127.0.0.1".
func (p PanelState) EffectiveLocalProxyListen() string {
	if p.LocalProxyLan {
		return "0.0.0.0"
	}
	return "127.0.0.1"
}

// EffectiveLocalProxyUser returns the configured proxy auth username, defaulting to "nothing".
func (p PanelState) EffectiveLocalProxyUser() string {
	if u := strings.TrimSpace(p.LocalProxyUser); u != "" {
		return u
	}
	return "nothing"
}

// EffectiveFragmentPackets returns the normalized TLS fragment packet selector ("tlshello", "1-3", or "1-5").
func (p PanelState) EffectiveFragmentPackets() string {
	switch strings.ToLower(strings.TrimSpace(p.FragmentPackets)) {
	case "1-3", "1-5":
		return strings.ToLower(strings.TrimSpace(p.FragmentPackets))
	default:
		return "tlshello"
	}
}

// EffectiveFragmentLength returns the TLS fragment byte length range, defaulting to "10-20".
func (p PanelState) EffectiveFragmentLength() string {
	if v := strings.TrimSpace(p.FragmentLength); v != "" {
		return v
	}
	return "10-20"
}

// EffectiveFragmentInterval returns the TLS fragment interval ms range, defaulting to "10-20".
func (p PanelState) EffectiveFragmentInterval() string {
	if v := strings.TrimSpace(p.FragmentInterval); v != "" {
		return v
	}
	return "10-20"
}

// EffectiveMuxConcurrency returns Mux concurrency (clamped 1..1024, or -1 if explicitly disabled; defaults to 8).
func (p PanelState) EffectiveMuxConcurrency() int {
	if p.MuxConcurrency == -1 {
		return -1
	}
	if p.MuxConcurrency >= 1 && p.MuxConcurrency <= 1024 {
		return p.MuxConcurrency
	}
	return 8
}

// EffectiveMuxXudpConcurrency returns Mux XUDP concurrency (1..1024), defaulting to 8.
func (p PanelState) EffectiveMuxXudpConcurrency() int {
	if p.MuxXudpConcurrency >= 1 && p.MuxXudpConcurrency <= 1024 {
		return p.MuxXudpConcurrency
	}
	return 8
}

// EffectiveMuxQuicPolicy returns the Mux XUDP QUIC policy ("reject" or "proxy"), defaulting to "reject".
func (p PanelState) EffectiveMuxQuicPolicy() string {
	if strings.EqualFold(strings.TrimSpace(p.MuxQuicPolicy), "proxy") {
		return "proxy"
	}
	return "reject"
}

// EffectiveDelayTestURL returns the HTTP 204 delay probe URL.
func (p PanelState) EffectiveDelayTestURL() string {
	if u := strings.TrimSpace(p.DelayTestURL); u != "" {
		return u
	}
	return "https://www.gstatic.com/generate_204"
}

// EffectiveSpeedTestURL returns the download speed benchmark URL.
func (p PanelState) EffectiveSpeedTestURL() string {
	if u := strings.TrimSpace(p.SpeedTestURL); u != "" {
		return u
	}
	return "https://speed.cloudflare.com/__down?bytes=10000000"
}

// EffectivePingConcurrency returns clamped batch ping concurrency (1..20, default 4).
func (p PanelState) EffectivePingConcurrency() int {
	if p.PingConcurrency >= 1 && p.PingConcurrency <= 20 {
		return p.PingConcurrency
	}
	if p.PingConcurrency > 20 {
		return 20
	}
	return 4
}

// BackupBundle represents a full JSON export of panel state and base Xray configuration.
type BackupBundle struct {
	Format        string          `json:"format"`
	Version       int             `json:"version"`
	CreatedAt     string          `json:"created_at"`
	ModuleVersion string          `json:"module_version,omitempty"`
	State         *PanelState     `json:"state,omitempty"`
	Config        json.RawMessage `json:"config,omitempty"`
}

// NodeEditRequest describes a node CRUD, URI import/export, or full-editor payload.
type NodeEditRequest struct {
	Action                string                 `json:"action"` // "import", "select", "delete", "bulk_delete", "edit", "update", "create", "add", "parse_uri", "export_uri"
	IDs                   []string               `json:"ids,omitempty"`
	URI                   string                 `json:"uri"`
	ID                    string                 `json:"id"`
	Name                  string                 `json:"name"`
	Protocol              string                 `json:"protocol"`
	Address               string                 `json:"address"`
	Port                  int                    `json:"port"`
	UUID                  string                 `json:"uuid"`
	Flow                  string                 `json:"flow"`
	Encryption            string                 `json:"encryption"`
	AlterID               int                    `json:"alter_id"`
	VmessSecurity         string                 `json:"vmess_security"`
	Password              string                 `json:"password"`
	SSMethod              string                 `json:"ss_method"`
	Network               string                 `json:"network"`
	Host                  string                 `json:"host"`
	Path                  string                 `json:"path"`
	XhttpMode             string                 `json:"xhttp_mode"`
	ServiceName           string                 `json:"service_name"`
	GrpcMultiMode         bool                   `json:"grpc_multi_mode"`
	GrpcAuthority         string                 `json:"grpc_authority"`
	TcpHeaderType         string                 `json:"tcp_header_type"`
	KcpHeaderType         string                 `json:"kcp_header_type"`
	KcpSeed               string                 `json:"kcp_seed"`
	Security              string                 `json:"security"`
	SNI                   string                 `json:"sni"`
	Fingerprint           string                 `json:"fp"`
	ALPN                  string                 `json:"alpn"`
	AllowInsecure         *bool                  `json:"allow_insecure,omitempty"`
	PinnedSha256          string                 `json:"pinned_sha256"`
	RealityPBK            string                 `json:"pbk"`
	RealitySID            string                 `json:"sid"`
	RealitySPX            string                 `json:"spx"`
	HyUp                  string                 `json:"hy_up"`
	HyDown                string                 `json:"hy_down"`
	HyObfsType            string                 `json:"obfs_type"`
	HyObfsPass            string                 `json:"obfs_password"`
	WgSecretKey           string                 `json:"wg_secret_key"`
	WgPublicKey           string                 `json:"wg_public_key"`
	WgPreSharedKey        string                 `json:"wg_pre_shared_key"`
	WgLocalAddress        string                 `json:"wg_local_address"`
	WgAllowedIPs          string                 `json:"wg_allowed_ips"`
	WgReserved            string                 `json:"wg_reserved"`
	WgMTU                 int                    `json:"wg_mtu"`
	WgKeepAlive           int                    `json:"wg_keep_alive"`
	WgNoKernelTun         *bool                  `json:"wg_no_kernel_tun,omitempty"`
	SockoptDomainStrategy *string                `json:"sockopt_domain_strategy,omitempty"`
	Activate              bool                   `json:"activate"`
	FullEdit              bool                   `json:"full_edit"`
	Outbound              map[string]interface{} `json:"outbound,omitempty"`
}

// TargetStatus describes reachability and latency for a single probe endpoint.
type TargetStatus struct {
	Reachable bool   `json:"reachable"`
	LatencyMs int    `json:"latency_ms"`
	Status    string `json:"status,omitempty"`
}

// ConnectivityStatus reports live Google and GitHub direct/proxy probe status.
type ConnectivityStatus struct {
	Google TargetStatus `json:"google"`
	Github TargetStatus `json:"github"`
}

// XrayUpdateStatus describes installed vs latest GitHub release version and update result.
type XrayUpdateStatus struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	DownloadURL     string `json:"download_url,omitempty"`
	CheckedAt       string `json:"checked_at,omitempty"`
	Updated         bool   `json:"updated,omitempty"`
	Restarted       bool   `json:"restarted,omitempty"`
}

// AndroidApp represents an installed package name, Android UID, and user profile ID.
type AndroidApp struct {
	Package string `json:"package"`
	UID     int    `json:"uid"`
	UserID  int    `json:"user_id,omitempty"`
	Label   string `json:"label,omitempty"`
}

// DiagnosticCheck describes a single pre-start or runtime health check item.
type DiagnosticCheck struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"` // "ok", "warn", "error"
	Detail string `json:"detail"`
}

// DiagnosticsReport aggregates pre-start checks for Xray config, geo assets, TUN binary, and ports.
type DiagnosticsReport struct {
	OK        bool              `json:"ok"`
	CheckedAt string            `json:"checked_at"`
	Checks    []DiagnosticCheck `json:"checks"`
}

// TrafficStats holds real-time WAN RX/TX speeds and cumulative session counters.
type TrafficStats struct {
	RxBps      float64  `json:"rx_bps"`
	TxBps      float64  `json:"tx_bps"`
	RxSpeedStr string   `json:"rx_speed_str"`
	TxSpeedStr string   `json:"tx_speed_str"`
	RxTotal    uint64   `json:"rx_total"`
	TxTotal    uint64   `json:"tx_total"`
	RxTotalStr string   `json:"rx_total_str"`
	TxTotalStr string   `json:"tx_total_str"`
	Interfaces []string `json:"interfaces"`
	Available  bool     `json:"available"`
}

// TetherInterface describes an active Wi-Fi hotspot or USB tethering network interface.
type TetherInterface struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // "hotspot" or "usb"
	IP          string `json:"ip,omitempty"`
	Up          bool   `json:"up"`
	ClientCount int    `json:"client_count"`
}

// TetherClient describes a single device connected via Wi-Fi hotspot or USB tethering.
type TetherClient struct {
	IP           string   `json:"ip"`
	IPv6         string   `json:"ipv6,omitempty"`
	MAC          string   `json:"mac,omitempty"`
	Hostname     string   `json:"hostname,omitempty"`
	Interface    string   `json:"interface"`
	Type         string   `json:"type"`   // "hotspot" or "usb"
	State        string   `json:"state"`  // Kernel/neighbor state (REACHABLE, STALE, ARP, LEASE, HOSTAPD)
	Status       string   `json:"status"` // Normalized status: "Active", "Idle", or "Lease"
	Sources      []string `json:"sources"`
	LeaseExpires string   `json:"lease_expires,omitempty"`
}

// TetherClientsSnapshot aggregates active tethering interfaces and discovered connected clients.
type TetherClientsSnapshot struct {
	Interfaces   []TetherInterface `json:"interfaces"`
	Clients      []TetherClient    `json:"clients"`
	HotspotCount int               `json:"hotspot_count"`
	USBCount     int               `json:"usb_count"`
	TotalCount   int               `json:"total_count"`
	ScannedAt    string            `json:"scanned_at"`
}

// DailyUsage records aggregate proxy RX and TX bytes for a specific calendar day (YYYY-MM-DD).
type DailyUsage struct {
	Date    string `json:"date"`
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// SessionRecord logs details of an individual proxy session.
type SessionRecord struct {
	ID          string `json:"id"`
	StartedAt   string `json:"started_at"`
	EndedAt     string `json:"ended_at,omitempty"`
	DurationSec int64  `json:"duration_sec"`
	NodeName    string `json:"node_name"`
	ProxyMode   string `json:"proxy_mode"`
	Stack       string `json:"stack"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxBytes     uint64 `json:"tx_bytes"`
}

// UsageStoreData defines the persisted JSON schema stored in usage.json.
type UsageStoreData struct {
	Daily    []DailyUsage    `json:"daily"`
	Sessions []SessionRecord `json:"sessions"`
}

// UsageSummary aggregates daily, weekly, and monthly totals alongside history for UI display.
type UsageSummary struct {
	TodayRx  uint64          `json:"today_rx"`
	TodayTx  uint64          `json:"today_tx"`
	WeekRx   uint64          `json:"week_rx"`
	WeekTx   uint64          `json:"week_tx"`
	MonthRx  uint64          `json:"month_rx"`
	MonthTx  uint64          `json:"month_tx"`
	Daily    []DailyUsage    `json:"daily"`
	Sessions []SessionRecord `json:"sessions"`
}

// PrivateDNSStatus reports Android system Private DNS state and possible interception conflicts.
type PrivateDNSStatus struct {
	Available bool   `json:"available"`
	Mode      string `json:"mode"`
	Specifier string `json:"specifier"`
	Conflict  bool   `json:"conflict"`
	Message   string `json:"message"`
}

