package xray

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"strings"

	"nothing-proxy/internal/domain"
	"nothing-proxy/internal/protocol"
)

// AllocateFreeLoopbackPort finds the lowest unused loopback TCP+UDP port starting at start.
func AllocateFreeLoopbackPort(start int, used map[int]bool) int {
	for p := start; p < 65000; p++ {
		if used[p] {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		_ = ln.Close()
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		_ = pc.Close()
		return p
	}
	return start
}

// BuildRuntimeConfig merges rawBase config.json with panel state to produce Xray's runtime JSON config.
func BuildRuntimeConfig(rawBase []byte, st domain.PanelState, tproxySupported bool) ([]byte, error) {
	var cfg map[string]interface{}
	if err := json.Unmarshal(rawBase, &cfg); err != nil {
		return nil, fmt.Errorf("invalid base config.json: %v", err)
	}

	remoteDNS := strings.TrimSpace(st.DNS.RemoteDNS)
	if remoteDNS == "" {
		remoteDNS = "tcp://1.1.1.1"
	}
	directDNS := strings.TrimSpace(st.DNS.DirectDNS)
	if directDNS == "" {
		directDNS = "1.1.1.1"
	}
	directQueryStrategy := st.DNS.EffectiveDirectQueryStrategy()
	remoteQueryStrategy := st.DNS.EffectiveRemoteQueryStrategy()
	queryStrategy := domain.CombinedTopLevelQueryStrategy(directQueryStrategy, remoteQueryStrategy)

	activeNode, hasActive := findActiveNode(st)
	activeNodeDomain, activeNodeIP := resolveActiveNodeHost(st)
	defaultOutbound := "proxy"
	if st.ActiveNode == "" || st.ProxyMode == "direct" {
		defaultOutbound = "direct"
	}

	usingFullConfig := hasActive && activeNode.HasFullConfig() && st.ProxyMode != "direct"
	var fullConfigPrimaryTag string
	if usingFullConfig {
		cfg, fullConfigPrimaryTag = mergeProviderFullConfig(cfg, activeNode.FullConfig)
		if fullConfigPrimaryTag != "" && defaultOutbound == "proxy" {
			defaultOutbound = fullConfigPrimaryTag
		}
	} else {
		injectActiveProxyOutbound(cfg, st)
	}

	ensureOutboundMarksAndStrategies(cfg, directQueryStrategy)
	usedInboundPorts := configureInbounds(cfg, st, tproxySupported)

	var bridgeRules []interface{}
	var extraDirectDomains, extraDirectIPs []string
	if st.AllowInsecureVless {
		bridgeRules, extraDirectDomains, extraDirectIPs = configureVlessSecurityBridges(
			cfg, usedInboundPorts, activeNodeDomain, activeNodeIP,
		)
	}

	bootstrapDomains, directDomains, subHosts := collectDirectAndSubHosts(st, activeNodeDomain, extraDirectDomains)
	directHost := domain.ExtractHost(directDNS)
	remoteHost := domain.ExtractHost(remoteDNS)

	if !usingFullConfig || cfg["dns"] == nil {
		cfg["dns"] = buildDNSConfig(
			cfg, st, defaultOutbound, remoteDNS, directDNS, remoteHost,
			directQueryStrategy, remoteQueryStrategy, queryStrategy, bootstrapDomains, directDomains,
		)
	}

	rules := append([]interface{}{}, bridgeRules...)
	if len(st.ForceProxyUIDs) > 0 && st.ProxyMode != "direct" {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"force-proxy-in"},
			"outboundTag": defaultOutbound,
		})
	}
	rules = appendBaseDNSAndBypassRules(
		rules, cfg, st, defaultOutbound, remoteDNS, remoteHost, directHost,
		activeNodeDomain, activeNodeIP, extraDirectDomains, extraDirectIPs, subHosts,
	)
	if !usingFullConfig {
		rules = appendModeRoutingRules(rules, st, defaultOutbound)
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"network":     "tcp,udp",
			"outboundTag": defaultOutbound,
		})
	}

	routing, _ := cfg["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		cfg["routing"] = routing
	}
	if _, hasDS := routing["domainStrategy"]; !usingFullConfig || !hasDS {
		routing["domainStrategy"] = st.Geo.EffectiveDomainStrategy()
	}
	if _, hasDM := routing["domainMatcher"]; !usingFullConfig || !hasDM {
		routing["domainMatcher"] = st.Geo.EffectiveDomainMatcher()
	}
	routing["rules"] = rules

	return json.MarshalIndent(cfg, "", "  ")
}

func findActiveNode(st domain.PanelState) (domain.NodeProfile, bool) {
	if st.ActiveNode == "" {
		return domain.NodeProfile{}, false
	}
	for _, n := range st.Nodes {
		if n.ID == st.ActiveNode {
			return n, true
		}
	}
	return domain.NodeProfile{}, false
}

// mergeProviderFullConfig starts from a provider's complete Xray JSON config while retaining
// Nothing Proxy's base inbounds and ensuring direct/block/dns-out outbounds exist.
func mergeProviderFullConfig(baseCfg, providerCfg map[string]interface{}) (map[string]interface{}, string) {
	merged := domain.DeepCloneMap(providerCfg)
	if baseInbounds, ok := baseCfg["inbounds"]; ok {
		merged["inbounds"] = baseInbounds
	}
	if _, hasLog := merged["log"]; !hasLog {
		if baseLog, ok := baseCfg["log"]; ok {
			merged["log"] = baseLog
		}
	}

	outbounds, _ := merged["outbounds"].([]interface{})
	hasDirect := false
	hasBlock := false
	hasDNSOut := false
	primaryProxyTag := ""

	for _, item := range outbounds {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		tag, _ := ob["tag"].(string)
		proto, _ := ob["protocol"].(string)
		switch tag {
		case "direct":
			hasDirect = true
		case "block":
			hasBlock = true
		case "dns-out":
			hasDNSOut = true
		}
		if primaryProxyTag == "" && proto != "freedom" && proto != "blackhole" && proto != "dns" && tag != "" {
			primaryProxyTag = tag
		}
	}
	if !hasDirect {
		outbounds = append(outbounds, map[string]interface{}{
			"tag":      "direct",
			"protocol": "freedom",
			"streamSettings": map[string]interface{}{
				"sockopt": map[string]interface{}{"mark": domain.BypassMark},
			},
		})
	}
	if !hasBlock {
		outbounds = append(outbounds, map[string]interface{}{
			"tag":      "block",
			"protocol": "blackhole",
		})
	}
	if !hasDNSOut {
		outbounds = append(outbounds, map[string]interface{}{
			"tag":      "dns-out",
			"protocol": "dns",
		})
	}
	merged["outbounds"] = outbounds
	return merged, primaryProxyTag
}

func resolveActiveNodeHost(st domain.PanelState) (domainName, ipStr string) {
	for _, n := range st.Nodes {
		if n.ID != st.ActiveNode {
			continue
		}
		addr := strings.TrimSpace(n.Address)
		if net.ParseIP(addr) != nil {
			return "", addr
		}
		return addr, ""
	}
	return "", ""
}

func injectActiveProxyOutbound(cfg map[string]interface{}, st domain.PanelState) {
	if st.ActiveNode == "" {
		return
	}
	for _, n := range st.Nodes {
		if n.ID != st.ActiveNode || n.Outbound == nil {
			continue
		}
		outCopy := domain.DeepCloneMap(n.Outbound)
		outCopy["tag"] = "proxy"

		normProto := protocol.NormalizeNodeProtocol(n.Protocol)
		supportsMuxAndFrag := normProto != "wireguard" && normProto != "hysteria" && normProto != "hysteria2"

		if supportsMuxAndFrag && st.MuxEnabled {
			muxObj := map[string]interface{}{
				"enabled":     true,
				"concurrency": st.EffectiveMuxConcurrency(),
			}
			if xudp := st.EffectiveMuxXudpConcurrency(); xudp > 0 {
				muxObj["xudpConcurrency"] = xudp
				muxObj["xudpProxyUDP443"] = st.EffectiveMuxQuicPolicy()
			}
			outCopy["mux"] = muxObj
		}

		var fragmentOB map[string]interface{}
		if supportsMuxAndFrag && st.FragmentEnabled {
			ss, _ := outCopy["streamSettings"].(map[string]interface{})
			if ss == nil {
				ss = map[string]interface{}{}
				outCopy["streamSettings"] = ss
			}
			sockopt, _ := ss["sockopt"].(map[string]interface{})
			if sockopt == nil {
				sockopt = map[string]interface{}{}
				ss["sockopt"] = sockopt
			}
			sockopt["dialerProxy"] = "fragment"

			fragmentOB = map[string]interface{}{
				"tag":      "fragment",
				"protocol": "freedom",
				"settings": map[string]interface{}{
					"fragment": map[string]interface{}{
						"packets":  st.EffectiveFragmentPackets(),
						"length":   st.EffectiveFragmentLength(),
						"interval": st.EffectiveFragmentInterval(),
					},
				},
				"streamSettings": map[string]interface{}{
					"sockopt": map[string]interface{}{
						"mark": domain.BypassMark,
					},
				},
			}
		}

		var filtered []interface{}
		if outbounds, ok := cfg["outbounds"].([]interface{}); ok {
			replaced := false
			for _, item := range outbounds {
				ob, ok := item.(map[string]interface{})
				if !ok {
					continue
				}
				tag, _ := ob["tag"].(string)
				if tag == "fragment" {
					continue
				}
				if tag == "proxy" {
					filtered = append(filtered, outCopy)
					replaced = true
					continue
				}
				filtered = append(filtered, ob)
			}
			if !replaced {
				filtered = append([]interface{}{outCopy}, filtered...)
			}
		} else {
			filtered = []interface{}{outCopy}
		}
		if fragmentOB != nil {
			filtered = append(filtered, fragmentOB)
		}
		cfg["outbounds"] = filtered
		return
	}
}

func ensureOutboundMarksAndStrategies(cfg map[string]interface{}, directQueryStrategy string) {
	outbounds, ok := cfg["outbounds"].([]interface{})
	if !ok {
		return
	}
	for _, item := range outbounds {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		tag, _ := ob["tag"].(string)
		proto, _ := ob["protocol"].(string)
		if proto == "blackhole" || proto == "dns" || tag == "block" || tag == "dns-out" {
			continue
		}
		ss, _ := ob["streamSettings"].(map[string]interface{})
		if ss == nil {
			ss = map[string]interface{}{}
			ob["streamSettings"] = ss
		}
		sockopt, _ := ss["sockopt"].(map[string]interface{})
		if sockopt == nil {
			sockopt = map[string]interface{}{}
			ss["sockopt"] = sockopt
		}
		sockopt["mark"] = domain.BypassMark

		if proto == "freedom" || tag == "direct" || tag == "fragment" {
			if settings, ok := ob["settings"].(map[string]interface{}); ok {
				if ds, ok := settings["domainStrategy"].(string); ok && ds != "" {
					sockopt["domainStrategy"] = ds
					delete(settings, "domainStrategy")
				}
			}
			if tag == "direct" || tag == "fragment" || sockopt["domainStrategy"] == nil || sockopt["domainStrategy"] == "" {
				sockopt["domainStrategy"] = directQueryStrategy
			}
		}
	}
}

func standardSniffingConfig() map[string]interface{} {
	return map[string]interface{}{
		"enabled":      true,
		"destOverride": []string{"http", "tls", "quic"},
		"metadataOnly": false,
		"routeOnly":    true,
	}
}

func configureInbounds(cfg map[string]interface{}, st domain.PanelState, tproxySupported bool) map[int]bool {
	socksPort := st.EffectiveLocalSocksPort()
	httpPort := st.EffectiveLocalHttpPort()
	proxyListen := st.EffectiveLocalProxyListen()
	useAuth := st.LocalProxyAuth && strings.TrimSpace(st.LocalProxyPass) != ""
	proxyUser := st.EffectiveLocalProxyUser()

	usedPorts := map[int]bool{
		1053:              true,
		domain.TproxyPort: true,
		socksPort:         true,
		httpPort:          true,
	}
	inbounds, ok := cfg["inbounds"].([]interface{})
	if !ok {
		return usedPorts
	}
	hasSocks := false
	hasHttp := false
	hasDNSIn := false

	applySocksConfig := func(inb map[string]interface{}) {
		inb["listen"] = proxyListen
		inb["port"] = socksPort
		inb["sniffing"] = standardSniffingConfig()
		settings, _ := inb["settings"].(map[string]interface{})
		if settings == nil {
			settings = map[string]interface{}{}
			inb["settings"] = settings
		}
		settings["udp"] = true
		if useAuth {
			settings["auth"] = "password"
			settings["accounts"] = []map[string]string{{"user": proxyUser, "pass": st.LocalProxyPass}}
		} else {
			settings["auth"] = "noauth"
			delete(settings, "accounts")
		}
	}

	applyHttpConfig := func(inb map[string]interface{}) {
		inb["listen"] = proxyListen
		inb["port"] = httpPort
		inb["protocol"] = "http"
		inb["sniffing"] = standardSniffingConfig()
		settings, _ := inb["settings"].(map[string]interface{})
		if settings == nil {
			settings = map[string]interface{}{}
			inb["settings"] = settings
		}
		if useAuth {
			settings["accounts"] = []map[string]string{{"user": proxyUser, "pass": st.LocalProxyPass}}
		} else {
			delete(settings, "accounts")
		}
	}

	for _, item := range inbounds {
		inb, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if p := domain.JSONIntValue(inb["port"]); p > 0 {
			usedPorts[p] = true
		}
		tag, _ := inb["tag"].(string)
		switch tag {
		case "socks-in":
			hasSocks = true
			applySocksConfig(inb)
		case "http-in":
			hasHttp = true
			applyHttpConfig(inb)
		case "tproxy-in":
			inb["listen"] = "0.0.0.0"
			inb["sniffing"] = standardSniffingConfig()
			ss, _ := inb["streamSettings"].(map[string]interface{})
			if ss == nil {
				ss = map[string]interface{}{}
				inb["streamSettings"] = ss
			}
			sockopt, _ := ss["sockopt"].(map[string]interface{})
			if sockopt == nil {
				sockopt = map[string]interface{}{}
				ss["sockopt"] = sockopt
			}
			if tproxySupported {
				sockopt["tproxy"] = "tproxy"
			} else {
				sockopt["tproxy"] = "redirect"
			}
		case "dns-in":
			hasDNSIn = true
		}
	}
	if !hasSocks {
		sIn := map[string]interface{}{
			"tag":      "socks-in",
			"protocol": "socks",
		}
		applySocksConfig(sIn)
		inbounds = append(inbounds, sIn)
	}
	if !hasHttp {
		hIn := map[string]interface{}{
			"tag":      "http-in",
			"protocol": "http",
		}
		applyHttpConfig(hIn)
		inbounds = append(inbounds, hIn)
	}
	if !hasDNSIn {
		inbounds = append(inbounds, map[string]interface{}{
			"tag":      "dns-in",
			"listen":   "0.0.0.0",
			"port":     1053,
			"protocol": "dokodemo-door",
			"settings": map[string]interface{}{
				"network": "tcp,udp",
				"address": "1.1.1.1",
				"port":    53,
			},
		})
	}
	if len(st.ForceProxyUIDs) > 0 {
		usedPorts[domain.ForceProxyPort] = true
		tproxyMode := "redirect"
		if tproxySupported {
			tproxyMode = "tproxy"
		}
		inbounds = append(inbounds, map[string]interface{}{
			"tag":      "force-proxy-in",
			"listen":   "0.0.0.0",
			"port":     domain.ForceProxyPort,
			"protocol": "dokodemo-door",
			"settings": map[string]interface{}{
				"network":        "tcp,udp",
				"followRedirect": true,
			},
			"sniffing": standardSniffingConfig(),
			"streamSettings": map[string]interface{}{
				"sockopt": map[string]interface{}{
					"tproxy": tproxyMode,
				},
			},
		})
	}
	cfg["inbounds"] = inbounds
	return usedPorts
}

func configureVlessSecurityBridges(
	cfg map[string]interface{},
	usedPorts map[int]bool,
	activeNodeDomain, activeNodeIP string,
) (bridgeRules []interface{}, extraDirectDomains, extraDirectIPs []string) {
	outbounds, ok := cfg["outbounds"].([]interface{})
	if !ok {
		return nil, nil, nil
	}
	var bridgeInbounds []interface{}
	nextBridgePort := 10819

	for _, item := range outbounds {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		origHost, dialAddr, dialPort, needs := protocol.VlessOutboundNeedsSecurityBypass(ob)
		if !needs {
			continue
		}
		bridgePort := AllocateFreeLoopbackPort(nextBridgePort, usedPorts)
		usedPorts[bridgePort] = true
		nextBridgePort = bridgePort + 1

		protocol.PreserveVlessTransportHost(ob, origHost)
		protocol.RewriteVlessOutboundTarget(ob, "127.0.0.1", bridgePort)

		bridgeTag := fmt.Sprintf("vless-plain-bridge-%d", len(bridgeInbounds))
		bridgeInbounds = append(bridgeInbounds, map[string]interface{}{
			"tag":      bridgeTag,
			"listen":   "127.0.0.1",
			"port":     bridgePort,
			"protocol": "dokodemo-door",
			"settings": map[string]interface{}{
				"network": "tcp,udp",
				"address": dialAddr,
				"port":    dialPort,
			},
		})
		bridgeRules = append(bridgeRules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{bridgeTag},
			"outboundTag": "direct",
		})

		if net.ParseIP(dialAddr) == nil {
			if dialAddr != activeNodeDomain {
				extraDirectDomains = append(extraDirectDomains, dialAddr)
			}
		} else if dialAddr != activeNodeIP {
			extraDirectIPs = append(extraDirectIPs, dialAddr)
		}

		tag, _ := ob["tag"].(string)
		log.Printf("[nothing-proxy] VLESS TLS/encryption bypass enabled for outbound %q (%s:%d -> 127.0.0.1:%d)", tag, dialAddr, dialPort, bridgePort)
	}

	if len(bridgeInbounds) > 0 {
		if inbList, ok := cfg["inbounds"].([]interface{}); ok {
			cfg["inbounds"] = append(inbList, bridgeInbounds...)
		} else {
			cfg["inbounds"] = bridgeInbounds
		}
	}
	return bridgeRules, extraDirectDomains, extraDirectIPs
}

func collectDirectAndSubHosts(
	st domain.PanelState,
	activeNodeDomain string,
	extraDirectDomains []string,
) (bootstrapDomains, directDomains, subHosts []string) {
	for _, d := range st.Geo.DirectDomains {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			bootstrapDomains = append(bootstrapDomains, trimmed)
		}
	}
	if activeNodeDomain != "" {
		bootstrapDomains = append(bootstrapDomains, activeNodeDomain)
	}
	bootstrapDomains = append(bootstrapDomains, extraDirectDomains...)

	seenSubHost := map[string]bool{}
	addSubURLHost := func(rawSubURL string) {
		rawSubURL = strings.TrimSpace(rawSubURL)
		if rawSubURL == "" {
			return
		}
		if subU, err := url.Parse(rawSubURL); err == nil && subU.Hostname() != "" {
			h := subU.Hostname()
			if !seenSubHost[h] {
				seenSubHost[h] = true
				subHosts = append(subHosts, h)
				if net.ParseIP(h) == nil {
					bootstrapDomains = append(bootstrapDomains, h)
				}
			}
		}
	}
	addSubURLHost(st.SubURL)
	for _, s := range st.Subscriptions {
		addSubURLHost(s.URL)
	}

	if st.Geo.IsBypassIran() {
		directDomains = append(directDomains, "domain:ir", "geosite:ir", "geosite:category-ir")
	}
	if st.Geo.IsBypassCN() {
		directDomains = append(directDomains, "geosite:cn")
	}
	directDomains = append(directDomains, bootstrapDomains...)
	return bootstrapDomains, directDomains, subHosts
}

func buildDNSConfig(
	cfg map[string]interface{},
	st domain.PanelState,
	defaultOutbound, remoteDNS, directDNS, remoteHost,
	directQueryStrategy, remoteQueryStrategy, queryStrategy string,
	bootstrapDomains, directDomains []string,
) map[string]interface{} {
	var dnsHosts map[string]interface{}
	if origDNS, ok := cfg["dns"].(map[string]interface{}); ok {
		if h, ok := origDNS["hosts"].(map[string]interface{}); ok {
			dnsHosts = domain.DeepCloneMap(h)
		}
	}
	if dnsHosts == nil {
		dnsHosts = map[string]interface{}{}
	}
	defaultDoHHosts := map[string][]string{
		"dns.google":             {"8.8.8.8", "8.8.4.4"},
		"cloudflare-dns.com":     {"1.1.1.1", "1.0.0.1"},
		"one.one.one.one":        {"1.1.1.1", "1.0.0.1"},
		"dns.quad9.net":          {"9.9.9.9", "149.112.112.112"},
		"dns.adguard-dns.com":    {"94.140.14.14", "94.140.15.15"},
		"family.adguard-dns.com": {"94.140.14.15", "94.140.15.16"},
		"dns.adguard.com":        {"94.140.14.14", "94.140.15.15"},
	}
	for host, ips := range defaultDoHHosts {
		if _, exists := dnsHosts[host]; !exists {
			if _, existsFull := dnsHosts["full:"+host]; !existsFull {
				dnsHosts[host] = ips
			}
		}
	}

	buildDirectDNSServer := func(addr string, domains []string) map[string]interface{} {
		entry := map[string]interface{}{
			"address":       addr,
			"tag":           "dns-direct",
			"queryStrategy": directQueryStrategy,
		}
		if len(domains) > 0 {
			entry["domains"] = domains
			// skipFallback=true is critical in Xray: otherwise Xray places this direct DNS
			// before remoteDNS for ALL unmatched foreign domains (leaking/poisoning DNS).
			entry["skipFallback"] = true
		}
		return entry
	}
	buildRemoteDNSServer := func(addr string, final bool) map[string]interface{} {
		entry := map[string]interface{}{
			"address":       addr,
			"tag":           "dns-remote",
			"queryStrategy": remoteQueryStrategy,
		}
		if final {
			entry["finalQuery"] = true
		}
		return entry
	}
	needsRemoteBootstrap := func(scopedDomains []string) bool {
		if remoteHost == "" || remoteHost == "localhost" || net.ParseIP(remoteHost) != nil {
			return false
		}
		if _, exists := dnsHosts[remoteHost]; exists {
			return false
		}
		if _, existsFull := dnsHosts["full:"+remoteHost]; existsFull {
			return false
		}
		for _, item := range scopedDomains {
			if item == remoteHost || item == "full:"+remoteHost || item == "domain:"+remoteHost {
				return false
			}
		}
		return true
	}

	var dnsServers []interface{}
	if st.ProxyMode == "direct" || defaultOutbound == "direct" {
		dnsServers = []interface{}{
			buildDirectDNSServer(directDNS, nil),
			buildDirectDNSServer("1.1.1.1", nil),
		}
	} else {
		scoped := directDomains
		if st.ProxyMode == "global" {
			scoped = bootstrapDomains
		}
		if len(scoped) > 0 {
			dnsServers = append(dnsServers, buildDirectDNSServer(directDNS, scoped))
		}
		if needsRemoteBootstrap(scoped) {
			dnsServers = append(dnsServers, buildDirectDNSServer(directDNS, []string{"full:" + remoteHost}))
		}
		dnsServers = append(dnsServers, buildRemoteDNSServer(remoteDNS, true))
	}

	return map[string]interface{}{
		"hosts":         dnsHosts,
		"servers":       dnsServers,
		"queryStrategy": queryStrategy,
	}
}

func appendBaseDNSAndBypassRules(
	rules []interface{},
	cfg map[string]interface{},
	st domain.PanelState,
	defaultOutbound, remoteDNS, remoteHost, directHost,
	activeNodeDomain, activeNodeIP string,
	extraDirectDomains, extraDirectIPs, subHosts []string,
) []interface{} {
	rules = append(rules, map[string]interface{}{
		"type":        "field",
		"inboundTag":  []string{"dns-in"},
		"outboundTag": "dns-out",
	})
	if st.DNS.IsDNSRedirect() {
		dnsInTags := []string{"tproxy-in", "socks-in", "http-in"}
		if len(st.ForceProxyUIDs) > 0 {
			dnsInTags = append(dnsInTags, "force-proxy-in")
		}
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  dnsInTags,
			"port":        "53",
			"outboundTag": "dns-out",
		})
	}
	rules = append(rules,
		map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"dns-direct"},
			"outboundTag": "direct",
		},
		map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"dns-remote"},
			"outboundTag": defaultOutbound,
		},
	)

	if net.ParseIP(directHost) != nil {
		rule := map[string]interface{}{
			"type":        "field",
			"ip":          []string{directHost},
			"port":        "53",
			"outboundTag": "direct",
		}
		if directHost == remoteHost && strings.HasPrefix(remoteDNS, "tcp://") {
			rule["network"] = "udp"
		}
		rules = append(rules, rule)
	} else if directHost != "" && directHost != "localhost" {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      []string{directHost},
			"port":        "53",
			"outboundTag": "direct",
		})
	}

	if defaultOutbound == "proxy" {
		if net.ParseIP(remoteHost) != nil {
			if remoteHost != directHost {
				rules = append(rules, map[string]interface{}{
					"type":        "field",
					"ip":          []string{remoteHost},
					"outboundTag": "proxy",
				})
			} else if strings.HasPrefix(remoteDNS, "tcp://") {
				rules = append(rules, map[string]interface{}{
					"type":        "field",
					"ip":          []string{remoteHost},
					"port":        "53",
					"network":     "tcp",
					"outboundTag": "proxy",
				})
			}
		} else if remoteHost != "" && remoteHost != "localhost" && remoteHost != directHost {
			rules = append(rules, map[string]interface{}{
				"type":        "field",
				"domain":      []string{remoteHost},
				"outboundTag": "proxy",
			})
		}
	}

	if activeNodeDomain != "" {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      []string{activeNodeDomain},
			"outboundTag": "direct",
		})
	}
	if len(extraDirectDomains) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      domain.SanitizeStringList(extraDirectDomains),
			"outboundTag": "direct",
		})
	}
	if activeNodeIP != "" {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"ip":          []string{activeNodeIP},
			"outboundTag": "direct",
		})
	}
	if len(extraDirectIPs) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"ip":          domain.SanitizeStringList(extraDirectIPs),
			"outboundTag": "direct",
		})
	}

	var subDirectDomains, subDirectIPs []string
	for _, subHost := range subHosts {
		if subHost == "" || subHost == activeNodeDomain || subHost == activeNodeIP {
			continue
		}
		if net.ParseIP(subHost) != nil {
			subDirectIPs = append(subDirectIPs, subHost)
		} else {
			subDirectDomains = append(subDirectDomains, subHost)
		}
	}
	if len(subDirectIPs) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"ip":          domain.SanitizeStringList(subDirectIPs),
			"outboundTag": "direct",
		})
	}
	if len(subDirectDomains) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      domain.SanitizeStringList(subDirectDomains),
			"outboundTag": "direct",
		})
	}

	if origRouting, ok := cfg["routing"].(map[string]interface{}); ok {
		if origRules, ok := origRouting["rules"].([]interface{}); ok {
			for _, r := range origRules {
				if rMap, ok := r.(map[string]interface{}); ok {
					if port, _ := rMap["port"].(string); port == "53" && rMap["outboundTag"] == "dns-out" {
						continue
					}
					rules = append(rules, rMap)
				}
			}
		}
	}
	return rules
}

func appendModeRoutingRules(rules []interface{}, st domain.PanelState, defaultOutbound string) []interface{} {
	switch st.ProxyMode {
	case "rule":
		if customBlockDomains := domain.SanitizeStringList(st.Geo.BlockDomains); len(customBlockDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": customBlockDomains, "outboundTag": "block",
			})
		}
		if blockIPs := domain.SanitizeStringList(st.Geo.BlockIPs); len(blockIPs) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "ip": blockIPs, "outboundTag": "block",
			})
		}
		if proxyDomains := domain.SanitizeStringList(st.Geo.ProxyDomains); len(proxyDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": proxyDomains, "outboundTag": defaultOutbound,
			})
		}
		if proxyIPs := domain.SanitizeStringList(st.Geo.ProxyIPs); len(proxyIPs) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "ip": proxyIPs, "outboundTag": defaultOutbound,
			})
		}
		if customDirectDomains := domain.SanitizeStringList(st.Geo.DirectDomains); len(customDirectDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": customDirectDomains, "outboundTag": "direct",
			})
		}
		var directIPsMerged []string
		if len(st.BypassIPs) > 0 {
			directIPsMerged = append(directIPsMerged, domain.SanitizeStringList(st.BypassIPs)...)
		}
		if customDirectIPs := domain.SanitizeStringList(st.Geo.DirectIPs); len(customDirectIPs) > 0 {
			directIPsMerged = append(directIPsMerged, customDirectIPs...)
		}
		if len(directIPsMerged) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "ip": directIPsMerged, "outboundTag": "direct",
			})
		}
		// geosite:category-ads-all includes graph.instagram.com & graph-fallback.instagram.com,
		// which breaks Instagram video/Reels playback & GraphQL API functions if blackholed.
		if st.Geo.IsBlockAds() {
			rules = append(rules,
				map[string]interface{}{
					"type": "field", "domain": []string{"full:graph.instagram.com", "full:graph-fallback.instagram.com"}, "outboundTag": defaultOutbound,
				},
				map[string]interface{}{
					"type": "field", "domain": []string{"geosite:category-ads-all"}, "outboundTag": "block",
				},
			)
		}
		var builtinDirectDomains []string
		if st.Geo.IsBypassIran() {
			builtinDirectDomains = append(builtinDirectDomains, "domain:ir", "geosite:ir", "geosite:category-ir")
		}
		if st.Geo.IsBypassCN() {
			builtinDirectDomains = append(builtinDirectDomains, "geosite:cn")
		}
		if len(builtinDirectDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": builtinDirectDomains, "outboundTag": "direct",
			})
		}
		builtinDirectIPs := []string{"geoip:private"}
		if st.Geo.IsBypassIran() {
			builtinDirectIPs = append(builtinDirectIPs, "geoip:ir")
		}
		if st.Geo.IsBypassCN() {
			builtinDirectIPs = append(builtinDirectIPs, "geoip:cn")
		}
		rules = append(rules, map[string]interface{}{
			"type": "field", "ip": builtinDirectIPs, "outboundTag": "direct",
		})
	case "global":
		if customDirectDomains := domain.SanitizeStringList(st.Geo.DirectDomains); len(customDirectDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": customDirectDomains, "outboundTag": "direct",
			})
		}
		customDirectIPs := append([]string{"geoip:private"}, domain.SanitizeStringList(st.Geo.DirectIPs)...)
		if len(st.BypassIPs) > 0 {
			customDirectIPs = append(customDirectIPs, domain.SanitizeStringList(st.BypassIPs)...)
		}
		rules = append(rules, map[string]interface{}{
			"type": "field", "ip": customDirectIPs, "outboundTag": "direct",
		})
	}
	return rules
}

// BuildSingleNodeProbeConfig constructs a minimal ephemeral Xray JSON config
// listening on 127.0.0.1:socksPort and forwarding all traffic through node.
func BuildSingleNodeProbeConfig(node domain.NodeProfile, socksPort int, allowInsecureVless bool) ([]byte, error) {
	probeInbound := map[string]interface{}{
		"tag":      "probe-socks-in",
		"listen":   "127.0.0.1",
		"port":     socksPort,
		"protocol": "socks",
		"settings": map[string]interface{}{
			"auth": "noauth",
			"udp":  true,
		},
	}

	if node.HasFullConfig() {
		cfg := domain.DeepCloneMap(node.FullConfig)
		cfg["log"] = map[string]interface{}{"loglevel": "error"}
		cfg["inbounds"] = []interface{}{probeInbound}
		if cfg["dns"] == nil {
			cfg["dns"] = map[string]interface{}{
				"servers": []interface{}{
					map[string]interface{}{"address": "1.1.1.1"},
					map[string]interface{}{"address": "8.8.8.8"},
				},
				"queryStrategy": "UseIPv4",
			}
		}
		primaryTag := "proxy"
		if obs, ok := cfg["outbounds"].([]interface{}); ok {
			for _, o := range obs {
				if oMap, ok := o.(map[string]interface{}); ok {
					tag, _ := oMap["tag"].(string)
					proto, _ := oMap["protocol"].(string)
					if tag != "direct" && tag != "block" && tag != "dns-out" &&
						proto != "freedom" && proto != "blackhole" && proto != "dns" {
						primaryTag = tag
						break
					}
				}
			}
		}
		probeRule := map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"probe-socks-in"},
			"outboundTag": primaryTag,
		}
		if routing, ok := cfg["routing"].(map[string]interface{}); ok {
			if rList, ok := routing["rules"].([]interface{}); ok {
				routing["rules"] = append([]interface{}{probeRule}, rList...)
			} else {
				routing["rules"] = []interface{}{probeRule}
			}
		} else {
			cfg["routing"] = map[string]interface{}{
				"domainStrategy": "AsIs",
				"rules":          []interface{}{probeRule},
			}
		}
		ensureOutboundMarksAndStrategies(cfg, "UseIPv4")
		return json.Marshal(cfg)
	}

	if node.Outbound == nil {
		return nil, fmt.Errorf("node %q missing outbound configuration", node.Name)
	}
	proxyOB := domain.DeepCloneMap(node.Outbound)
	proxyOB["tag"] = "proxy"

	directOB := map[string]interface{}{
		"tag":      "direct",
		"protocol": "freedom",
		"streamSettings": map[string]interface{}{
			"sockopt": map[string]interface{}{
				"mark":           domain.BypassMark,
				"domainStrategy": "UseIPv4",
			},
		},
	}

	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"loglevel": "error"},
		"inbounds":  []interface{}{probeInbound},
		"outbounds": []interface{}{proxyOB, directOB},
		"dns": map[string]interface{}{
			"servers": []interface{}{
				map[string]interface{}{"address": "1.1.1.1"},
				map[string]interface{}{"address": "8.8.8.8"},
			},
			"queryStrategy": "UseIPv4",
		},
	}
	ensureOutboundMarksAndStrategies(cfg, "UseIPv4")

	var rules []interface{}
	if allowInsecureVless {
		used := map[int]bool{socksPort: true}
		bridgeRules, _, _ := configureVlessSecurityBridges(cfg, used, strings.TrimSpace(node.Address), "")
		rules = append(rules, bridgeRules...)
	}
	rules = append(rules, map[string]interface{}{
		"type":        "field",
		"inboundTag":  []string{"probe-socks-in"},
		"outboundTag": "proxy",
	})
	cfg["routing"] = map[string]interface{}{
		"domainStrategy": "AsIs",
		"rules":          rules,
	}
	return json.Marshal(cfg)
}

// BuildBatchProbeConfig constructs an ephemeral multi-inbound Xray JSON config to probe
// a batch of nodes concurrently, mapping each node's ID to a dedicated local SOCKS5 port.
func BuildBatchProbeConfig(nodes []domain.NodeProfile, portByNodeID map[string]int, allowInsecureVless bool) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("empty nodes list for batch probe config")
	}

	directOB := map[string]interface{}{
		"tag":      "direct",
		"protocol": "freedom",
		"streamSettings": map[string]interface{}{
			"sockopt": map[string]interface{}{
				"mark":           domain.BypassMark,
				"domainStrategy": "UseIPv4",
			},
		},
	}

	var inbounds []interface{}
	var outbounds []interface{}
	var rules []interface{}
	usedPorts := make(map[int]bool)

	outbounds = append(outbounds, directOB)

	for i, node := range nodes {
		port, ok := portByNodeID[node.ID]
		if !ok || port <= 0 {
			continue
		}
		usedPorts[port] = true
		inTag := fmt.Sprintf("probe-in-%d", i)
		outTag := fmt.Sprintf("probe-out-%d", i)

		inbounds = append(inbounds, map[string]interface{}{
			"tag":      inTag,
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "socks",
			"settings": map[string]interface{}{
				"auth": "noauth",
				"udp":  true,
			},
		})

		var nodeOB map[string]interface{}
		if node.Outbound != nil {
			nodeOB = domain.DeepCloneMap(node.Outbound)
		} else {
			continue
		}
		nodeOB["tag"] = outTag
		outbounds = append(outbounds, nodeOB)

		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{inTag},
			"outboundTag": outTag,
		})
	}

	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"loglevel": "error"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"dns": map[string]interface{}{
			"servers": []interface{}{
				map[string]interface{}{"address": "1.1.1.1"},
				map[string]interface{}{"address": "8.8.8.8"},
			},
			"queryStrategy": "UseIPv4",
		},
	}
	ensureOutboundMarksAndStrategies(cfg, "UseIPv4")

	if allowInsecureVless {
		bridgeRules, _, _ := configureVlessSecurityBridges(cfg, usedPorts, "", "")
		if len(bridgeRules) > 0 {
			rules = append(bridgeRules, rules...)
		}
	}

	cfg["routing"] = map[string]interface{}{
		"domainStrategy": "AsIs",
		"rules":          rules,
	}

	return json.Marshal(cfg)
}
