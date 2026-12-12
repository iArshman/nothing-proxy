package app

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nothing-proxy/internal/domain"
	"nothing-proxy/internal/sys"
	"nothing-proxy/internal/xray"
)

// PrepareRuntimeConfig builds the merged Xray runtime config from BaseConfig and PanelState and writes RuntimeConfig.
func PrepareRuntimeConfig(tproxySupported bool) error {
	raw, err := os.ReadFile(BaseConfig)
	if err != nil {
		raw, err = os.ReadFile(PersistBaseConfig)
	}
	if err != nil {
		return fmt.Errorf("read base config: %v", err)
	}
	finalBytes, err := xray.BuildRuntimeConfig(raw, LoadState(), tproxySupported)
	if err != nil {
		return err
	}
	return os.WriteFile(RuntimeConfig, finalBytes, 0644)
}

// DetectTproxy probes whether the Linux kernel and iptables support TPROXY mangle targets.
func DetectTproxy() bool {
	if data, err := os.ReadFile("/proc/net/ip_tables_targets"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "TPROXY" {
				return true
			}
		}
	}
	if err := sys.RunCmd("iptables", "-t", "mangle", "-N", "PW_PROBE"); err != nil {
		return false
	}
	defer func() {
		sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-F", "PW_PROBE")
		sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-X", "PW_PROBE")
	}()
	return sys.RunCmd("iptables", "-t", "mangle", "-A", "PW_PROBE",
		"-p", "tcp", "-j", "TPROXY", "--on-port", strconv.Itoa(domain.TproxyPort), "--on-ip", "127.0.0.1") == nil
}

func configureKernelAndTether() {
	sys.WriteSysctl("/proc/sys/net/ipv4/ip_forward", "1")
	sys.WriteSysctl("/proc/sys/net/ipv4/ip_nonlocal_bind", "1")
	sys.WriteSysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0")
	sys.WriteSysctl("/proc/sys/net/ipv4/conf/default/rp_filter", "0")
	for _, globAndVal := range []struct {
		pattern string
		val     string
	}{
		{"/proc/sys/net/ipv4/conf/*/rp_filter", "0"},
		{"/proc/sys/net/ipv4/conf/*/route_localnet", "1"},
		{"/proc/sys/net/ipv4/conf/*/send_redirects", "0"},
		{"/proc/sys/net/ipv4/conf/*/accept_redirects", "0"},
	} {
		if matches, err := filepath.Glob(globAndVal.pattern); err == nil {
			for _, m := range matches {
				sys.WriteSysctl(m, globAndVal.val)
			}
		}
	}
	sys.WriteSysctl("/proc/sys/net/ipv4/conf/all/route_localnet", "1")
	sys.WriteSysctl("/proc/sys/net/ipv4/conf/default/route_localnet", "1")

	st := LoadState()
	ipv6Mode := st.EffectiveIPv6Mode()
	if ipv6Mode == "disable" {
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1")
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1")
		if matches, err := filepath.Glob("/proc/sys/net/ipv6/conf/*/disable_ipv6"); err == nil {
			for _, m := range matches {
				sys.WriteSysctl(m, "1")
			}
		}
		sys.RunCmdIgnoreErr("ip6tables", "-I", "FORWARD", "1", "-j", "DROP")
		sys.RunCmdIgnoreErr("ip6tables", "-I", "OUTPUT", "1", "-j", "REJECT")
	} else {
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0")
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "0")
		if matches, err := filepath.Glob("/proc/sys/net/ipv6/conf/*/disable_ipv6"); err == nil {
			for _, m := range matches {
				sys.WriteSysctl(m, "0")
			}
		}
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1")
	}

	sys.RunCmdIgnoreErr("settings", "put", "global", "tether_offload_disabled", "1")
	sys.RunCmdIgnoreErr("ndc", "tether", "offload", "set", "false")
	sys.RunCmdIgnoreErr("cmd", "connectivity", "tether", "offload", "set", "false")
}

func setupPolicyRouting() error {
	CleanupPolicyRouting()
	st := LoadState()
	if err := sys.RunCmd("ip", "-4", "rule", "add",
		"fwmark", domain.FwMark+"/"+domain.FwMask,
		"lookup", strconv.Itoa(domain.RouteTable),
		"pref", strconv.Itoa(domain.RulePref)); err != nil {
		return err
	}
	if len(st.ForceProxyUIDs) > 0 {
		_ = sys.RunCmd("ip", "-4", "rule", "add",
			"fwmark", domain.ForceProxyMark+"/"+domain.ForceProxyMask,
			"lookup", strconv.Itoa(domain.RouteTable),
			"pref", strconv.Itoa(domain.RulePref-1))
	}
	if err := sys.RunCmd("ip", "-4", "route", "add",
		"local", "0.0.0.0/0", "dev", "lo",
		"table", strconv.Itoa(domain.RouteTable)); err != nil {
		return err
	}
	if st.EffectiveIPv6Mode() == "proxy" {
		sys.RunCmdIgnoreErr("ip", "-6", "rule", "add",
			"fwmark", domain.FwMark+"/"+domain.FwMask,
			"lookup", strconv.Itoa(domain.RouteTable),
			"pref", strconv.Itoa(domain.RulePref))
		if len(st.ForceProxyUIDs) > 0 {
			sys.RunCmdIgnoreErr("ip", "-6", "rule", "add",
				"fwmark", domain.ForceProxyMark+"/"+domain.ForceProxyMask,
				"lookup", strconv.Itoa(domain.RouteTable),
				"pref", strconv.Itoa(domain.RulePref-1))
		}
		sys.RunCmdIgnoreErr("ip", "-6", "route", "add",
			"local", "::/0", "dev", "lo",
			"table", strconv.Itoa(domain.RouteTable))
	}
	return nil
}

func setupTunPolicyRouting(st PanelState) error {
	CleanupPolicyRouting()
	if err := sys.RunCmd("ip", "-4", "rule", "add",
		"fwmark", domain.FwMark+"/"+domain.FwMask,
		"lookup", strconv.Itoa(domain.TunRouteTable),
		"pref", strconv.Itoa(domain.TunRulePref)); err != nil {
		return err
	}
	if err := sys.RunCmd("ip", "-4", "route", "replace",
		"default", "dev", domain.TunIface,
		"table", strconv.Itoa(domain.TunRouteTable)); err != nil {
		return err
	}
	if len(st.ForceProxyUIDs) > 0 && useTproxy {
		_ = sys.RunCmd("ip", "-4", "rule", "add",
			"fwmark", domain.ForceProxyMark+"/"+domain.ForceProxyMask,
			"lookup", strconv.Itoa(domain.RouteTable),
			"pref", strconv.Itoa(domain.RulePref-1))
		_ = sys.RunCmd("ip", "-4", "route", "replace",
			"local", "0.0.0.0/0", "dev", "lo",
			"table", strconv.Itoa(domain.RouteTable))
	}
	if st.EffectiveIPv6Mode() == "proxy" {
		sys.RunCmdIgnoreErr("ip", "-6", "rule", "add",
			"fwmark", domain.FwMark+"/"+domain.FwMask,
			"lookup", strconv.Itoa(domain.TunRouteTable),
			"pref", strconv.Itoa(domain.TunRulePref))
		sys.RunCmdIgnoreErr("ip", "-6", "route", "replace",
			"default", "dev", domain.TunIface,
			"table", strconv.Itoa(domain.TunRouteTable))
	}
	return nil
}

// CleanupPolicyRouting removes Nothing Proxy policy routing rules and table entries.
func CleanupPolicyRouting() {
	sys.RunCmdIgnoreErr("ip", "-4", "rule", "del", "fwmark", domain.FwMark+"/"+domain.FwMask, "lookup", strconv.Itoa(domain.RouteTable))
	sys.RunCmdIgnoreErr("ip", "-4", "rule", "del", "fwmark", domain.ForceProxyMark+"/"+domain.ForceProxyMask, "lookup", strconv.Itoa(domain.RouteTable))
	sys.RunCmdIgnoreErr("ip", "-4", "route", "flush", "table", strconv.Itoa(domain.RouteTable))
	sys.RunCmdIgnoreErr("ip", "-6", "rule", "del", "fwmark", domain.FwMark+"/"+domain.FwMask, "lookup", strconv.Itoa(domain.RouteTable))
	sys.RunCmdIgnoreErr("ip", "-6", "rule", "del", "fwmark", domain.ForceProxyMark+"/"+domain.ForceProxyMask, "lookup", strconv.Itoa(domain.RouteTable))
	sys.RunCmdIgnoreErr("ip", "-6", "route", "flush", "table", strconv.Itoa(domain.RouteTable))

	sys.RunCmdIgnoreErr("ip", "-4", "rule", "del", "fwmark", domain.FwMark+"/"+domain.FwMask, "lookup", strconv.Itoa(domain.TunRouteTable))
	sys.RunCmdIgnoreErr("ip", "-4", "route", "flush", "table", strconv.Itoa(domain.TunRouteTable))
	sys.RunCmdIgnoreErr("ip", "-6", "rule", "del", "fwmark", domain.FwMark+"/"+domain.FwMask, "lookup", strconv.Itoa(domain.TunRouteTable))
	sys.RunCmdIgnoreErr("ip", "-6", "route", "flush", "table", strconv.Itoa(domain.TunRouteTable))
}

func policyRoutingActive() bool {
	return policyRoutingTableActive(domain.RouteTable)
}

func policyRoutingTableActive(table int) bool {
	out, err := exec.Command("ip", "-4", "rule", "show").Output()
	if err != nil {
		return true
	}
	tableNeedle := "lookup " + strconv.Itoa(table)
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, tableNeedle) {
			return true
		}
	}
	return false
}

func setupDoTBlockIptables(st PanelState) {
	if !st.DNS.IsDNSRedirect() {
		return
	}
	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset")
	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-p", "udp", "--dport", "853", "-j", "REJECT")
	if st.LocalhostProxy {
		_ = sys.RunCmd("iptables", "-I", "OUTPUT", "1",
			"-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
			"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
			"-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset")
		_ = sys.RunCmd("iptables", "-I", "OUTPUT", "1",
			"-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
			"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
			"-p", "udp", "--dport", "853", "-j", "REJECT")
	}
}

func setupQUICBlockIptables(st PanelState, tproxy bool) {
	if !st.IsBlockQUIC() || st.ProxyMode == "direct" {
		return
	}
	if err := sys.RunCmd("iptables", "-I", "FORWARD", "1", "-p", "udp", "--dport", "443", "-j", "REJECT"); err != nil {
		_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-p", "udp", "--dport", "443", "-j", "DROP")
	}
	if st.EffectiveIPv6Mode() == "proxy" {
		sys.RunCmdIgnoreErr("ip6tables", "-I", "FORWARD", "1", "-p", "udp", "--dport", "443", "-j", "REJECT")
	}
	if !st.LocalhostProxy {
		return
	}
	if tproxy {
		if err := sys.RunCmd("iptables", "-I", "OUTPUT", "1",
			"-m", "mark", "--mark", domain.FwMark+"/"+domain.FwMask,
			"-p", "udp", "--dport", "443", "-j", "REJECT"); err == nil {
			if st.EffectiveIPv6Mode() == "proxy" {
				sys.RunCmdIgnoreErr("ip6tables", "-I", "OUTPUT", "1",
					"-m", "mark", "--mark", domain.FwMark+"/"+domain.FwMask,
					"-p", "udp", "--dport", "443", "-j", "REJECT")
			}
			return
		}
	}
	_ = sys.RunCmd("iptables", "-I", "OUTPUT", "1",
		"-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
		"-p", "udp", "--dport", "443", "-j", "REJECT")
}

func setupSharedInputForwardMasquerade(portStr string, st PanelState) {
	for _, proto := range []string{"tcp", "udp"} {
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", proto, "--dport", portStr, "-j", "ACCEPT")
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", proto, "--dport", "1053", "-j", "ACCEPT")
	}
	_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "9090", "-j", "ACCEPT")
	if st.LocalProxyLan {
		socksStr := strconv.Itoa(st.EffectiveLocalSocksPort())
		httpStr := strconv.Itoa(st.EffectiveLocalHttpPort())
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", socksStr, "-j", "ACCEPT")
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", "udp", "--dport", socksStr, "-j", "ACCEPT")
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", httpStr, "-j", "ACCEPT")
	}

	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	for i, iface := range []string{"ap+", "wlan+", "swlan+", "rndis+", "usb+", "eth+"} {
		_ = sys.RunCmd("iptables", "-I", "FORWARD", strconv.Itoa(i+2), "-i", iface, "-j", "ACCEPT")
	}

	for _, cidr := range []string{"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8"} {
		_ = sys.RunCmd("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-s", cidr, "-j", "MASQUERADE")
	}
}

// setupAppLeakGuard blocks bypassed apps from connecting directly to local SOCKS5/HTTP proxy ports on loopback.
func setupAppLeakGuard(st PanelState) {
	cleanupAppLeakGuard()
	if !st.IsAppLeakGuard() || !st.LocalhostProxy || st.AppFilterMode == "whole" {
		return
	}
	socksStr := strconv.Itoa(st.EffectiveLocalSocksPort())
	httpStr := strconv.Itoa(st.EffectiveLocalHttpPort())

	if err := sys.RunCmd("iptables", "-t", "filter", "-N", "NOTHING_LEAK"); err != nil {
		return
	}
	_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
		"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
	_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
		"-m", "owner", "--uid-owner", "0", "-j", "RETURN")

	switch st.AppFilterMode {
	case "bypass":
		if len(st.SelectedUIDs) == 0 {
			cleanupAppLeakGuard()
			return
		}
		for _, uid := range st.SelectedUIDs {
			uidStr := strconv.Itoa(uid)
			_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
				"-o", "lo", "-m", "owner", "--uid-owner", uidStr,
				"-p", "tcp", "--dport", socksStr, "-j", "REJECT", "--reject-with", "tcp-reset")
			_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
				"-o", "lo", "-m", "owner", "--uid-owner", uidStr,
				"-p", "udp", "--dport", socksStr, "-j", "REJECT")
			_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
				"-o", "lo", "-m", "owner", "--uid-owner", uidStr,
				"-p", "tcp", "--dport", httpStr, "-j", "REJECT", "--reject-with", "tcp-reset")
		}
	case "proxy":
		allowed := map[int]bool{}
		for _, uid := range st.SelectedUIDs {
			allowed[uid] = true
		}
		for _, uid := range st.ForceProxyUIDs {
			allowed[uid] = true
		}
		for uid := range allowed {
			_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
				"-o", "lo", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
		}
		_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
			"-o", "lo", "-m", "owner", "--uid-owner", "10000-99999999",
			"-p", "tcp", "--dport", socksStr, "-j", "REJECT", "--reject-with", "tcp-reset")
		_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
			"-o", "lo", "-m", "owner", "--uid-owner", "10000-99999999",
			"-p", "udp", "--dport", socksStr, "-j", "REJECT")
		_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_LEAK",
			"-o", "lo", "-m", "owner", "--uid-owner", "10000-99999999",
			"-p", "tcp", "--dport", httpStr, "-j", "REJECT", "--reject-with", "tcp-reset")
	}

	_ = sys.RunCmd("iptables", "-t", "filter", "-I", "OUTPUT", "1", "-j", "NOTHING_LEAK")
}

func cleanupAppLeakGuard() {
	sys.RunCmdIgnoreErr("iptables", "-t", "filter", "-D", "OUTPUT", "-j", "NOTHING_LEAK")
	sys.RunCmdIgnoreErr("iptables", "-t", "filter", "-F", "NOTHING_LEAK")
	sys.RunCmdIgnoreErr("iptables", "-t", "filter", "-X", "NOTHING_LEAK")
}

func setupTproxyIptables() error {
	st := LoadState()
	dnsRedirect := st.DNS.IsDNSRedirect()
	tproxyTarget := strconv.Itoa(domain.TproxyPort)
	markSpec := domain.FwMark + "/" + domain.FwMask

	if err := sys.RunCmd("iptables", "-t", "mangle", "-N", "NOTHING_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "mangle", "-N", "NOTHING_OUT"); err != nil {
		return err
	}

	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")
	sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
		"-p", "tcp", "-m", "socket", "-j", "ACCEPT")

	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
		"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")

	for _, proto := range []string{"tcp", "udp"} {
		if dnsRedirect {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
				"-p", proto, "--dport", "53",
				"-j", "TPROXY", "--on-port", tproxyTarget, "--on-ip", "127.0.0.1", "--tproxy-mark", markSpec)
		} else {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
				"-p", proto, "--dport", "53", "-j", "RETURN")
		}
	}

	sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
		"-m", "mark", "!", "--mark", markSpec,
		"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN")

	for _, cidr := range domain.BypassCIDRsV4 {
		_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE", "-d", cidr, "-j", "RETURN")
	}

	if len(st.ForceProxyUIDs) > 0 {
		fpPort := strconv.Itoa(domain.ForceProxyPort)
		fpMark := domain.ForceProxyMark + "/" + domain.ForceProxyMask
		for _, proto := range []string{"tcp", "udp"} {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
				"-m", "mark", "--mark", fpMark, "-p", proto,
				"-j", "TPROXY", "--on-port", fpPort, "--on-ip", "127.0.0.1", "--tproxy-mark", fpMark)
		}
	}

	for _, proto := range []string{"tcp", "udp"} {
		if err := sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
			"-p", proto,
			"-j", "TPROXY", "--on-port", tproxyTarget, "--on-ip", "127.0.0.1", "--tproxy-mark", markSpec); err != nil {
			return err
		}
	}

	if !st.LocalhostProxy {
		_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT", "-j", "RETURN")
	} else {
		for _, proto := range []string{"tcp", "udp"} {
			if dnsRedirect {
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-p", proto, "--dport", "53",
					"-j", "MARK", "--set-xmark", markSpec)
			} else {
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-p", proto, "--dport", "53", "-j", "RETURN")
			}
		}
		for _, cidr := range domain.BypassCIDRsV4 {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT", "-d", cidr, "-j", "RETURN")
		}

		// Force-Proxy UIDs always route to force-proxy-in (port 12346), bypassing geo/direct rules.
		if len(st.ForceProxyUIDs) > 0 {
			fpMark := domain.ForceProxyMark + "/" + domain.ForceProxyMask
			for _, uid := range st.ForceProxyUIDs {
				uidStr := strconv.Itoa(uid)
				for _, proto := range []string{"tcp", "udp"} {
					_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
						"-m", "owner", "--uid-owner", uidStr,
						"-p", proto, "-j", "MARK", "--set-xmark", fpMark)
				}
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-m", "owner", "--uid-owner", uidStr, "-j", "RETURN")
			}
		}

		switch st.AppFilterMode {
		case "proxy":
			for _, uid := range st.SelectedUIDs {
				uidStr := strconv.Itoa(uid)
				for _, proto := range []string{"tcp", "udp"} {
					_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
						"-m", "owner", "--uid-owner", uidStr,
						"-p", proto, "-j", "MARK", "--set-xmark", markSpec)
				}
			}
		case "whole":
			for _, proto := range []string{"tcp", "udp"} {
				if err := sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-p", proto, "-j", "MARK", "--set-xmark", markSpec); err != nil {
					return err
				}
			}
		default:
			for _, uid := range st.SelectedUIDs {
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
			}
			for _, proto := range []string{"tcp", "udp"} {
				if err := sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-p", proto, "-j", "MARK", "--set-xmark", markSpec); err != nil {
					return err
				}
			}
		}
	}

	setupQUICBlockIptables(st, true)
	setupDoTBlockIptables(st)
	setupAppLeakGuard(st)

	if err := sys.RunCmd("iptables", "-t", "mangle", "-I", "PREROUTING", "1", "-j", "NOTHING_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "mangle", "-I", "OUTPUT", "1", "-j", "NOTHING_OUT"); err != nil {
		return err
	}

	_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-m", "mark", "--mark", markSpec, "-j", "ACCEPT")
	if len(st.ForceProxyUIDs) > 0 {
		fpMark := domain.ForceProxyMark + "/" + domain.ForceProxyMask
		fpPort := strconv.Itoa(domain.ForceProxyPort)
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-m", "mark", "--mark", fpMark, "-j", "ACCEPT")
		for _, proto := range []string{"tcp", "udp"} {
			_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", proto, "--dport", fpPort, "-j", "ACCEPT")
		}
	}
	setupSharedInputForwardMasquerade(tproxyTarget, st)
	if st.EffectiveIPv6Mode() == "proxy" {
		if err := setupTproxyIPv6Iptables(st); err != nil {
			log.Printf("[nothing-proxy] IPv6 TPROXY warning (continuing IPv4): %v", err)
			cleanupTproxyIPv6Chains()
		}
	}
	return nil
}

func setupTproxyIPv6Iptables(st PanelState) error {
	tproxyTarget := strconv.Itoa(domain.TproxyPort)
	markSpec := domain.FwMark + "/" + domain.FwMask
	dnsRedirect := st.DNS.IsDNSRedirect()

	if err := sys.RunCmd("ip6tables", "-t", "mangle", "-N", "NOTHING6_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("ip6tables", "-t", "mangle", "-N", "NOTHING6_OUT"); err != nil {
		return err
	}

	_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_PRE",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")
	sys.RunCmdIgnoreErr("ip6tables", "-t", "mangle", "-A", "NOTHING6_PRE",
		"-p", "tcp", "-m", "socket", "-j", "ACCEPT")

	_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT",
		"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
	_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")

	for _, proto := range []string{"tcp", "udp"} {
		if dnsRedirect {
			_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_PRE",
				"-p", proto, "--dport", "53",
				"-j", "TPROXY", "--on-port", tproxyTarget, "--on-ip", "::1", "--tproxy-mark", markSpec)
		} else {
			_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_PRE",
				"-p", proto, "--dport", "53", "-j", "RETURN")
		}
	}
	for _, cidr := range domain.BypassCIDRsV6 {
		_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_PRE", "-d", cidr, "-j", "RETURN")
	}
	for _, proto := range []string{"tcp", "udp"} {
		if err := sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_PRE",
			"-p", proto,
			"-j", "TPROXY", "--on-port", tproxyTarget, "--on-ip", "::1", "--tproxy-mark", markSpec); err != nil {
			return err
		}
	}

	if !st.LocalhostProxy {
		_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT", "-j", "RETURN")
	} else {
		for _, proto := range []string{"tcp", "udp"} {
			if dnsRedirect {
				_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT",
					"-p", proto, "--dport", "53",
					"-j", "MARK", "--set-xmark", markSpec)
			} else {
				_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT",
					"-p", proto, "--dport", "53", "-j", "RETURN")
			}
		}
		for _, cidr := range domain.BypassCIDRsV6 {
			_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT", "-d", cidr, "-j", "RETURN")
		}
		switch st.AppFilterMode {
		case "proxy":
			for _, uid := range st.SelectedUIDs {
				uidStr := strconv.Itoa(uid)
				for _, proto := range []string{"tcp", "udp"} {
					_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT",
						"-m", "owner", "--uid-owner", uidStr,
						"-p", proto, "-j", "MARK", "--set-xmark", markSpec)
				}
			}
		case "whole":
			for _, proto := range []string{"tcp", "udp"} {
				if err := sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT",
					"-p", proto, "-j", "MARK", "--set-xmark", markSpec); err != nil {
					return err
				}
			}
		default:
			for _, uid := range st.SelectedUIDs {
				_ = sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
			}
			for _, proto := range []string{"tcp", "udp"} {
				if err := sys.RunCmd("ip6tables", "-t", "mangle", "-A", "NOTHING6_OUT",
					"-p", proto, "-j", "MARK", "--set-xmark", markSpec); err != nil {
					return err
				}
			}
		}
	}

	if err := sys.RunCmd("ip6tables", "-t", "mangle", "-I", "PREROUTING", "1", "-j", "NOTHING6_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("ip6tables", "-t", "mangle", "-I", "OUTPUT", "1", "-j", "NOTHING6_OUT"); err != nil {
		return err
	}
	sys.RunCmdIgnoreErr("ip6tables", "-I", "INPUT", "1", "-m", "mark", "--mark", markSpec, "-j", "ACCEPT")
	return nil
}

func cleanupTproxyIPv6Chains() {
	markSpec := domain.FwMark + "/" + domain.FwMask
	for _, pair := range [][2]string{{"PREROUTING", "NOTHING6_PRE"}, {"OUTPUT", "NOTHING6_OUT"}} {
		sys.RunCmdIgnoreErr("ip6tables", "-t", "mangle", "-D", pair[0], "-j", pair[1])
	}
	for _, pair := range [][2]string{{"PREROUTING", "NOTHING6_PRE"}, {"OUTPUT", "NOTHING6_OUT"}} {
		sys.RunCmdIgnoreErr("ip6tables", "-t", "mangle", "-F", pair[1])
		sys.RunCmdIgnoreErr("ip6tables", "-t", "mangle", "-X", pair[1])
	}
	sys.RunCmdIgnoreErr("ip6tables", "-D", "INPUT", "-m", "mark", "--mark", markSpec, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("ip6tables", "-D", "FORWARD", "-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("ip6tables", "-D", "OUTPUT", "-m", "mark", "--mark", markSpec, "-p", "udp", "--dport", "443", "-j", "REJECT")
}

func setupRedirectIptables() error {
	st := LoadState()
	dnsRedirect := st.DNS.IsDNSRedirect()
	redirPort := strconv.Itoa(domain.TproxyPort)

	if err := sys.RunCmd("iptables", "-t", "nat", "-N", "NOTHING_NAT_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "nat", "-N", "NOTHING_NAT_OUT"); err != nil {
		return err
	}

	_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
		"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
	_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")

	for _, proto := range []string{"udp", "tcp"} {
		if dnsRedirect {
			_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_PRE",
				"-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", "1053")
		} else {
			_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_PRE",
				"-p", proto, "--dport", "53", "-j", "RETURN")
		}
	}

	for _, cidr := range domain.BypassCIDRsV4 {
		_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_PRE", "-d", cidr, "-j", "RETURN")
	}

	setupQUICBlockIptables(st, false)
	setupDoTBlockIptables(st)

	if err := sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_PRE",
		"-p", "tcp", "-j", "REDIRECT", "--to-ports", redirPort); err != nil {
		return err
	}

	if !st.LocalhostProxy {
		_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT", "-j", "RETURN")
	} else {
		for _, proto := range []string{"udp", "tcp"} {
			if dnsRedirect {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
					"-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", "1053")
			} else {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
					"-p", proto, "--dport", "53", "-j", "RETURN")
			}
		}
		for _, cidr := range domain.BypassCIDRsV4 {
			_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT", "-d", cidr, "-j", "RETURN")
		}

		if len(st.ForceProxyUIDs) > 0 {
			fpPort := strconv.Itoa(domain.ForceProxyPort)
			for _, uid := range st.ForceProxyUIDs {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid),
					"-p", "tcp", "-j", "REDIRECT", "--to-ports", fpPort)
			}
		}

		switch st.AppFilterMode {
		case "proxy":
			for _, uid := range st.SelectedUIDs {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid),
					"-p", "tcp", "-j", "REDIRECT", "--to-ports", redirPort)
			}
		case "whole":
			if err := sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
				"-p", "tcp", "-j", "REDIRECT", "--to-ports", redirPort); err != nil {
				return err
			}
		default:
			for _, uid := range st.SelectedUIDs {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
			}
			if err := sys.RunCmd("iptables", "-t", "nat", "-A", "NOTHING_NAT_OUT",
				"-p", "tcp", "-j", "REDIRECT", "--to-ports", redirPort); err != nil {
				return err
			}
		}
	}

	setupAppLeakGuard(st)

	if err := sys.RunCmd("iptables", "-t", "nat", "-I", "PREROUTING", "1", "-j", "NOTHING_NAT_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "nat", "-I", "OUTPUT", "1", "-j", "NOTHING_NAT_OUT"); err != nil {
		return err
	}

	if len(st.ForceProxyUIDs) > 0 {
		fpPort := strconv.Itoa(domain.ForceProxyPort)
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", fpPort, "-j", "ACCEPT")
	}
	setupSharedInputForwardMasquerade(redirPort, st)
	return nil
}

func setupTunIptables(st PanelState) error {
	dnsRedirect := st.DNS.IsDNSRedirect()
	markSpec := domain.FwMark + "/" + domain.FwMask

	if err := sys.RunCmd("iptables", "-t", "mangle", "-N", "NOTHING_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "mangle", "-N", "NOTHING_OUT"); err != nil {
		return err
	}

	// Never re-route packets already coming from tun0 or carrying BypassMark.
	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE", "-i", domain.TunIface, "-j", "RETURN")
	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")

	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
		"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")

	if !dnsRedirect {
		for _, proto := range []string{"tcp", "udp"} {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE", "-p", proto, "--dport", "53", "-j", "RETURN")
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT", "-p", proto, "--dport", "53", "-j", "RETURN")
		}
	}

	sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
		"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN")
	for _, cidr := range domain.BypassCIDRsV4 {
		_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE", "-d", cidr, "-j", "RETURN")
	}
	if len(st.ForceProxyUIDs) > 0 && useTproxy {
		fpPort := strconv.Itoa(domain.ForceProxyPort)
		fpMark := domain.ForceProxyMark + "/" + domain.ForceProxyMask
		for _, proto := range []string{"tcp", "udp"} {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
				"-m", "mark", "--mark", fpMark, "-p", proto,
				"-j", "TPROXY", "--on-port", fpPort, "--on-ip", "127.0.0.1", "--tproxy-mark", fpMark)
		}
	}
	for _, proto := range []string{"tcp", "udp"} {
		if err := sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_PRE",
			"-p", proto, "-j", "MARK", "--set-xmark", markSpec); err != nil {
			return err
		}
	}

	if !st.LocalhostProxy {
		_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT", "-j", "RETURN")
	} else {
		for _, cidr := range domain.BypassCIDRsV4 {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT", "-d", cidr, "-j", "RETURN")
		}
		if len(st.ForceProxyUIDs) > 0 {
			fpMark := markSpec
			if useTproxy {
				fpMark = domain.ForceProxyMark + "/" + domain.ForceProxyMask
			}
			for _, uid := range st.ForceProxyUIDs {
				uidStr := strconv.Itoa(uid)
				for _, proto := range []string{"tcp", "udp"} {
					_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
						"-m", "owner", "--uid-owner", uidStr,
						"-p", proto, "-j", "MARK", "--set-xmark", fpMark)
				}
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-m", "owner", "--uid-owner", uidStr, "-j", "RETURN")
			}
		}

		switch st.AppFilterMode {
		case "proxy":
			for _, uid := range st.SelectedUIDs {
				uidStr := strconv.Itoa(uid)
				for _, proto := range []string{"tcp", "udp"} {
					_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
						"-m", "owner", "--uid-owner", uidStr,
						"-p", proto, "-j", "MARK", "--set-xmark", markSpec)
				}
			}
		case "whole":
			for _, proto := range []string{"tcp", "udp"} {
				if err := sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-p", proto, "-j", "MARK", "--set-xmark", markSpec); err != nil {
					return err
				}
			}
		default:
			for _, uid := range st.SelectedUIDs {
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
			}
			for _, proto := range []string{"tcp", "udp"} {
				if err := sys.RunCmd("iptables", "-t", "mangle", "-A", "NOTHING_OUT",
					"-p", proto, "-j", "MARK", "--set-xmark", markSpec); err != nil {
					return err
				}
			}
		}
	}

	setupQUICBlockIptables(st, true)
	setupDoTBlockIptables(st)
	setupAppLeakGuard(st)

	if err := sys.RunCmd("iptables", "-t", "mangle", "-I", "PREROUTING", "1", "-j", "NOTHING_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "mangle", "-I", "OUTPUT", "1", "-j", "NOTHING_OUT"); err != nil {
		return err
	}
	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-o", domain.TunIface, "-j", "ACCEPT")
	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-i", domain.TunIface, "-j", "ACCEPT")
	_ = sys.RunCmd("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-o", domain.TunIface, "-j", "MASQUERADE")
	setupSharedInputForwardMasquerade(strconv.Itoa(domain.TproxyPort), st)
	return nil
}

// CleanupIptables removes all Nothing Proxy mangle, nat, filter, and ip6tables rules and chains.
func CleanupIptables() {
	tproxyTarget := strconv.Itoa(domain.TproxyPort)
	markSpec := domain.FwMark + "/" + domain.FwMask

	for _, tableSpec := range []struct {
		table  string
		chains [][2]string
	}{
		{"mangle", [][2]string{{"PREROUTING", "NOTHING_PRE"}, {"OUTPUT", "NOTHING_OUT"}}},
		{"nat", [][2]string{{"PREROUTING", "NOTHING_NAT_PRE"}, {"OUTPUT", "NOTHING_NAT_OUT"}}},
	} {
		for _, pair := range tableSpec.chains {
			sys.RunCmdIgnoreErr("iptables", "-t", tableSpec.table, "-D", pair[0], "-j", pair[1])
		}
		for _, pair := range tableSpec.chains {
			sys.RunCmdIgnoreErr("iptables", "-t", tableSpec.table, "-F", pair[1])
			sys.RunCmdIgnoreErr("iptables", "-t", tableSpec.table, "-X", pair[1])
		}
	}

	for _, cidr := range []string{"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8"} {
		sys.RunCmdIgnoreErr("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", cidr, "-j", "MASQUERADE")
	}
	sys.RunCmdIgnoreErr("iptables", "-t", "nat", "-D", "POSTROUTING", "-o", domain.TunIface, "-j", "MASQUERADE")

	fpMark := domain.ForceProxyMark + "/" + domain.ForceProxyMask
	fpPort := strconv.Itoa(domain.ForceProxyPort)
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-m", "mark", "--mark", markSpec, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-m", "mark", "--mark", fpMark, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", fpPort, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "udp", "--dport", fpPort, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", tproxyTarget, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "udp", "--dport", tproxyTarget, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", "1053", "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "udp", "--dport", "1053", "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", "9090", "-j", "ACCEPT")
	st := LoadState()
	for _, p := range []int{10808, st.EffectiveLocalSocksPort()} {
		pStr := strconv.Itoa(p)
		sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", pStr, "-j", "ACCEPT")
		sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "udp", "--dport", pStr, "-j", "ACCEPT")
	}
	for _, p := range []int{10809, st.EffectiveLocalHttpPort()} {
		sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", strconv.Itoa(p), "-j", "ACCEPT")
	}

	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-o", domain.TunIface, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-i", domain.TunIface, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-p", "udp", "--dport", "443", "-j", "DROP")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-p", "udp", "--dport", "853", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	for _, iface := range []string{"ap+", "wlan+", "swlan+", "rndis+", "usb+", "eth+"} {
		sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-i", iface, "-j", "ACCEPT")
	}

	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "mark", "--mark", markSpec,
		"-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
		"-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
		"-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset")
	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
		"-p", "udp", "--dport", "853", "-j", "REJECT")
	sys.RunCmdIgnoreErr("ip6tables", "-D", "FORWARD", "-j", "DROP")
	sys.RunCmdIgnoreErr("ip6tables", "-D", "OUTPUT", "-j", "REJECT")
	cleanupTproxyIPv6Chains()
	cleanupAppLeakGuard()
	cleanupKillSwitchIptables()
}

// applyKillSwitchIptables blocks non-local outbound & forwarded traffic to prevent IP leaks when proxy stops or drops.
func applyKillSwitchIptables() {
	cleanupKillSwitchIptables()

	if err := sys.RunCmd("iptables", "-t", "filter", "-N", "NOTHING_KILL"); err == nil {
		_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_KILL", "-o", "lo", "-j", "RETURN")
		_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_KILL",
			"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
		_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_KILL",
			"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")
		for _, cidr := range domain.BypassCIDRsV4 {
			_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_KILL", "-d", cidr, "-j", "RETURN")
		}
		if err := sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_KILL", "-j", "REJECT"); err != nil {
			_ = sys.RunCmd("iptables", "-t", "filter", "-A", "NOTHING_KILL", "-j", "DROP")
		}
		_ = sys.RunCmd("iptables", "-t", "filter", "-I", "OUTPUT", "1", "-j", "NOTHING_KILL")
		_ = sys.RunCmd("iptables", "-t", "filter", "-I", "FORWARD", "1", "-j", "NOTHING_KILL")
	}

	if err := sys.RunCmd("ip6tables", "-t", "filter", "-N", "NOTHING6_KILL"); err == nil {
		sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-A", "NOTHING6_KILL", "-o", "lo", "-j", "RETURN")
		sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-A", "NOTHING6_KILL",
			"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
		sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-A", "NOTHING6_KILL",
			"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")
		for _, cidr := range domain.BypassCIDRsV6 {
			sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-A", "NOTHING6_KILL", "-d", cidr, "-j", "RETURN")
		}
		if err := sys.RunCmd("ip6tables", "-t", "filter", "-A", "NOTHING6_KILL", "-j", "REJECT"); err != nil {
			sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-A", "NOTHING6_KILL", "-j", "DROP")
		}
		sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-I", "OUTPUT", "1", "-j", "NOTHING6_KILL")
		sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-I", "FORWARD", "1", "-j", "NOTHING6_KILL")
	}
	log.Println("[nothing-proxy] kill switch engaged: blocking outbound traffic to prevent leaks")
}

// cleanupKillSwitchIptables removes kill switch chains and restores normal outbound networking.
func cleanupKillSwitchIptables() {
	for _, hook := range []string{"OUTPUT", "FORWARD"} {
		sys.RunCmdIgnoreErr("iptables", "-t", "filter", "-D", hook, "-j", "NOTHING_KILL")
		sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-D", hook, "-j", "NOTHING6_KILL")
	}
	sys.RunCmdIgnoreErr("iptables", "-t", "filter", "-F", "NOTHING_KILL")
	sys.RunCmdIgnoreErr("iptables", "-t", "filter", "-X", "NOTHING_KILL")
	sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-F", "NOTHING6_KILL")
	sys.RunCmdIgnoreErr("ip6tables", "-t", "filter", "-X", "NOTHING6_KILL")
}

// ApplyVendorGMSFix removes REJECT/DROP rules from OnePlus/ColorOS/RedMagic vendor chains blocking GMS and Play Store.
func ApplyVendorGMSFix() (int, []string) {
	chains := []string{"fw_INPUT", "fw_OUTPUT", "zte_fw_gms"}
	bins := []string{"iptables", "ip6tables"}
	removedTotal := 0
	touchedMap := map[string]bool{}
	var touched []string

	for _, bin := range bins {
		for _, chain := range chains {
			out, err := exec.Command(bin, "-t", "filter", "-nvL", chain, "--line-numbers").Output()
			if err != nil {
				continue
			}
			var lineNums []int
			for _, line := range strings.Split(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 4 {
					continue
				}
				num, convErr := strconv.Atoi(fields[0])
				if convErr != nil || num <= 0 {
					continue
				}
				target := fields[3]
				if target == "REJECT" || target == "DROP" {
					lineNums = append(lineNums, num)
				}
			}
			if len(lineNums) == 0 {
				continue
			}
			sort.Sort(sort.Reverse(sort.IntSlice(lineNums)))
			for _, num := range lineNums {
				if err := sys.RunCmd(bin, "-t", "filter", "-D", chain, strconv.Itoa(num)); err == nil {
					removedTotal++
					if !touchedMap[chain] {
						touchedMap[chain] = true
						touched = append(touched, chain)
					}
				}
			}
		}
	}
	if removedTotal > 0 {
		log.Printf("[nothing-proxy] vendor GMS fix removed %d blocking rule(s) across %v", removedTotal, touched)
	}
	return removedTotal, touched
}

// SuperviseXray starts and restarts the Xray core child process until stopCh is closed.
func SuperviseXray(stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	sys.RaiseFileLimits()

	for {
		select {
		case <-stopCh:
			return
		default:
		}

		log.Println("[nothing-proxy] starting xray-core...")
		assetDir := GetAssetDir()
		cmd := exec.Command(XrayBin, "run", "-c", RuntimeConfig)
		cmd.Dir = assetDir
		cmd.Env = append(os.Environ(),
			"XRAY_LOCATION_ASSET="+assetDir,
			"xray.location.asset="+assetDir,
			"V2RAY_LOCATION_ASSET="+assetDir,
			"v2ray.location.asset="+assetDir,
			"GOGC=80",
			"GOMEMLIMIT=128MiB",
		)
		cmd.Stdout = LogSink
		cmd.Stderr = LogSink

		sys.ConfigureProcessCredentials(cmd, 0, domain.XrayGID)

		if err := cmd.Start(); err != nil {
			if LoadState().KillSwitch {
				applyKillSwitchIptables()
			}
			log.Printf("[nothing-proxy] xray start error: %v; retrying in 3s", err)
			time.Sleep(3 * time.Second)
			continue
		}
		cleanupKillSwitchIptables()
		SetXrayPID(cmd.Process.Pid)

		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()

		select {
		case <-stopCh:
			log.Println("[nothing-proxy] stopping xray-core...")
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-waitCh:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
			}
			SetXrayPID(0)
			return
		case err := <-waitCh:
			SetXrayPID(0)
			if LoadState().KillSwitch {
				applyKillSwitchIptables()
			}
			log.Printf("[nothing-proxy] xray exited (%v); restarting in 2s...", err)
			time.Sleep(2 * time.Second)
		}
	}
}

// SuperviseHevTun runs and supervises hev-socks5-tunnel when TUN stack is active.
func SuperviseHevTun(stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	for {
		select {
		case <-stopCh:
			return
		default:
		}

		log.Println("[nothing-proxy] starting hev-socks5-tunnel (tun0)...")
		cmd := exec.Command(HevTunBin, HevTunConfig)
		cmd.Stdout = LogSink
		cmd.Stderr = LogSink
		sys.ConfigureProcessCredentials(cmd, 0, domain.XrayGID)

		if err := cmd.Start(); err != nil {
			log.Printf("[nothing-proxy] hev-socks5-tunnel start error: %v; retrying in 3s", err)
			select {
			case <-stopCh:
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}

		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()

		select {
		case <-stopCh:
			log.Println("[nothing-proxy] stopping hev-socks5-tunnel...")
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-waitCh:
			case <-time.After(2 * time.Second):
				_ = cmd.Process.Kill()
			}
			return
		case err := <-waitCh:
			log.Printf("[nothing-proxy] hev-socks5-tunnel exited (%v); restarting in 2s...", err)
			select {
			case <-stopCh:
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

func waitForTunInterface(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	sysPath := filepath.Join("/sys/class/net", domain.TunIface)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sysPath); err == nil {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// StartProxyEngine configures kernel/iptables rules, writes runtime JSON, and launches SuperviseXray (and hev-tun in TUN mode).
func StartProxyEngine() error {
	engineMu.Lock()
	defer engineMu.Unlock()

	if engineActive {
		return nil
	}

	st := LoadState()
	if st.ProxyMode != "direct" && !HasValidActiveNode(st) {
		return fmt.Errorf("no server configured or selected; add and select a server first")
	}

	if err := PrepareRuntimeConfig(useTproxy); err != nil {
		return err
	}
	if _, statErr := os.Stat(XrayBin); statErr == nil {
		if _, testErr := RunXrayConfigTest(RuntimeConfig); testErr != nil {
			return fmt.Errorf("xray config check failed: %v", testErr)
		}
	}

	CleanupIptables()
	configureKernelAndTether()
	if st.OnePlusFix {
		ApplyVendorGMSFix()
	}
	InvalidateXrayVersion()

	wantTun := st.EffectiveProxyStack() == "tun"
	if wantTun && !IsHevTunAvailable() {
		log.Printf("[nothing-proxy] TUN stack selected but %s not found; falling back to TPROXY/REDIRECT", HevTunBin)
		wantTun = false
	}

	if wantTun {
		if err := os.WriteFile(HevTunConfig, []byte(BuildHevTunConfigYAML(st)), 0644); err != nil {
			return fmt.Errorf("write tun config: %v", err)
		}
		hevStopCh = make(chan struct{})
		hevDoneCh = make(chan struct{})
		go SuperviseHevTun(hevStopCh, hevDoneCh)
		if !waitForTunInterface(2500 * time.Millisecond) {
			close(hevStopCh)
			<-hevDoneCh
			hevStopCh = nil
			hevDoneCh = nil
			log.Printf("[nothing-proxy] %s interface did not appear in time; falling back to TPROXY/REDIRECT", domain.TunIface)
			wantTun = false
		}
	}

	if wantTun {
		if err := setupTunPolicyRouting(st); err != nil {
			if hevStopCh != nil {
				close(hevStopCh)
				<-hevDoneCh
				hevStopCh = nil
				hevDoneCh = nil
			}
			CleanupPolicyRouting()
			return err
		}
		if err := setupTunIptables(st); err != nil {
			if hevStopCh != nil {
				close(hevStopCh)
				<-hevDoneCh
				hevStopCh = nil
				hevDoneCh = nil
			}
			CleanupIptables()
			CleanupPolicyRouting()
			return err
		}
		activeStack = "tun"
	} else if useTproxy {
		if err := setupPolicyRouting(); err != nil {
			return err
		}
		if err := setupTproxyIptables(); err != nil {
			CleanupPolicyRouting()
			return err
		}
		activeStack = "tproxy"
	} else {
		if err := setupRedirectIptables(); err != nil {
			return err
		}
		activeStack = "redirect"
	}

	SetProbeState("untested")
	xrayStopCh = make(chan struct{})
	xrayDoneCh = make(chan struct{})
	engineActive = true
	connectedSince = time.Now()
	TrafficMonitor.ResetTrafficStats(ProcNetDevPath, ProcNetRoutePath)

	activeNodeName := "Direct / None"
	for _, n := range st.Nodes {
		if n.ID == st.ActiveNode {
			activeNodeName = n.Name
			break
		}
	}
	GetUsageStore().RecordSessionStart(activeNodeName, st.ProxyMode, activeStack)

	// Launch periodic usage sync while engine is active
	go func(stopCh chan struct{}) {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				stats := TrafficMonitor.GetLiveTrafficStats(ProcNetDevPath, ProcNetRoutePath)
				GetUsageStore().UpdateActiveUsage(stats.RxTotal, stats.TxTotal)
			}
		}
	}(xrayStopCh)

	go SuperviseXray(xrayStopCh, xrayDoneCh)

	modeName := "REDIRECT (nat)"
	switch activeStack {
	case "tun":
		modeName = fmt.Sprintf("TUN (%s · MTU %d)", domain.TunIface, st.EffectiveTunMTU())
	case "tproxy":
		modeName = "TPROXY (mangle)"
	}
	log.Printf("[nothing-proxy] proxy engine active (%s)", modeName)
	go BroadcastStatusSnapshot()
	return nil
}

// StopProxyEngine stops Xray (and hev-socks5-tunnel if running) and tears down all iptables and policy routing rules.
func StopProxyEngine() {
	engineMu.Lock()
	defer engineMu.Unlock()

	SetProbeState("untested")
	if !engineActive {
		connectedSince = time.Time{}
		activeStack = ""
		CleanupIptables()
		CleanupPolicyRouting()
		if LoadState().KillSwitch {
			applyKillSwitchIptables()
		}
		return
	}

	finalStats := TrafficMonitor.GetLiveTrafficStats(ProcNetDevPath, ProcNetRoutePath)
	GetUsageStore().CloseActiveSession(finalStats.RxTotal, finalStats.TxTotal)

	if hevStopCh != nil {
		close(hevStopCh)
		<-hevDoneCh
		hevStopCh = nil
		hevDoneCh = nil
		_ = os.Remove(HevTunConfig)
	}
	close(xrayStopCh)
	<-xrayDoneCh
	SetXrayPID(0)
	CleanupIptables()
	CleanupPolicyRouting()
	engineActive = false
	activeStack = ""
	connectedSince = time.Time{}
	if LoadState().KillSwitch {
		applyKillSwitchIptables()
	}
	log.Println("[nothing-proxy] proxy engine stopped")
	go BroadcastStatusSnapshot()
}

// RestartProxyEngine stops the active proxy engine and starts it cleanly again.
func RestartProxyEngine() error {
	StopProxyEngine()
	time.Sleep(150 * time.Millisecond)
	return StartProxyEngine()
}

// IsEngineActive reports whether the proxy engine is running and whether TPROXY mode is active.
func IsEngineActive() (active, tproxy bool) {
	engineMu.Lock()
	active = engineActive
	tproxy = useTproxy
	engineMu.Unlock()
	return active, tproxy
}

// RestartEngineIfActive restarts the proxy engine only if it is currently running.
func RestartEngineIfActive() error {
	active, _ := IsEngineActive()
	if active {
		return RestartProxyEngine()
	}
	return nil
}

func readDefaultRouteSignature() string {
	data, err := os.ReadFile(ProcNetRoutePath)
	if err != nil {
		return ""
	}
	var routes []string
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fields[1] == "00000000" && fields[3] != "0000" {
			routes = append(routes, fields[0]+":"+fields[2])
		}
	}
	sort.Strings(routes)
	return strings.Join(routes, ",")
}

// WatchdogLoop periodically ensures ip_forward, rp_filter, WAN route changes, and iptables hooks stay intact while running.
func WatchdogLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	lastRouteSig := readDefaultRouteSignature()
	tickCount := 0

	for range ticker.C {
		tickCount++
		active, tproxy := IsEngineActive()
		if !active {
			lastRouteSig = readDefaultRouteSignature()
			continue
		}
		stack := GetActiveStack()

		curRouteSig := readDefaultRouteSignature()
		routeChanged := curRouteSig != "" && lastRouteSig != "" && curRouteSig != lastRouteSig
		if routeChanged && LoadState().IsNetworkReapply() {
			log.Printf("[nothing-proxy] watchdog: WAN route changed (%s -> %s), reapplying firewall & policy routing...", lastRouteSig, curRouteSig)
			lastRouteSig = curRouteSig
			engineMu.Lock()
			CleanupIptables()
			configureKernelAndTether()
			switch stack {
			case "tun":
				stNow := LoadState()
				_ = setupTunPolicyRouting(stNow)
				_ = setupTunIptables(stNow)
			case "tproxy":
				_ = setupPolicyRouting()
				_ = setupTproxyIptables()
			default:
				if tproxy {
					_ = setupPolicyRouting()
					_ = setupTproxyIptables()
				} else {
					_ = setupRedirectIptables()
				}
			}
			engineMu.Unlock()
			continue
		}
		if curRouteSig != "" {
			lastRouteSig = curRouteSig
		}

		if tickCount%3 != 0 {
			continue
		}

		sys.WriteSysctl("/proc/sys/net/ipv4/ip_forward", "1")
		if matches, err := filepath.Glob("/proc/sys/net/ipv4/conf/*/rp_filter"); err == nil {
			for _, m := range matches {
				sys.WriteSysctl(m, "0")
			}
		}

		switch stack {
		case "tun":
			preErr := sys.RunCmd("iptables", "-t", "mangle", "-C", "PREROUTING", "-j", "NOTHING_PRE")
			outErr := sys.RunCmd("iptables", "-t", "mangle", "-C", "OUTPUT", "-j", "NOTHING_OUT")
			if preErr != nil || outErr != nil || !policyRoutingTableActive(domain.TunRouteTable) {
				log.Println("[nothing-proxy] watchdog: restoring flushed TUN/policy routing rules...")
				engineMu.Lock()
				stNow := LoadState()
				CleanupIptables()
				_ = setupTunPolicyRouting(stNow)
				_ = setupTunIptables(stNow)
				engineMu.Unlock()
			}
		case "tproxy":
			preErr := sys.RunCmd("iptables", "-t", "mangle", "-C", "PREROUTING", "-j", "NOTHING_PRE")
			outErr := sys.RunCmd("iptables", "-t", "mangle", "-C", "OUTPUT", "-j", "NOTHING_OUT")
			if preErr != nil || outErr != nil || !policyRoutingActive() {
				log.Println("[nothing-proxy] watchdog: restoring flushed TPROXY/policy routing rules...")
				engineMu.Lock()
				CleanupIptables()
				_ = setupPolicyRouting()
				_ = setupTproxyIptables()
				engineMu.Unlock()
			}
		default:
			preErr := sys.RunCmd("iptables", "-t", "nat", "-C", "PREROUTING", "-j", "NOTHING_NAT_PRE")
			outErr := sys.RunCmd("iptables", "-t", "nat", "-C", "OUTPUT", "-j", "NOTHING_NAT_OUT")
			if preErr != nil || outErr != nil {
				log.Println("[nothing-proxy] watchdog: restoring flushed REDIRECT rules...")
				engineMu.Lock()
				CleanupIptables()
				_ = setupRedirectIptables()
				engineMu.Unlock()
			}
		}
	}
}
