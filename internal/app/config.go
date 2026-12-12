package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nothing-proxy/internal/domain"
	"nothing-proxy/internal/sys"
)

// Domain type aliases re-exported for callers within package app.
type (
	SubProfile            = domain.SubProfile
	NodeProfile           = domain.NodeProfile
	DNSConfig             = domain.DNSConfig
	GeoPreset             = domain.GeoPreset
	GeoConfig             = domain.GeoConfig
	GeoAssetFile          = domain.GeoAssetFile
	GeoAssetsStatus       = domain.GeoAssetsStatus
	PanelState            = domain.PanelState
	BackupBundle          = domain.BackupBundle
	NodeEditRequest       = domain.NodeEditRequest
	TargetStatus          = domain.TargetStatus
	ConnectivityStatus    = domain.ConnectivityStatus
	AndroidApp            = domain.AndroidApp
	TrafficStats          = domain.TrafficStats
	TetherInterface       = domain.TetherInterface
	TetherClient          = domain.TetherClient
	TetherClientsSnapshot = domain.TetherClientsSnapshot
	DailyUsage            = domain.DailyUsage
	SessionRecord         = domain.SessionRecord
	UsageSummary          = domain.UsageSummary
	PrivateDNSStatus      = domain.PrivateDNSStatus
)

// Build-time and runtime filesystem paths (overridden via main ldflags and tests).
var (
	BaseDir          = "/data/adb/modules/nothing-proxy"
	XrayBin          = BaseDir + "/bin/xray"
	HevTunBin        = BaseDir + "/bin/hev-socks5-tunnel"
	BaseConfig       = BaseDir + "/config/config.json"
	StateFile        = BaseDir + "/config/state.json"
	RuntimeConfig    = "/dev/nothing-proxy-xray.json"
	HevTunConfig     = "/dev/nothing-proxy-hev.yml"
	AssetDir         = BaseDir + "/bin"
	LogFile          = "/data/adb/nothing-proxy.log"
	PidFile          = "/dev/nothing-proxy.pid"
	PackagesFile     = "/data/system/packages.list"
	ProcNetDevPath   = "/proc/net/dev"
	ProcNetRoutePath = "/proc/net/route"
	ProcNetArpPath   = "/proc/net/arp"
	SysClassNetDir   = "/sys/class/net"
	DHCPLeaseGlobs   = []string{
		"/data/misc/dhcp/*lease*",
		"/data/misc/apexdata/com.android.tethering/misc/*lease*",
		"/data/misc/apexdata/com.android.tethering/*/*lease*",
		"/data/vendor/dhcp/*lease*",
	}
	WebListenAddr    = "0.0.0.0:9090"
	AppVersion       = "v1.2.0"
	DefaultGeoSource = "chocolate4u"

	PersistDir        = "/data/adb/nothing-proxy"
	PersistBaseConfig = PersistDir + "/config.json"
	PersistStateFile  = PersistDir + "/state.json"
	UsageFile         = PersistDir + "/usage.json"
)

// LogSink writes capped application logs, and TrafficMonitor tracks live WAN traffic stats.
var (
	LogSink         = sys.NewCappedLogWriter(LogFile)
	TrafficMonitor  = sys.NewTrafficMonitor()
	TetherCmdRunner sys.TetherCommandRunner

	stateMu        sync.Mutex
	engineMu       sync.Mutex
	engineActive   bool
	useTproxy      bool
	activeStack    string // "tproxy", "redirect", or "tun"
	connectedSince time.Time
	xrayStopCh     chan struct{}
	xrayDoneCh     chan struct{}
	hevStopCh      chan struct{}
	hevDoneCh      chan struct{}

	xrayVerMu         sync.Mutex
	cachedXrayVer     string
	modVerMu          sync.Mutex
	cachedModVer      string
	lastModPropPath   string
	lastModPropTime   time.Time
	lastModPropAppVer string
	xrayPidMu         sync.Mutex
	xrayPid           int

	probeStateMu sync.Mutex
	probeState   = "untested"
)

// GetActiveStack returns the currently active proxy stack label ("tun", "tproxy", or "redirect").
func GetActiveStack() string {
	engineMu.Lock()
	defer engineMu.Unlock()
	if activeStack != "" {
		return activeStack
	}
	if useTproxy {
		return "tproxy"
	}
	return "redirect"
}

// GetConnectedUptimeSec returns elapsed seconds since proxy engine started, or 0 if stopped.
func GetConnectedUptimeSec() int64 {
	engineMu.Lock()
	defer engineMu.Unlock()
	if !engineActive || connectedSince.IsZero() {
		return 0
	}
	sec := int64(time.Since(connectedSince).Seconds())
	if sec < 0 {
		return 0
	}
	return sec
}

// SetProbeState records the latest connectivity probe state ("verified", "no_internet", "failed", or "untested").
func SetProbeState(state string) {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "verified", "no_internet", "failed", "untested":
		probeStateMu.Lock()
		probeState = strings.ToLower(strings.TrimSpace(state))
		probeStateMu.Unlock()
	}
}

// GetProbeState returns the latest connectivity probe state.
func GetProbeState() string {
	probeStateMu.Lock()
	defer probeStateMu.Unlock()
	return probeState
}

// SetXrayPID records the active Xray core child PID (0 when stopped).
func SetXrayPID(pid int) {
	xrayPidMu.Lock()
	xrayPid = pid
	xrayPidMu.Unlock()
}

// GetXrayPID returns the tracked Xray core child PID, or 0 if not running.
func GetXrayPID() int {
	xrayPidMu.Lock()
	defer xrayPidMu.Unlock()
	return xrayPid
}

// GetAssetDir resolves the active geoip/geosite directory across AssetDir, bin/, config/, and BaseDir.
func GetAssetDir() string {
	for _, candidate := range []string{
		AssetDir,
		filepath.Join(BaseDir, "bin"),
		filepath.Join(BaseDir, "config"),
		BaseDir,
	} {
		if _, err := os.Stat(filepath.Join(candidate, "geoip.dat")); err == nil {
			return candidate
		}
	}
	return AssetDir
}

// GetModuleVersion reads the module version from module.prop with mtime caching, falling back to AppVersion.
func GetModuleVersion() string {
	modVerMu.Lock()
	defer modVerMu.Unlock()

	propFile := filepath.Join(BaseDir, "module.prop")
	stat, err := os.Stat(propFile)

	if cachedModVer != "" && lastModPropPath == propFile && lastModPropAppVer == AppVersion {
		if (err != nil && lastModPropTime.IsZero()) || (err == nil && stat.ModTime().Equal(lastModPropTime)) {
			return cachedModVer
		}
	}

	lastModPropPath = propFile
	lastModPropAppVer = AppVersion
	if err == nil {
		lastModPropTime = stat.ModTime()
		if data, readErr := os.ReadFile(propFile); readErr == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "version=") {
					if ver := strings.TrimPrefix(line, "version="); ver != "" {
						cachedModVer = ver
						return cachedModVer
					}
				}
			}
		}
	} else {
		lastModPropTime = time.Time{}
	}

	if AppVersion != "" {
		cachedModVer = AppVersion
		return cachedModVer
	}
	cachedModVer = "v1.0.0"
	return cachedModVer
}

// InvalidateModuleVersion clears the cached module version lookup.
func InvalidateModuleVersion() {
	modVerMu.Lock()
	cachedModVer = ""
	lastModPropTime = time.Time{}
	modVerMu.Unlock()
}

// GetXrayVersion queries XrayBin for its version string with caching.
func GetXrayVersion() string {
	xrayVerMu.Lock()
	defer xrayVerMu.Unlock()
	if cachedXrayVer != "" && cachedXrayVer != "Unknown" {
		return cachedXrayVer
	}

	out, err := exec.Command(XrayBin, "version").Output()
	if err != nil {
		out, err = exec.Command(XrayBin, "-version").Output()
	}
	if err != nil {
		cachedXrayVer = "Unknown"
		return cachedXrayVer
	}

	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 0 {
		firstLine := strings.TrimSpace(lines[0])
		fields := strings.Fields(firstLine)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Xray") {
			cachedXrayVer = "v" + strings.TrimPrefix(fields[1], "v")
		} else if firstLine != "" {
			if len(firstLine) > 36 {
				firstLine = firstLine[:36]
			}
			cachedXrayVer = firstLine
		} else {
			cachedXrayVer = "Unknown"
		}
	} else {
		cachedXrayVer = "Unknown"
	}
	return cachedXrayVer
}

// InvalidateXrayVersion clears the cached Xray version string.
func InvalidateXrayVersion() {
	xrayVerMu.Lock()
	cachedXrayVer = ""
	xrayVerMu.Unlock()
}
