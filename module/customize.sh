#!/system/bin/sh
SKIPUNZIP=0

ui_print "- Detecting device CPU architecture: $ARCH"

case "$ARCH" in
  arm)
    if [ ! -f "$MODPATH/bin/arm/nothing-proxy" ] || [ ! -f "$MODPATH/bin/arm/xray" ]; then
      abort "! Missing ARMv7 binaries in this package (detected: $ARCH). Please install the universal or armeabi-v7a zip."
    fi
    ui_print "- Installing ARMv7 (armeabi-v7a) binaries for Android 6+"
    cp -f "$MODPATH/bin/arm/nothing-proxy" "$MODPATH/bin/nothing-proxy"
    cp -f "$MODPATH/bin/arm/xray" "$MODPATH/bin/xray"
    if [ -f "$MODPATH/bin/arm/hev-socks5-tunnel" ]; then
      cp -f "$MODPATH/bin/arm/hev-socks5-tunnel" "$MODPATH/bin/hev-socks5-tunnel"
    fi
    ;;
  arm64)
    if [ ! -f "$MODPATH/bin/arm64/nothing-proxy" ] || [ ! -f "$MODPATH/bin/arm64/xray" ]; then
      abort "! Missing ARM64 binaries in this package (detected: $ARCH). Please install the universal or arm64-v8a zip."
    fi
    ui_print "- Installing ARM64 (arm64-v8a) binaries"
    cp -f "$MODPATH/bin/arm64/nothing-proxy" "$MODPATH/bin/nothing-proxy"
    cp -f "$MODPATH/bin/arm64/xray" "$MODPATH/bin/xray"
    if [ -f "$MODPATH/bin/arm64/hev-socks5-tunnel" ]; then
      cp -f "$MODPATH/bin/arm64/hev-socks5-tunnel" "$MODPATH/bin/hev-socks5-tunnel"
    fi
    ;;
  x64|x86_64)
    if [ ! -f "$MODPATH/bin/x86_64/nothing-proxy" ] || [ ! -f "$MODPATH/bin/x86_64/xray" ]; then
      abort "! Missing x86_64 binaries in this package (detected: $ARCH). Please install the universal or x86_64 zip."
    fi
    ui_print "- Installing x86_64 (amd64) binaries"
    cp -f "$MODPATH/bin/x86_64/nothing-proxy" "$MODPATH/bin/nothing-proxy"
    cp -f "$MODPATH/bin/x86_64/xray" "$MODPATH/bin/xray"
    if [ -f "$MODPATH/bin/x86_64/hev-socks5-tunnel" ]; then
      cp -f "$MODPATH/bin/x86_64/hev-socks5-tunnel" "$MODPATH/bin/hev-socks5-tunnel"
    fi
    ;;
  *)
    abort "! Unsupported architecture: $ARCH (requires arm, arm64, or x86_64)"
    ;;
esac

rm -rf "$MODPATH/bin/arm" "$MODPATH/bin/arm64" "$MODPATH/bin/x86_64"

# --------------------------------------------------------------------------
# Preserve user configuration (config.json) & UI state (state.json)
# --------------------------------------------------------------------------
OLD_MOD="/data/adb/modules/nothing-proxy"
PERSIST_DIR="/data/adb/nothing-proxy"
mkdir -p "$PERSIST_DIR"
mkdir -p "$MODPATH/config"

# 1. Preserve or restore state.json (UI state: nodes, subscriptions, DNS, app split tunneling)
if [ -f "$OLD_MOD/config/state.json" ]; then
  ui_print "- Preserving existing UI configuration (nodes, subscriptions, DNS, apps)"
  cp -f "$OLD_MOD/config/state.json" "$MODPATH/config/state.json"
  cp -f "$OLD_MOD/config/state.json" "$PERSIST_DIR/state.json"
elif [ -f "$PERSIST_DIR/state.json" ]; then
  ui_print "- Restoring UI configuration from persistent storage"
  cp -f "$PERSIST_DIR/state.json" "$MODPATH/config/state.json"
fi

# 2. Preserve or restore config.json (Base Xray core configuration)
if [ -f "$OLD_MOD/config/config.json" ]; then
  ui_print "- Preserving existing base Xray config (config.json)"
  cp -f "$OLD_MOD/config/config.json" "$MODPATH/config/config.json"
  cp -f "$OLD_MOD/config/config.json" "$PERSIST_DIR/config.json"
elif [ -f "$PERSIST_DIR/config.json" ]; then
  ui_print "- Restoring base Xray config from persistent storage"
  cp -f "$PERSIST_DIR/config.json" "$MODPATH/config/config.json"
else
  # Fresh installation: initialize persistent backup
  cp -f "$MODPATH/config/config.json" "$PERSIST_DIR/config.json"
fi

# --------------------------------------------------------------------------
# Setup geoip.dat and geosite.dat ruleset symlinks
# --------------------------------------------------------------------------
# Clean legacy duplicate files in config/ and module root, then symlink to bin/
rm -f "$MODPATH/config/geoip.dat" "$MODPATH/config/geosite.dat"
rm -f "$MODPATH/geoip.dat" "$MODPATH/geosite.dat"
ln -sf "$MODPATH/bin/geoip.dat" "$MODPATH/config/geoip.dat"
ln -sf "$MODPATH/bin/geosite.dat" "$MODPATH/config/geosite.dat"
ln -sf "$MODPATH/bin/geoip.dat" "$MODPATH/geoip.dat"
ln -sf "$MODPATH/bin/geosite.dat" "$MODPATH/geosite.dat"

mkdir -p "$MODPATH/system/bin"
cat << 'CLI' > "$MODPATH/system/bin/nothing-proxy"
#!/system/bin/sh
exec /data/adb/modules/nothing-proxy/bin/nothing-proxy "$@"
CLI

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm_recursive "$PERSIST_DIR" 0 0 0755 0644
set_perm "$MODPATH/bin/nothing-proxy" 0 0 0755
set_perm "$MODPATH/bin/xray" 0 0 0755
if [ -f "$MODPATH/bin/hev-socks5-tunnel" ]; then
  set_perm "$MODPATH/bin/hev-socks5-tunnel" 0 0 0755
fi
set_perm "$MODPATH/system/bin/nothing-proxy" 0 0 0755

ui_print "- Web Control Panel: http://127.0.0.1:9090 (or http://<device-ip>:9090)"
