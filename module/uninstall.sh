#!/system/bin/sh
MODDIR=${0%/*}
"$MODDIR/bin/nothing-proxy" stop
rm -f /data/adb/nothing-proxy.log
