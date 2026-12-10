#!/system/bin/sh
MODDIR=${0%/*}

if "$MODDIR/bin/nothing-proxy" status >/dev/null 2>&1; then
    echo "Stopping Nothing Proxy..."
    "$MODDIR/bin/nothing-proxy" stop
else
    echo "Starting Nothing Proxy..."
    "$MODDIR/bin/nothing-proxy" start &
    sleep 1
    "$MODDIR/bin/nothing-proxy" status
fi
