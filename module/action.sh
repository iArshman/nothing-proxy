#!/system/bin/sh
MODDIR=${0%/*}

if "$MODDIR/bin/passwall-droid" status >/dev/null 2>&1; then
    echo "Stopping Noryx..."
    "$MODDIR/bin/passwall-droid" stop
else
    echo "Starting Noryx..."
    "$MODDIR/bin/passwall-droid" start &
    sleep 1
    "$MODDIR/bin/passwall-droid" status
fi
