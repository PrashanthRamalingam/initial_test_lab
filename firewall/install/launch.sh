#!/bin/sh
# Starts the firewall manager.  After a software update it also watches the
# first starts of the new version: if the new version has not come up cleanly
# after two attempts, the previous version is put back.
# This script is not replaced by updates.
APP=${ZG_APP:-/opt/zonegate}
DATA=${ZG_DATA:-/var/lib/zonegate}
MARK="$DATA/update-pending"

if [ -f "$MARK" ]; then
    tries=$(cat "$MARK" 2>/dev/null || echo 0)
    case "$tries" in ''|*[!0-9]*) tries=0 ;; esac
    if [ "$tries" -ge 2 ] && [ -d "$APP/zonegate.prev" ]; then
        rm -rf "$APP/zonegate.failed"
        mv "$APP/zonegate" "$APP/zonegate.failed"
        mv "$APP/zonegate.prev" "$APP/zonegate"
        rm -f "$MARK"
        : > "$DATA/update-rolled-back"
        echo "The updated version did not start; the previous version was restored." >&2
    else
        echo $((tries + 1)) > "$MARK"
    fi
fi

cd "$APP" || exit 1
exec python3 -m zonegate --data "$DATA" run "$@"
