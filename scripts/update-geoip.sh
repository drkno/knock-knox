#!/bin/sh
# Downloads the latest free DB-IP City and ASN databases into a folder (default: ./geoip).
# DB-IP publishes monthly, so running this once a month is enough. Restart `serve` afterwards.
# Data by https://db-ip.com, licensed CC BY 4.0.
set -eu
dir="${1:-geoip}"
mkdir -p "$dir"
now=$(date +%s)
day=$(date +%d)
this=$(date +%Y-%m)
# In the first hours of a month the new files may not exist yet.
then=$((now - 86400 * ${day#0}))
last=$(date -d "@$then" +%Y-%m 2>/dev/null || date -r "$then" +%Y-%m)
for kind in city asn; do
    tmp="$dir/.$kind.$$"
    ok=
    for month in "$this" "$last"; do
        url="https://download.db-ip.com/free/dbip-$kind-lite-$month.mmdb.gz"
        if wget -q -O "$tmp.gz" "$url" 2>/dev/null || curl -fsSL -o "$tmp.gz" "$url" 2>/dev/null; then
            ok=1
            break
        fi
    done
    [ -n "$ok" ] || { echo "could not download the $kind database" >&2; rm -f "$tmp.gz"; exit 1; }
    gunzip -c "$tmp.gz" > "$tmp"
    # Every valid file carries this marker near its end. Alpine's grep can't search binary data,
    # so keep only the letters.
    tail -c 131072 "$tmp" | LC_ALL=C tr -dc 'A-Za-z.' | grep -q 'MaxMind.com' || { echo "the $kind database looks damaged" >&2; rm -f "$tmp" "$tmp.gz"; exit 1; }
    chmod 644 "$tmp"
    mv "$tmp" "$dir/$kind.mmdb"
    rm -f "$tmp.gz"
    echo "$kind: $month"
done
