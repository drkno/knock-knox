# Knock-Knox

A small HTTP honeypot. nginx hands it every request that has no matching site. It answers with nginx's own 404, records what was sent, and shows you who is trying what.

It assumes it will be attacked, so it is built to be worthless to an attacker: **neither container has any network**, and the part that reads hostile input can't reach the database.

```
internet -> nginx -> [collect] -> [serve] -> SQLite
                     no network   no network
your LAN -> nginx -------------------^ dashboard
```

| Container | Job |
|---|---|
| `collect` | Reads one size-limited request, sends a fixed 404, passes on a record |
| `serve` | Names the attack, stores it, serves the dashboard |

They share one image and talk over Unix sockets.

## Set up

1. Create the folders next to `docker-compose.yml`. Each container can write only to its own.

   ```bash
   mkdir -p run/in run/events run/ui data geoip && chown 10001:10000 run/in && chown 10002:10000 run/events run/ui data && chmod 750 run/events data
   ```

2. Edit `docker-compose.yml`: set `TZ` and `UI_HOSTS`, then start it.

   ```bash
   docker compose up -d
   ```

3. Give the nginx container `run/in` as `/run/hp-in` and `run/ui` as `/run/hp-ui`.

4. Add the files in `deploy/nginx` to your nginx config:

   | File | Use |
   |---|---|
   | `honeypot-upstream.conf` | Include once inside `http`. Set your own networks and uptime monitor in it |
   | `honeypot-proxy.conf` | Used by the next file, which expects both in `/config/nginx` |
   | `honeypot-location.conf` | Include in each server that falls back to the honeypot |
   | `default-site.conf` | Catches every unknown name. Also has `/honeypot-health` for an uptime monitor |
   | `lan-only-site.example.conf` | Makes a LAN-only site look like it doesn't exist from outside |
   | `dashboard.conf` | The dashboard, for your LAN only |

5. Check that nginx's `http` section has `server_tokens off;`. The honeypot's 404 matches nginx's only without a version number.

**Keep the dashboard on your LAN.** It has no login of its own.

## Settings

All are environment variables for `serve`, unless noted.

| Name | Default | Meaning |
|---|---|---|
| `TZ` | `UTC` | Time zone for the dashboard |
| `UI_HOSTS` | any | Hostnames the dashboard answers to, separated by commas |
| `MAX_DB_GB` | `20` | The oldest requests are dropped above this. Totals, passwords and tokens are kept, unless seen fewer than 5 times. Your own tokens are always kept, up to 1,000 |
| `OWN_NETWORKS` | private ranges | Networks counted as your own traffic |
| `OWN_EXTRA` | none | More addresses of yours, such as uptime monitors |
| `MONITOR_AGENTS` | `Uptime-Kuma` | User agents counted as yours, unless the request is an attack |
| `MAX_PER_IP_PER_MINUTE` | `300` | For `collect`. Requests above this are counted, not stored. An IPv6 /64 counts as one address |

## What it keeps

Requests are stored in full: headers, body (first 64 KB), and any usernames, passwords and tokens tried. There are exceptions, because real people and apps end up here too:

- **Tokens for services you run** (Plex, Jellyfin, Sonarr and similar) are always masked to their first and last four characters, with a SHA-256 fingerprint. The Credentials page lists them so you can rotate them.
- **Other tokens and cookies** are kept only when the request was an attack.
- **Requests from your own networks, or for your own LAN-only sites,** keep no query values, cookies, passwords or bodies, even when they look like an attack. You might be the one sending them, away from home. The attack is still named and counted.

Passwords sent to a name you don't serve are stored as they arrived.

## Imported requests

Requests copied in from an older honeypot are labelled, because it may have recorded less. Two bits of `event.flags` mark them: 64 for imported, and 128 for an address the visitor could have faked. In Explore, `imported:no` and `forgeable:no` leave them out.

## Attack rules

- `rules/http_exploits.json` is the attack database from [knock-knock](https://github.com/djkurlander/knock-knock) (MIT), unmodified.
- `rules/local.json` adds names for things it doesn't cover.

`scripts/update-rules.sh` fetches the latest version. The tests check that this program agrees with knock-knock on all of its own test cases. To change rules without rebuilding, mount a folder containing either file at `/rules`.

## GeoIP

The image includes the DB-IP City and ASN databases from the month it was built. To use newer ones, run `scripts/update-geoip.sh geoip` monthly and restart `serve`. `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` also work.

IP geolocation by [DB-IP](https://db-ip.com), licensed CC BY 4.0.

## Develop

```bash
cargo test
```

To try it without nginx, run each of these in its own terminal and open http://127.0.0.1:8081. Requests to http://127.0.0.1:8080 are recorded.

```bash
scripts/update-geoip.sh geoip && mkdir -p data && DATA_DIR=data GEOIP_DIR=geoip EVENTS_SOCKET=tcp:127.0.0.1:8082 UI_LISTEN=tcp:127.0.0.1:8081 cargo run -- serve
```

```bash
EVENTS_SOCKET=tcp:127.0.0.1:8082 COLLECT_LISTEN=tcp:127.0.0.1:8080 cargo run -- collect
```

## Not included yet

Banning addresses from your other services. That comes in a later version.
