# Knock-Knox

> Advanced HTTP Honeypot Telemetry — real-time attack visualisation on a 3D globe dashboard.

Knock-Knox runs two HTTP servers side by side: a **honeypot** that silently records every inbound request and returns a convincing decoy response, and a **dashboard** that visualises that telemetry in real time via WebSocket. Attacks appear as arcs on a rotating 3D globe, with supporting stats panels, a searchable live feed, and a per-request inspector.

---

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Quick Start (local)](#quick-start-local)
- [Configuration](#configuration)
- [Project Structure](#project-structure)
- [Development](#development)
  - [Rebuilding the JS bundle](#rebuilding-the-js-bundle)
  - [Customising the decoy response](#customising-the-decoy-response)
  - [Adding exploit signatures](#adding-exploit-signatures)
  - [Ignoring IPs](#ignoring-ips)
- [Docker](#docker)
- [Dashboard Reference](#dashboard-reference)
  - [Live Feed columns](#live-feed-columns)
  - [Stats panels](#stats-panels)
  - [Request Inspector](#request-inspector)
- [Data & Privacy](#data--privacy)
- [License](#license)

---

## Features

- **Dual-server design** — honeypot (port 8080) and dashboard (port 8081) run independently; only the dashboard port needs to be exposed to operators.
- **Convincing decoy** — every honeypot response mirrors a static nginx 403 page with realistic headers (`server`, `etag`, `vary`). Attackers see nothing unusual.
- **Real-time WebSocket telemetry** — new requests appear on the dashboard within milliseconds, with a Geiger-counter audio click.
- **3D globe** — attack arcs and country heatmap rendered with [globe.gl](https://globe.gl/) / Three.js.
- **GeoIP + ASN resolution** — country and ISP resolved from the source IP using DB-IP databases (downloaded automatically if absent).
- **Exploit signature matching** — regex-based engine matches against path, user-agent, body, and HTTP method. Signatures are loaded from `http_exploits.json` (downloaded from GitHub if absent).
- **Credential extraction** — parses Basic Auth headers, URL-encoded bodies, query parameters, and JSON bodies for username/password fields.
- **Configurable live feed** — all 19 request fields are available as toggleable table columns; selection persists to `localStorage`.
- **Full-text search** — searches up to 500 historical records across IP, path, user-agent, exploit name, country, ISP, credentials, payload, and more.
- **Stats panels** — top exploits, IPs, credentials, countries, user agents, HTTP methods, payload sizes, and repeated payload hashes.
- **IPv4 + IPv6** — both servers bind to `[::]` (dual-stack); IPv4-mapped addresses are transparently unwrapped so stored IPs are always in their canonical form.
- **Responsive UI** — adapts from desktop (≥960 px, viewport-locked 3-column grid) through medium (600–959 px, single-column scrollable) to mobile (<600 px, compact header).
- **Docker** — multi-stage build produces a minimal `scratch` image (~single binary + data files).

---

## Architecture

```
                 ┌─────────────────────────────────────────┐
Internet ──────▶ │  Honeypot Server  :8080                 │
                 │  (axum, any path) ──▶ log ──▶ SQLite    │
                 │                         └──▶ WS broadcast│
                 └────────────────────────┬────────────────┘
                                          │ broadcast channel
                 ┌────────────────────────▼────────────────┐
Operator ──────▶ │  Dashboard Server :8081                  │
                 │  /           → index.html                │
                 │  /static/*   → style.css, bundle.js      │
                 │  /api/requests → last 50 records (JSON)  │
                 │  /api/stats    → aggregated stats (JSON) │
                 │  /api/search   → full-text search (JSON) │
                 │  /ws           → WebSocket live feed     │
                 └─────────────────────────────────────────┘
```

**Tech stack**

| Layer | Technology |
|---|---|
| Backend | Rust · [axum](https://github.com/tokio-rs/axum) · [tokio](https://tokio.rs/) |
| Database | SQLite via [sqlx](https://github.com/launchbadge/sqlx) |
| GeoIP | [maxminddb](https://github.com/oschwald/maxminddb-rust) + DB-IP MMDB files |
| Exploit matching | [fancy-regex](https://github.com/fancy-regex/fancy-regex) |
| Frontend | Vanilla JS · [globe.gl](https://globe.gl/) · [Three.js](https://threejs.org/) |
| Bundler | [esbuild](https://esbuild.github.io/) |
| Fonts/Icons | Google Fonts (Orbitron, Inter) · Font Awesome 6 |

---

## Prerequisites

**Local development**

- Rust toolchain (stable, 2024 edition) — install via [rustup](https://rustup.rs/)
- Node.js ≥ 18 and npm — for building the JS bundle

**Docker build**

- Docker with BuildKit enabled (no local Rust or Node required)

---

## Quick Start (local)

```bash
# 1. Clone and enter the repo
git clone <repo-url>
cd knockknock2

# 2. Build the JS bundle (one-time, or after editing static/app.js)
npm install
npm run build

# 3. Build and run the Rust server
cargo run --release

# Honeypot listens on  http://[::]:8080
# Dashboard listens on http://[::]:8081
```

Open `http://localhost:8081` in your browser. Send test traffic to `http://localhost:8080` to see it appear on the dashboard.

On first run, if the GeoIP databases (`dbip-country.mmdb`, `dbip-asn.mmdb`) or the exploit signatures (`http_exploits.json`) are missing, they are downloaded automatically before the server starts accepting connections.

---

## Configuration

All configuration is via environment variables:

| Variable | Default | Description |
|---|---|---|
| `PORT_HONEYPOT` | `8080` | Port the honeypot server binds to |
| `PORT_DASHBOARD` | `8081` | Port the dashboard server binds to |
| `SSL_CERT_FILE` | *(system default)* | Path to CA certificate bundle (set automatically in Docker) |

Both servers bind to `[::]` (IPv6 wildcard with dual-stack IPv4 fallback). To restrict to a specific interface, modify `src/main.rs`.

---

## Project Structure

```
knockknock2/
├── src/
│   ├── main.rs           # Server setup, honeypot handler, dashboard API routes
│   ├── db.rs             # SQLite schema, logging, stats queries, search
│   ├── geoip.rs          # GeoIP + ASN resolution (DB-IP MMDB)
│   ├── exploits.rs       # Exploit signature loading and regex matching
│   ├── credentials.rs    # Credential extraction (Basic Auth, form, JSON, query)
│   ├── proxy.rs          # Decoy response construction
│   └── ignored.rs        # IP ignore-list loader
├── static/
│   ├── app.js            # Frontend source (ES modules, bundled by esbuild)
│   ├── setup.js          # Three.js window export (bundled with app.js)
│   ├── bundle.js         # Built output — DO NOT edit directly (git-ignored)
│   ├── index.html        # Dashboard HTML
│   └── style.css         # Dashboard styles
├── http_exploits.json    # Exploit signature database (downloaded if absent)
├── honeypot_response.html# Decoy HTML returned to attackers
├── ignored_ips.txt       # IPs to silently ignore (one per line, # = comment)
├── dbip-country.mmdb     # GeoIP country database (downloaded if absent, git-ignored)
├── dbip-asn.mmdb         # GeoIP ASN/ISP database (downloaded if absent, git-ignored)
├── Cargo.toml
├── package.json
├── Dockerfile
└── .dockerignore
```

---

## Development

### Rebuilding the JS bundle

The frontend source lives in `static/app.js` and is bundled into `static/bundle.js` by esbuild. `bundle.js` is git-ignored; rebuild it whenever you change any frontend JS:

```bash
npm run build        # one-off build
npm run watch        # rebuild on every file change (development)
```

The Rust server reads static files from disk at runtime (not embedded), so a browser refresh after rebuilding picks up changes without restarting the server.

### Customising the decoy response

Edit `honeypot_response.html`. The proxy service reads this file at startup and caches it in memory. The response is served with nginx-like headers (`server: nginx`, `etag`, `vary`) to make the honeypot indistinguishable from a real nginx host.

### Adding exploit signatures

`http_exploits.json` is a JSON array of signature objects. Each object may contain any combination of:

```jsonc
{
  "name": "Log4Shell RCE",
  "cve": "CVE-2021-44228",
  "priority": 100,
  "purpose": "Remote code execution via JNDI injection",
  "path_pattern":   ".*",
  "ua_pattern":     "\\$\\{jndi:",
  "body_pattern":   "\\$\\{jndi:",
  "method_pattern": null
}
```

All pattern fields are [fancy-regex](https://github.com/fancy-regex/fancy-regex) expressions (a superset of RE2 with lookahead/lookbehind). A request matches a signature when **all non-null patterns** match. Signatures are sorted by `priority` (descending) and the first match wins.

If `http_exploits.json` is absent at startup, the server attempts to download a community-maintained version from GitHub. To use your own, simply provide the file before starting.

### Ignoring IPs

Add IP addresses (one per line) to `ignored_ips.txt`. Lines beginning with `#` are treated as comments. Ignored IPs receive the decoy response but are not logged to the database.

```
# Internal scanners
192.168.1.100
10.0.0.55
2001:db8::1
```

The file is read once at startup; restart the server to pick up changes.

---

## Docker

### Build

```bash
docker build -t knockknock2 .
```

The build has three stages:
1. **js-builder** (`node:22-alpine`) — runs `npm ci` and esbuild to produce `bundle.js`.
2. **rust-builder** (`rust:1.87-alpine`) — compiles a fully static binary via the `x86_64-unknown-linux-musl` target with `OPENSSL_STATIC=1`.
3. **scratch** — contains only the stripped binary, CA certificates, GeoIP databases, and runtime data files. No shell, no OS, no package manager.

### Run

```bash
docker run -d \
  --name knockknock2 \
  -p 8080:8080 \
  -p 8081:8081 \
  -v $(pwd)/data:/data \
  knockknock2
```

> **Note:** The SQLite database (`honeypot.db`) is written to the container's working directory (`/`). Mount a volume if you want it to survive container restarts:
> ```bash
> -v knockknock2-db:/
> ```
> Or change `WORKDIR` in the Dockerfile to a dedicated path and adjust accordingly.

### Environment variables (Docker)

```bash
docker run ... \
  -e PORT_HONEYPOT=80 \
  -e PORT_DASHBOARD=8081 \
  knockknock2
```

### Updating GeoIP databases in Docker

The GeoIP `.mmdb` files are baked into the image at build time from the build context. To update them, place fresh copies of `dbip-country.mmdb` and `dbip-asn.mmdb` in the project root and rebuild the image. Alternatively, mount updated files over the baked-in ones at runtime:

```bash
docker run ... \
  -v $(pwd)/dbip-country.mmdb:/dbip-country.mmdb:ro \
  -v $(pwd)/dbip-asn.mmdb:/dbip-asn.mmdb:ro \
  knockknock2
```

---

## Dashboard Reference

### Live Feed columns

All 19 columns are toggleable via the **COLUMNS** button. The selection is saved to `localStorage` and restored on reload.

| Column | Description |
|---|---|
| TIMESTAMP | Request arrival time |
| SOURCE IP | Client IP address (IPv4 or IPv6, unwrapped) |
| COUNTRY | Country name with flag |
| CC | ISO 3166-1 alpha-2 country code |
| ISP | Autonomous system organisation name |
| METHOD | HTTP method (GET, POST, PUT, DELETE, PATCH, …) |
| PATH | Request URI including query string |
| HOSTNAME | `Host` header value |
| EXPLOIT | Matched exploit signature name |
| CVE | CVE identifier of the matched exploit |
| CREDENTIALS | Extracted username:password pair |
| USERNAME | Extracted username only |
| PASSWORD | Extracted password only |
| USER AGENT | `User-Agent` header value |
| SIZE | Payload size in bytes |
| HASH | First 12 characters of the SHA-256 payload hash |
| PAYLOAD | First 40 characters of the raw request body |
| LAT | Resolved latitude (country centroid) |
| LNG | Resolved longitude (country centroid) |

### Stats panels

| Tab | Content |
|---|---|
| EXPLOITS | Top 10 matched exploit signatures |
| IPS | Top 10 attacking IP addresses |
| CREDS | Top 10 username:password pairs |
| GEO | Top 100 countries (also drives globe heatmap) |
| UA | Top 10 user agents |
| METHOD | All observed HTTP methods |
| PAYLOAD | Payload size distribution + top 10 repeated payload hashes |

### Request Inspector

Click any row in the live feed to open the **Request Inspector** drawer. It shows the full detail of the selected request: hostname, source IP, country, ISP, coordinates, HTTP method and path, user agent, matched exploit and CVE, extracted credentials, raw payload (up to 4 KB), and full SHA-256 hash.

On desktop the inspector slides in from the right. On medium and mobile viewports it rises as a bottom sheet. Click the backdrop or the ✕ button to close it.

---

## Data & Privacy

- All data is stored locally in `honeypot.db` (SQLite). Nothing is sent to external services except the automatic database downloads on first run.
- Payloads larger than 4 096 bytes are not stored (only their SHA-256 hash and size are recorded).
- The GeoIP databases are sourced from [DB-IP](https://db-ip.com/) via the [`@ip-location-db`](https://github.com/sapics/ip-location-db) npm package mirror on jsDelivr. They are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Exploit signatures are sourced from the [djkurlander/knock-knock](https://github.com/djkurlander/knock-knock) repository.
