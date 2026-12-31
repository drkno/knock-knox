//! Dashboard pages. Read-only, apart from marking a token as rotated.
use super::geo::Geo;
use super::query::{self, cat_slug, group_name};
use super::rules::Rules;
use super::store::{self, DAY, DIM_HOST, DIM_PATH, HOUR, Live, Msg, Pool};
use super::view::*;
use crate::record::*;
use askama::Template;
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as Sse, KeepAlive, Sse as SseStream};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

#[derive(Clone)]
pub struct App {
    pub pool: Arc<Pool>,
    pub live: broadcast::Sender<Live>,
    pub tx: mpsc::WeakSender<Msg>,
    pub rules: Arc<Rules>,
    pub geo: Arc<Geo>,
    /// Hostnames the dashboard answers to. Empty means any.
    pub hosts: Vec<String>,
    pub cache: Cache,
}
/// Rendered summary pages, kept briefly.
pub type Cache = Arc<Mutex<HashMap<String, (Instant, String)>>>;
const CACHE_FOR: Duration = Duration::from_secs(20);

type Params = HashMap<String, String>;
type Out = Result<Response, Failure>;
type Sql<T> = rusqlite::Result<T>;

pub struct Failure(StatusCode, String);
impl From<String> for Failure {
    fn from(e: String) -> Failure {
        let slow = e.contains("interrupted");
        if !slow {
            eprintln!("web: {e}");
        }
        let why = if slow { "That took too long. Try a shorter period or a narrower search." } else { "Something went wrong. The container log has details." };
        Failure(StatusCode::INTERNAL_SERVER_ERROR, why.into())
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut p = Page::new("", if self.0 == StatusCode::NOT_FOUND { "Not found" } else { "Can’t show this page" });
        p.sub = self.1;
        (self.0, Html(p.render().unwrap_or_default())).into_response()
    }
}
fn missing(what: &str) -> Failure {
    Failure(StatusCode::NOT_FOUND, format!("There is no such {what}. It may have been removed to save space."))
}

pub fn router(app: App) -> axum::Router {
    axum::Router::new()
        .route("/", get(overview))
        .route("/explore", get(explore_page))
        .route("/export", get(export))
        .route("/request/{id}", get(request))
        .route("/request/{id}/body", get(body))
        .route("/attacks", get(attacks))
        .route("/attack/{id}", get(attack))
        .route("/sources", get(sources))
        .route("/source/{ip}", get(source))
        .route("/credentials", get(credentials))
        .route("/token/find", get(find_token))
        .route("/token/{id}", get(token))
        .route("/token/{id}/{state}", post(rotate))
        .route("/health", get(health))
        .route("/healthz", get(|| async { "ok" }))
        .route("/live", get(live))
        .route("/static/app.css", get(|| async { asset("text/css", include_str!("../../static/app.css")) }))
        .route("/static/app.js", get(|| async { asset("text/javascript", include_str!("../../static/app.js")) }))
        .route("/static/icon.svg", get(|| async { asset("image/svg+xml", include_str!("../../static/icon.svg")) }))
        .fallback(|| async { missing("page") })
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

fn asset(kind: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

/// Checks who is asking, then sets headers that keep attacker text inert whatever a page contains.
async fn guard(State(app): State<App>, req: Request, next: Next) -> Response {
    let mut res = match refuse(&app, &req) {
        Some(r) => r,
        None => next.run(req).await,
    };
    let h = res.headers_mut();
    for (k, v) in [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        h.insert(k, header::HeaderValue::from_static(v));
    }
    h.entry("cache-control").or_insert(header::HeaderValue::from_static("no-store"));
    res
}

/// A Host header without its port. IPv6 addresses keep their brackets.
fn host_name(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

/// Turns away unknown hostnames (DNS rebinding) and actions started by other sites.
fn refuse(app: &App, req: &Request) -> Option<Response> {
    let get = |k: &str| req.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let host = get("host");
    let known = app.hosts.is_empty() || app.hosts.iter().any(|h| h.eq_ignore_ascii_case(host_name(&host)));
    let same_site = match get("sec-fetch-site").as_str() {
        "" => get("origin").split_once("://").is_some_and(|(_, o)| o == host),
        s => s == "same-origin",
    };
    if !known {
        Some((StatusCode::MISDIRECTED_REQUEST, "unknown host").into_response())
    } else if req.method() != "GET" && req.method() != "HEAD" && !same_site {
        Some((StatusCode::FORBIDDEN, "cross-site request refused").into_response())
    } else {
        None
    }
}

fn html(p: &Page) -> Result<String, String> {
    p.render().map_err(|e| e.to_string())
}

/// Runs the queries for a page off the async threads, then renders it.
async fn page<F>(app: &App, f: F) -> Out
where
    F: FnOnce(&Connection) -> Sql<Option<Page>> + Send + 'static,
{
    match app.pool.run(f).await? {
        Some(p) => Ok(Html(html(&p)?).into_response()),
        None => Err(missing("record")),
    }
}

/// As `page`, but reuses a recent result for the same address.
async fn cached<F>(app: &App, key: String, f: F) -> Out
where
    F: FnOnce(&Connection) -> Sql<Page> + Send + 'static,
{
    let lock = || app.cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, s)) = lock().get(&key)
        && at.elapsed() < CACHE_FOR
    {
        return Ok(Html(s.clone()).into_response());
    }
    let s = html(&app.pool.run(f).await?)?;
    let mut c = lock();
    c.retain(|_, v| v.0.elapsed() < CACHE_FOR);
    c.insert(key, (Instant::now(), s.clone()));
    Ok(Html(s).into_response())
}

// ---- Periods ----

#[derive(Clone, Copy, PartialEq)]
struct Span {
    key: &'static str,
    label: &'static str,
    days: i64,
}
const SPANS: &[Span] = &[
    Span { key: "24h", label: "24 hours", days: 1 },
    Span { key: "7d", label: "7 days", days: 7 },
    Span { key: "30d", label: "30 days", days: 30 },
    Span { key: "90d", label: "90 days", days: 90 },
    Span { key: "all", label: "All", days: 0 },
];

#[derive(Clone)]
struct View {
    span: Span,
    own: bool,
    /// Start of the period: a whole hour for 24h, otherwise the start of a local day.
    since: i64,
    now: i64,
}

impl View {
    fn new(q: &Params, default: &str) -> View {
        let key = q.get("r").map_or(default, String::as_str);
        let span = *SPANS.iter().find(|s| s.key == key).or(SPANS.iter().find(|s| s.key == default)).unwrap_or(&SPANS[0]);
        let now = now_ms();
        let since = match span.days {
            0 => 0,
            1 => (now / HOUR - 23) * HOUR,
            d => day_start(day_of(now) - d + 1),
        };
        View { span, own: q.get("own").is_some_and(|v| v == "1"), since, now }
    }
    fn key(&self, page: &str) -> String {
        format!("{page}|{}|{}", self.span.key, self.own)
    }
    fn own_arg(&self) -> &'static str {
        if self.own { "1" } else { "" }
    }
    fn controls(&self, p: &mut Page, path: &str) {
        p.ranges = SPANS
            .iter()
            .map(|s| Link {
                label: s.label.into(),
                href: url(path, &[("r", s.key), ("own", self.own_arg())]),
                on: *s == self.span,
            })
            .collect();
        p.own = Some(Link {
            label: if self.own { "Hide own traffic" } else { "Show own traffic" }.into(),
            href: url(path, &[("r", self.span.key), ("own", if self.own { "" } else { "1" })]),
            on: self.own,
        });
    }
    /// A link to matching requests over the same period.
    fn find(&self, key: &str, v: &str) -> String {
        url("/explore", &[("q", &term(key, v)), ("r", self.span.key), ("own", self.own_arg())])
    }
    fn hour(&self) -> i64 {
        self.since / HOUR
    }
    /// Highest `own` value to include.
    fn max_own(&self) -> i64 {
        self.own.into()
    }
}

fn rows<T>(db: &Connection, sql: &str, p: impl rusqlite::Params, f: impl FnMut(&Row) -> Sql<T>) -> Sql<Vec<T>> {
    db.prepare_cached(sql)?.query_map(p, f)?.collect()
}
fn one(db: &Connection, sql: &str, p: impl rusqlite::Params) -> Sql<i64> {
    db.prepare_cached(sql)?.query_row(p, |r| r.get::<_, Option<i64>>(0)).map(|v| v.unwrap_or(0))
}

/// Buckets hourly counts into columns that suit the period.
fn trend(v: &View, hourly: &[(i64, u8, i64)], first: i64) -> Vec<(String, [i64; 7])> {
    let mut out: Vec<(String, [i64; 7])> = vec![];
    let mut starts: Vec<i64> = vec![];
    let since = if v.since == 0 { first.min(v.now) } else { v.since };
    if v.span.days == 1 {
        starts.extend((0..24).map(|i| since + i * HOUR));
    } else {
        let (a, b) = (day_of(since), day_of(v.now));
        if v.span.days == 7 {
            for d in a..=b {
                starts.extend((0..4).map(|i| day_start(d) + i * 6 * HOUR).filter(|t| *t <= v.now));
            }
        } else {
            let step = (b - a) / 120 + 1;
            starts.extend((a..=b).step_by(step as usize).map(day_start));
        }
    }
    for s in &starts {
        out.push((if v.span.days == 1 || v.span.days == 7 { when(*s) } else { date(*s) }, [0; 7]));
    }
    for (h, g, n) in hourly {
        let i = starts.partition_point(|s| *s <= h * HOUR).max(1) - 1;
        if let Some(b) = out.get_mut(i) {
            b.1[usize::from((*g).min(6))] += n;
        }
    }
    out
}

fn compare(now: i64, before: i64) -> String {
    match (now, before) {
        (_, 0) => String::new(),
        (n, b) if n == b => "same as before".into(),
        (n, b) => {
            let p = ((n - b) as f64 / b as f64 * 100.0).abs().round();
            let way = if n > b { "up" } else { "down" };
            if p == 0.0 { "about the same".into() } else { format!("{way} {}% on the previous period", num(p as i64)) }
        }
    }
}

// ---- Overview ----

async fn overview(State(app): State<App>, Query(q): Query<Params>) -> Out {
    let v = View::new(&q, "24h");
    cached(&app, v.key("overview"), move |db| {
        let (h, o) = (v.hour(), v.max_own());
        let hourly = rows(
            db,
            "SELECT hour,grp,sum(n) FROM src_hour WHERE hour>=?1 AND own<=?2 GROUP BY hour,grp",
            params![h, o],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let first = match one(db, "SELECT min(hour) FROM src_hour", [])? {
            0 => v.now, // Nothing yet.
            h => h * HOUR,
        };
        let count = |a: i64, b: i64| -> Sql<(i64, i64, i64)> {
            db.prepare_cached(
                "SELECT coalesce(sum(n),0), count(DISTINCT src), count(DISTINCT CASE WHEN grp<=4 THEN src END) FROM src_hour WHERE hour>=?1 AND hour<?2 AND own<=?3",
            )?
            .query_row(params![a, b, o], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        };
        let end = v.now / HOUR + 1;
        let (n, srcs, bad) = count(h, end)?;
        let old = if v.since > 0 && first <= v.since - (v.now - v.since) { count(h - (end - h), h)? } else { (0, 0, 0) };
        let held = one(db, "SELECT sum(n) FROM suppressed WHERE hour>=?1", [h])?;
        // At first everything is new, so wait for a few days of history before saying so.
        let new_from = v.since.max(first + 2 * DAY).max(if v.since == 0 { v.now - 7 * DAY } else { 0 });
        let new = rows(
            db,
            "SELECT val,first,n,srcs FROM norm WHERE first>=?1 AND n>0 ORDER BY srcs DESC, n DESC LIMIT 10",
            [new_from],
            |r| Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let new_n = one(db, "SELECT count(*) FROM norm WHERE first>=?1 AND n>0 AND srcs>=3", [new_from])?;
        let todo = one(db, "SELECT count(*) FROM token WHERE own=1 AND rotated IS NULL", [])?;

        let mut p = Page::new("/", "Overview");
        v.controls(&mut p, "/");
        if todo > 0 {
            let s = if todo == 1 { "1 of your tokens has reached the honeypot.".into() } else { format!("{} of your tokens have reached the honeypot.", num(todo)) };
            p.alert = Some((s, "/credentials".into(), "Review and rotate"));
        }
        let to = |path: &str| url(path, &[("r", v.span.key), ("own", v.own_arg())]);
        p.rows.push(vec![card("", Body::Tiles(vec![
            Tile { label: "Requests", value: num(n), note: compare(n, old.0), href: to("/explore") },
            Tile { label: "Addresses", value: num(srcs), note: compare(srcs, old.1), href: to("/sources") },
            Tile { label: "Attacking addresses", value: num(bad), note: compare(bad, old.2), href: to("/sources") },
            Tile { label: "New paths", value: num(new_n), note: "first seen, from 3 or more addresses".into(), href: to("/attacks") },
            Tile { label: "Counted only", value: num(held), note: "over the limit for one address".into(), href: "/health".into() },
        ]))]);
        p.rows.push(vec![card("Requests over time", Body::Chart(chart("Requests over time, by category", &trend(&v, &hourly, first))))]);
        let most = new.iter().map(|x| x.3).max().unwrap_or(1);
        p.rows.push(vec![
            card("Never seen before", table(&["Path", "#Addresses", "#Requests", "First seen"],
                new.iter().map(|(s, f, n, c)| vec![mono(s).link(explore("norm", s)).bar(*c, most), number(*c), number(*n), time(*f)]).collect(),
                "Nothing new yet. This needs at least two days of history.")).sub("New paths, most widely tried first"),
            top_rules(db, &v, 10)?,
        ]);
        p.rows.push(vec![countries(db, &v, 10)?, top_sources(db, &v, 10)?]);
        p.rows.push(vec![top_dim(db, &v, DIM_HOST, "Targeted names", "What the request asked for", 10)?, top_dim(db, &v, DIM_PATH, "Top paths", "Spelling variants are counted together", 10)?]);
        p.rows.push(vec![card("Live", Body::Live { own: v.own })]);
        Ok(p)
    })
    .await
}

fn top_rules(db: &Connection, v: &View, limit: i64) -> Sql<Card> {
    let r = rows(
        db,
        "SELECT r.id,r.name,r.grp,x.n,x.s FROM (SELECT rule,sum(n) n,count(DISTINCT src) s FROM rule_hour WHERE hour>=?1 GROUP BY rule) x JOIN rule r ON r.id=x.rule ORDER BY x.n DESC LIMIT ?2",
        params![v.hour(), limit],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, u8>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?)),
    )?;
    let max = r.first().map_or(1, |x| x.3);
    let link = |id| url(&format!("/attack/{id}"), &[("r", v.span.key)]);
    Ok(card("Top attacks", table(&["Attack", "#Addresses", "#Requests"],
        r.iter().map(|(id, name, g, n, s)| vec![cell(name).dot(*g).link(link(id)).bar(*n, max), number(*s), number(*n)]).collect(),
        "No named attacks in this period.")).sub("A request can match more than one"))
}

/// Where requests came from. Shares are of every request in the period, so the bars can be compared.
fn countries(db: &Connection, v: &View, limit: i64) -> Sql<Card> {
    let all = rows(
        db,
        "SELECT s.cc,count(*),sum(x.n) n,sum(x.b) FROM (SELECT src,sum(n) n,sum(CASE WHEN grp<=4 THEN n ELSE 0 END) b FROM src_hour WHERE hour>=?1 AND own<=?2 GROUP BY src) x
         JOIN source s ON s.id=x.src GROUP BY s.cc ORDER BY n DESC,s.cc",
        params![v.hour(), v.max_own()],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)),
    )?;
    let total = all.iter().map(|x| x.2).sum::<i64>().max(1);
    let max = all.first().map_or(1, |x| x.2);
    let known = all.iter().filter(|x| x.0 != "ZZ").count();
    let shown = all.iter().take(limit as usize).map(|(cc, a, n, b)| {
        let share = 100.0 * *n as f64 / total as f64;
        let share = if share < 0.1 { "under 0.1%".into() } else { format!("{share:.1}%") };
        vec![cell(country(cc)).link(v.find("country", cc)).bar(*n, max), number(*a), number(*b), Cell { sub: share, ..number(*n) }]
    }).collect();
    let sub = format!("{}. Mostly shows where cloud providers are", if known == 1 { "1 country".into() } else { format!("{known} countries") });
    Ok(card("Requests by country", table(&["Country", "#Addresses", "#Attacks", "#Requests"], shown, "No requests in this period.")).sub(sub))
}

fn top_sources(db: &Connection, v: &View, limit: i64) -> Sql<Card> {
    let r = rows(
        db,
        "SELECT s.ip,s.org,s.cc,x.n,x.b FROM (SELECT src,sum(n) n,sum(CASE WHEN grp<=4 THEN n ELSE 0 END) b FROM src_hour WHERE hour>=?1 AND own<=?2 GROUP BY src) x JOIN source s ON s.id=x.src ORDER BY x.n DESC LIMIT ?3",
        params![v.hour(), v.max_own(), limit],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?)),
    )?;
    let max = r.first().map_or(1, |x| x.3);
    Ok(card("Top addresses", table(&["Address", "#Attacks", "#Requests"],
        r.iter().map(|(ip, org, cc, n, b)| vec![address(ip).sub(place(org, cc)).bar(*n, max), number(*b), number(*n)]).collect(),
        "No requests in this period.")))
}

/// Stands for every request whose real address isn't known.
const NO_IP: &str = "0.0.0.0";

fn address(ip: &str) -> Cell {
    if ip == NO_IP { cell("Unknown address") } else { mono(ip) }.link(format!("/source/{ip}"))
}

fn place(org: &str, cc: &str) -> String {
    let org = if org.is_empty() { "Unknown network" } else { org };
    if cc == "ZZ" { org.into() } else { format!("{org} · {cc}") }
}

fn top_dim(db: &Connection, v: &View, dim: i64, title: &str, sub: &str, limit: i64) -> Sql<Card> {
    let (table_name, key, col) = if dim == DIM_HOST { ("host", "host", "host") } else { ("norm", "norm", "norm") };
    let get = |r: &Row| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?));
    let r = if v.span.days == 1 {
        // Daily totals are too coarse for a rolling day, which is small enough to count directly.
        rows(db, &format!("SELECT t.val,x.n FROM (SELECT {col} ref,count(*) n FROM event WHERE ts>=?1 AND own<=?2 GROUP BY {col}) x JOIN {table_name} t ON t.id=x.ref ORDER BY x.n DESC LIMIT ?3"),
            params![v.since, v.max_own(), limit], get)?
    } else {
        rows(db, &format!("SELECT t.val,x.n FROM (SELECT ref,sum(n) n FROM dim_day WHERE day>=?1 AND dim=?4 AND own<=?2 GROUP BY ref) x JOIN {table_name} t ON t.id=x.ref ORDER BY x.n DESC LIMIT ?3"),
            params![day_of(v.since), v.max_own(), limit, dim], get)?
    };
    let max = r.first().map_or(1, |x| x.1);
    Ok(card(title, table(&[if dim == DIM_HOST { "Name" } else { "Path" }, "#Requests"],
        r.iter().map(|(s, n)| {
            let c = if s.is_empty() { cell("(none)") } else { mono(s) };
            vec![c.link(v.find(key, s)).bar(*n, max), number(*n)]
        }).collect(), "No requests in this period.")).sub(sub))
}

// ---- Explore ----

const LIST: &str = "SELECT e.id,e.ts,e.method,(SELECT val FROM path WHERE id=e.path),s.ip,s.org,s.cc,e.purpose,e.grp,
  (SELECT r.name FROM event_rule x JOIN rule r ON r.id=x.rule WHERE x.event=e.id ORDER BY r.grp LIMIT 1),
  (SELECT val FROM host WHERE id=e.host),(SELECT val FROM ua WHERE id=e.ua),e.body_len,e.flags
  FROM event e JOIN source s ON s.id=e.src WHERE ";

struct Item {
    id: i64,
    ts: i64,
    method: String,
    path: String,
    ip: String,
    org: String,
    cc: String,
    purpose: String,
    grp: u8,
    rule: Option<String>,
    host: String,
    ua: String,
    body_len: i64,
    flags: u8,
}
fn item(r: &Row) -> Sql<Item> {
    Ok(Item {
        id: r.get(0)?, ts: r.get(1)?, method: r.get(2)?, path: r.get(3)?, ip: r.get(4)?, org: r.get(5)?, cc: r.get(6)?,
        purpose: r.get(7)?, grp: r.get(8)?, rule: r.get(9)?, host: r.get(10)?, ua: r.get(11)?, body_len: r.get(12)?, flags: r.get(13)?,
    })
}
fn listing(items: &[Item]) -> Body {
    table(&["Time", "Request", "Address", "What it is"],
        items.iter().map(|i| vec![
            time(i.ts),
            mono(format!("{} {}", i.method, i.path)).link(format!("/request/{}", i.id)).sub(if i.host.is_empty() { "no hostname" } else { &i.host }),
            address(&i.ip).sub(if i.ip == NO_IP { "not recorded".into() } else if i.flags & F_DOUBTFUL != 0 { format!("May be forged · {}", place(&i.org, &i.cc)) } else { place(&i.org, &i.cc) }),
            cell(i.rule.as_deref().unwrap_or(purpose_label(&i.purpose))).dot(i.grp),
        ]).collect(), "No requests match.")
}

fn narrowed(q: &str, v: &View) -> query::Filter {
    let mut f = query::parse(q);
    f.sql += " AND e.ts>=?";
    f.args.push(Value::Integer(v.since));
    if !v.own && !f.own_set {
        f.sql += " AND e.own=0";
    }
    f
}

const PAGE: usize = 100;

async fn explore_page(State(app): State<App>, Query(q): Query<Params>) -> Out {
    let v = View::new(&q, "7d");
    page(&app, move |db| {
        let s = |k: &str| q.get(k).cloned().unwrap_or_default();
        let (text, by, before) = (s("q"), s("by"), s("before"));
        let mut f = narrowed(&text, &v);
        let mut p = Page::new("/explore", "Explore");
        v.controls(&mut p, "/explore");
        for l in p.ranges.iter_mut().chain(p.own.as_mut()) {
            let more = url("", &[("q", &text), ("by", &by)]);
            if !more.is_empty() {
                l.href = format!("{}&{}", l.href, more.trim_start_matches('?'));
            }
        }
        p.rows.push(vec![card("", Body::Search {
            q: vis(&text), by: vis(&by), r: v.span.key.into(), own: v.own, error: f.error.clone(),
            options: query::GROUPS.iter().map(|g| (g.0, g.1)).collect(),
        })]);
        if !f.error.is_empty() {
            return Ok(Some(p));
        }
        let n: i64 = db
            .prepare(&format!("SELECT count(*) FROM (SELECT 1 FROM event e WHERE {} LIMIT 100001)", f.sql))?
            .query_row(params_from_iter(f.args.iter()), |r| r.get(0))?;
        let total = if n > 100_000 { "More than 100,000 requests".into() } else if n == 1 { "1 request".into() } else { format!("{} requests", num(n)) };
        if let Some((key, _, expr, filter)) = query::GROUPS.iter().find(|g| g.0 == by && !g.0.is_empty()) {
            let g = db
                .prepare(&format!("SELECT {expr} k,count(*) n,count(DISTINCT e.src),max(e.ts) FROM event e WHERE {} GROUP BY k ORDER BY n DESC LIMIT 200", f.sql))?
                .query_map(params_from_iter(f.args), |r| Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)))?
                .collect::<Sql<Vec<_>>>()?;
            let max = g.first().map_or(1, |x| x.1);
            let title = format!("{total}, top {} groups", g.len());
            p.rows.push(vec![card(title, table(&["Value", "#Addresses", "#Requests", "Last seen"],
                g.iter().map(|(k, n, s, t)| {
                    let q2 = format!("{text} {}", term(filter, k));
                    vec![mono(query::describe(key, k)).link(url("/explore", &[("q", q2.trim()), ("r", v.span.key), ("own", v.own_arg())])).bar(*n, max), number(*s), number(*n), time(*t)]
                }).collect(), "No requests match."))]);
            return Ok(Some(p));
        }
        // Page by time and ID, so new requests arriving don't shift the list.
        if let Some((t, id)) = before.split_once('.').and_then(|(a, b)| Some((a.parse::<i64>().ok()?, b.parse::<i64>().ok()?))) {
            f.sql += " AND (e.ts,e.id)<(?,?)";
            f.args.extend([Value::Integer(t), Value::Integer(id)]);
        }
        let mut items = db
            .prepare(&format!("{LIST}{} ORDER BY e.ts DESC,e.id DESC LIMIT {}", f.sql, PAGE + 1))?
            .query_map(params_from_iter(f.args), item)?
            .collect::<Sql<Vec<_>>>()?;
        let more = items.len() > PAGE;
        items.truncate(PAGE);
        let base = [("q", text.as_str()), ("r", v.span.key), ("own", v.own_arg())];
        let with = |k: &'static str, x: &str, path: &str| url(path, &[&base[..], &[(k, x)]].concat());
        let mut links = vec![(with("as", "csv", "/export"), "Download CSV".to_string()), (with("as", "json", "/export"), "Download JSON".to_string())];
        if let Some(l) = items.last().filter(|_| more) {
            links.insert(0, (with("before", &format!("{}.{}", l.ts, l.id), "/explore"), "Older requests".into()));
        }
        p.rows.push(vec![card(total, listing(&items))]);
        p.rows.push(vec![card("", Body::Links(links))]);
        Ok(Some(p))
    })
    .await
}

/// Stops a spreadsheet treating attacker text as a formula.
fn csv(s: &str) -> String {
    let s = vis(s).replace('"', "\"\"");
    let guard = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { "'" } else { "" };
    format!("\"{guard}{s}\"")
}

async fn export(State(app): State<App>, Query(q): Query<Params>) -> Out {
    let v = View::new(&q, "7d");
    let json = q.get("as").is_some_and(|x| x == "json");
    let f = narrowed(q.get("q").map_or("", String::as_str), &v);
    let out = app
        .pool
        .run(move |db| {
            let mut st = db.prepare(&format!("{LIST}{} ORDER BY e.ts DESC,e.id DESC LIMIT 50000", f.sql))?;
            let mut out = String::new();
            if !json {
                out += "id,time,address,network,country,method,host,path,user_agent,purpose,attack,body_bytes,imported,address_may_be_forged\r\n";
            }
            let mut all = vec![];
            for i in st.query_map(params_from_iter(f.args), item)? {
                let i = i?;
                if json {
                    all.push(serde_json::json!({"id": i.id, "time": iso(i.ts), "address": i.ip, "network": i.org, "country": i.cc,
                        "method": i.method, "host": i.host, "path": i.path, "user_agent": i.ua, "purpose": i.purpose, "attack": i.rule, "body_bytes": i.body_len,
                        "imported": i.flags & F_IMPORTED != 0, "address_may_be_forged": i.flags & F_DOUBTFUL != 0}));
                } else {
                    let c = [iso(i.ts), i.ip, i.org, i.cc, i.method, i.host, i.path, i.ua, i.purpose, i.rule.unwrap_or_default()].map(|s| csv(&s)).join(",");
                    out += &format!("{},{c},{},{},{}\r\n", i.id, i.body_len, i.flags & F_IMPORTED != 0, i.flags & F_DOUBTFUL != 0);
                }
            }
            Ok(if json { serde_json::Value::from(all).to_string() } else { out })
        })
        .await?;
    let (kind, name) = if json { ("application/json", "honeypot.json") } else { ("text/csv; charset=utf-8", "honeypot.csv") };
    Ok(download(kind, name, out.into_bytes()))
}

fn download(kind: &'static str, name: &str, body: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, kind.to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))], body).into_response()
}

// ---- One request ----

async fn request(State(app): State<App>, Path(id): Path<i64>) -> Out {
    page(&app, move |db| {
        let Some(i) = db.prepare_cached(&format!("{LIST}e.id=?1"))?.query_row([id], item).optional()? else { return Ok(None) };
        type Rest = (String, i64, String, String, String, String, String, Option<Vec<u8>>, bool, bool, u8, String);
        let (scheme, port, proto, sni, xff, tls, headers, body, own, private, flags, version): Rest = db.query_row(
            "SELECT scheme,port,proto,sni,xff,(SELECT val FROM tls WHERE id=e.tls),(SELECT val FROM headers WHERE id=e.headers),(SELECT val FROM body WHERE id=e.body),own,private,flags,rules FROM event e WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?)),
        )?;
        let imported = flags & F_IMPORTED != 0;
        let mut p = Page::new("/explore", format!("{} {}", i.method, i.path));
        p.mono_title = true;
        p.back = Some(("/explore", "Explore"));
        p.sub = when_full(i.ts);
        p.tags = vec![(Some(i.grp), purpose_label(&i.purpose).to_string())];
        for (on, s) in [
            (own, "Your own traffic"),
            (private, "Values hidden, as this may be yours"),
            (imported, "Imported"),
            (flags & F_DOUBTFUL != 0 && i.ip != NO_IP, "Address may be forged"),
            (flags & F_MALFORMED != 0, "Not valid HTTP"),
            (flags & F_REFUSED != 0, "Refused by nginx, so only the first line is known"),
            (flags & F_PATH_CUT != 0, "Path shortened"),
            (flags & F_HEADERS_CUT != 0, "Headers shortened"),
            (flags & F_BODY_SHORT != 0, "Body arrived incomplete"),
        ] {
            if on {
                p.tags.push((None, s.into()));
            }
        }
        let blank = |s: &str| if s.is_empty() { cell("Not recorded") } else { Cell { class: "m", ..cell(s) } };
        let mut to = vec![
            ("Address", address(&i.ip).sub(if i.ip == NO_IP { String::new() } else { place(&i.org, &i.cc) })),
            ("Hostname", blank(&i.host).link(explore("host", &i.host))),
            ("Connection", if imported && scheme.is_empty() { cell("Not recorded") } else { cell(format!("{} {}{}", if scheme.is_empty() { "unknown" } else { &scheme }, proto, if port > 0 { format!(" on port {port}") } else { String::new() })) }),
        ];
        if !sni.is_empty() { to.push(("TLS name", blank(&sni))); }
        if !tls.is_empty() { to.push(("TLS details", blank(&tls))); }
        if !xff.is_empty() { to.push(("Claims to be", blank(&xff).sub(if imported { "recorded as its address, but it can’t be real" } else { "from X-Forwarded-For, which anyone can fake" }))); }
        to.push(("User agent", blank(&i.ua).link(explore("ua", &i.ua))));
        to.push(("Rule set", cell(version)));
        let matched = rows(db, "SELECT r.id,r.name,r.cve,r.grp,r.purpose FROM event_rule x JOIN rule r ON r.id=x.rule WHERE x.event=?1 ORDER BY r.grp", [id],
            |r| Ok(vec![cell(r.get::<_, String>(1)?).dot(r.get(3)?).link(format!("/attack/{}", r.get::<_, i64>(0)?)), cell(r.get::<_, Option<String>>(2)?.unwrap_or_default()), cell(purpose_label(&r.get::<_, String>(4)?))]))?;
        p.rows.push(vec![card("Request", Body::Facts(to)), card("Matched attacks", table(&["Attack", "CVE", "Purpose"], matched, "No rule matched. The category comes from its general shape."))]);
        let mut secrets = rows(db, "SELECT c.user,c.secret,c.place FROM cred_event x JOIN cred c ON c.id=x.cred WHERE x.event=?1", [id],
            |r| Ok(vec![cell(r.get::<_, String>(2)?), mono(format!("{} / {}", r.get::<_, String>(0)?, r.get::<_, String>(1)?))]))?;
        secrets.extend(rows(db, "SELECT t.id,t.kind,t.shown,t.own FROM token_event x JOIN token t ON t.id=x.token WHERE x.event=?1", [id],
            |r| Ok(vec![cell(r.get::<_, String>(1)?).sub(if r.get(3)? { "One of your tokens" } else { "" }), mono(r.get::<_, String>(2)?).link(format!("/token/{}", r.get::<_, i64>(0)?))]))?);
        if !secrets.is_empty() {
            p.rows.push(vec![card("Credentials and tokens", table(&["Kind", "Value"], secrets, ""))]);
        }
        let headers: Vec<(String, String)> = serde_json::from_str(&headers).unwrap_or_default();
        p.rows.push(vec![card("Headers", table(&["Name", "Value"], headers.iter().map(|(k, v)| vec![Cell { class: "m nw", ..cell(k) }, Cell { class: "m", ..cell(v) }]).collect(), "No headers.")).sub(if imported { "Only the hostname and user agent were recorded" } else { "" })]);
        if let Some(b) = body {
            let kept = b.len() as i64;
            let size = if flags & F_BODY_CUT != 0 { format!("First {} of {}", bytes(kept), bytes(i.body_len)) } else { bytes(i.body_len) };
            let binary = std::str::from_utf8(&b).is_err() || b.contains(&0);
            if !binary {
                p.rows.push(vec![card("Body", Body::Pre(vis(&String::from_utf8_lossy(&b)))).sub(size.clone())]);
            }
            if binary || b.len() <= 4096 {
                p.rows.push(vec![card("Body as bytes", Body::Pre(hex(&b[..b.len().min(4096)]))).sub(if b.len() > 4096 { "First 4 KB".into() } else { size })]);
            }
            p.rows.push(vec![card("", Body::Links(vec![(format!("/request/{id}/body"), "Download raw body".into())]))]);
        } else if imported && flags & F_BODY_CUT != 0 {
            p.rows.push(vec![card("Body", Body::Text(vec!["It had a binary body, which the old honeypot didn’t keep.".into()]))]);
        } else if i.body_len > 0 {
            p.rows.push(vec![card("Body", Body::Text(vec![format!("{} sent. Not kept, because this request may be yours.", bytes(i.body_len))]))]);
        }
        Ok(Some(p))
    })
    .await
}

fn hex(b: &[u8]) -> String {
    b.chunks(16)
        .enumerate()
        .map(|(i, c)| {
            let h: String = c.iter().map(|x| format!("{x:02x} ")).collect();
            let t: String = c.iter().map(|x| if (32..127).contains(x) { *x as char } else { '.' }).collect();
            format!("{:06x}  {h:<48} {t}\n", i * 16)
        })
        .collect()
}

async fn body(State(app): State<App>, Path(id): Path<i64>) -> Out {
    let b: Option<Option<Vec<u8>>> = app
        .pool
        .run(move |db| db.query_row("SELECT (SELECT val FROM body WHERE id=e.body) FROM event e WHERE id=?1", [id], |r| r.get(0)).optional())
        .await?;
    match b.flatten() {
        Some(b) => Ok(download("application/octet-stream", &format!("request-{id}.bin"), b)),
        None => Err(missing("body")),
    }
}

// ---- Attacks ----

async fn attacks(State(app): State<App>, Query(q): Query<Params>) -> Out {
    let v = View::new(&q, "7d");
    cached(&app, v.key("attacks"), move |db| {
        let mut p = Page::new("/attacks", "Attacks");
        v.controls(&mut p, "/attacks");
        p.own = None;
        let r = rows(
            db,
            "SELECT r.id,r.name,r.cve,r.grp,x.n,x.s,r.first,r.last FROM (SELECT rule,sum(n) n,count(DISTINCT src) s FROM rule_hour WHERE hour>=?1 GROUP BY rule) x JOIN rule r ON r.id=x.rule ORDER BY x.n DESC",
            [v.hour()],
            |r| Ok(vec![
                cell(r.get::<_, String>(1)?).dot(r.get(3)?).link(url(&format!("/attack/{}", r.get::<_, i64>(0)?), &[("r", v.span.key)])).sub(group_name(r.get(3)?)),
                cell(r.get::<_, Option<String>>(2)?.unwrap_or_default()), number(r.get(5)?), number(r.get(4)?), time(r.get(6)?), time(r.get(7)?)]),
        )?;
        p.rows.push(vec![card(format!("{} attacks seen", num(r.len() as i64)), table(&["Attack", "CVE", "#Addresses", "#Requests", "First seen", "Last seen"], r, "No named attacks in this period."))]);
        let u = rows(db, "SELECT val,srcs,n,first,last FROM norm WHERE named=0 AND n>0 AND last>=?1 AND val<>'/' ORDER BY srcs DESC,n DESC LIMIT 50", [v.since],
            |r| { let s: String = r.get(0)?; Ok(vec![mono(&s).link(explore("norm", &s)), number(r.get(1)?), number(r.get(2)?), time(r.get(3)?), time(r.get(4)?)]) })?;
        p.rows.push(vec![card("No rule yet", table(&["Path", "#Addresses", "#Requests", "First seen", "Last seen"], u, "Everything has a name.")).sub("Paths no rule matched, most widely tried first. Counts cover all time.")]);
        Ok(p)
    })
    .await
}

async fn attack(State(app): State<App>, Path(id): Path<i64>, Query(q): Query<Params>) -> Out {
    let v = View::new(&q, "30d");
    page(&app, move |db| {
        type R = (String, Option<String>, String, u8, i64, i64, i64);
        let r: Option<R> = db.query_row("SELECT name,cve,purpose,grp,n,first,last FROM rule WHERE id=?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))).optional()?;
        let Some((name, cve, purpose, grp, n, first, last)) = r else { return Ok(None) };
        let mut p = Page::new("/attacks", &name);
        v.controls(&mut p, &format!("/attack/{id}"));
        p.own = None;
        p.back = Some(("/attacks", "Attacks"));
        p.tags = vec![(Some(grp), group_name(grp).into()), (None, purpose_label(&purpose).into())];
        p.tags.extend(cve.map(|c| (None, vis(&c))));
        p.sub = format!("{} requests in all. First seen {}, last seen {}.", num(n), when(first), when(last));
        let hourly = rows(db, "SELECT hour,sum(n) FROM rule_hour WHERE rule=?1 AND hour>=?2 GROUP BY hour", params![id, v.hour()], |r| Ok((r.get(0)?, grp, r.get(1)?)))?;
        p.rows.push(vec![card("Requests over time", Body::Chart(chart("Requests over time", &trend(&v, &hourly, first))))]);
        let s = rows(db, "SELECT s.ip,s.org,s.cc,x.n FROM (SELECT src,sum(n) n FROM rule_hour WHERE rule=?1 AND hour>=?2 GROUP BY src) x JOIN source s ON s.id=x.src ORDER BY x.n DESC LIMIT 12", params![id, v.hour()],
            |r| { let ip: String = r.get(0)?; Ok(vec![address(&ip).sub(place(&r.get::<_, String>(1)?, &r.get::<_, String>(2)?)), number(r.get(3)?)]) })?;
        let paths = rows(db, "SELECT (SELECT val FROM norm WHERE id=x.norm),x.n FROM (SELECT e.norm norm,count(*) n FROM (SELECT event FROM event_rule WHERE rule=?1 ORDER BY event DESC LIMIT 20000) k JOIN event e ON e.id=k.event GROUP BY e.norm) x ORDER BY x.n DESC LIMIT 12", [id],
            |r| { let s: String = r.get(0)?; Ok(vec![mono(&s).link(explore("norm", &s)), number(r.get(1)?)]) })?;
        p.rows.push(vec![card("Top addresses", table(&["Address", "#Requests"], s, "None in this period.")), card("Paths tried", table(&["Path", "#Requests"], paths, "None kept.")).sub("Latest 20,000 matches")]);
        let ev = rows(db, &format!("{LIST}e.id IN (SELECT max(e.id) FROM (SELECT event FROM event_rule WHERE rule=?1 ORDER BY event DESC LIMIT 2000) k JOIN event e ON e.id=k.event GROUP BY e.path,e.body ORDER BY 1 DESC LIMIT 15) ORDER BY e.id DESC"), [id], item)?;
        p.rows.push(vec![card("Recent examples", listing(&ev)).sub("One of each distinct path and body")]);
        p.rows.push(vec![card("", Body::Links(vec![(explore("rule", &name), "All matching requests".into())]))]);
        Ok(Some(p))
    })
    .await
}

// ---- Sources ----

async fn sources(State(app): State<App>, Query(q): Query<Params>) -> Out {
    let v = View::new(&q, "7d");
    cached(&app, v.key("sources"), move |db| {
        let mut p = Page::new("/sources", "Sources");
        v.controls(&mut p, "/sources");
        const FROM: &str = "FROM (SELECT src,sum(n) n,sum(CASE WHEN grp<=4 THEN n ELSE 0 END) b FROM src_hour WHERE hour>=?1 AND own<=?2 GROUP BY src) x JOIN source s ON s.id=x.src";
        let a = params![v.hour(), v.max_own()];
        let r = rows(db, &format!("SELECT s.org,count(*),sum(x.n) n,sum(x.b) {FROM} GROUP BY s.org ORDER BY n DESC LIMIT 15"), a,
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)))?;
        let max = r.first().map_or(1, |x| x.2);
        let networks = card("Networks", table(&["Name", "#Addresses", "#Attacks", "#Requests"], r.iter().map(|(k, c, n, b)| {
            vec![cell(if k.is_empty() { "Unknown" } else { k }).link(v.find("org", k)).bar(*n, max), number(*c), number(*b), number(*n)]
        }).collect(), "No requests in this period."));
        p.rows.push(vec![networks, countries(db, &v, 15)?]);
        let r = rows(db, &format!("SELECT s.ip,s.org,s.cc,x.n,x.b,s.first,s.last {FROM} ORDER BY x.n DESC LIMIT 200"), a, |r| {
            let ip: String = r.get(0)?;
            Ok(vec![address(&ip), cell(place(&r.get::<_, String>(1)?, &r.get::<_, String>(2)?)), number(r.get(4)?), number(r.get(3)?), time(r.get(5)?), time(r.get(6)?)])
        })?;
        p.rows.push(vec![card("Busiest addresses", table(&["Address", "Network", "#Attacks", "#Requests", "First seen", "Last seen"], r, "No requests in this period.")).sub("Up to 200")]);
        Ok(p)
    })
    .await
}

async fn source(State(app): State<App>, Path(ip): Path<String>) -> Out {
    page(&app, move |db| {
        type S = (i64, String, String, i64, String, bool, i64, i64, i64, i64);
        let s: Option<S> = db.query_row("SELECT id,cc,city,asn,org,own,first,last,n,bad FROM source WHERE ip=?1", [&ip],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?))).optional()?;
        let Some((id, cc, city, asn, org, own, first, last, n, bad)) = s else { return Ok(None) };
        let mut p = Page::new("/sources", &ip);
        p.mono_title = true;
        p.back = Some(("/sources", "Sources"));
        if own { p.tags.push((None, "Your own network".into())); }
        // Doubtful requests are always the oldest, so the first one settles it.
        let doubtful = one(db, "SELECT coalesce((SELECT flags FROM event WHERE src=?1 ORDER BY ts LIMIT 1),0)", [id])? as u8 & F_DOUBTFUL != 0;
        if ip == NO_IP {
            p.title = "Unknown addresses".into();
            p.mono_title = false;
            p.sub = "Requests from many visitors, whose real addresses weren’t recorded.".into();
        } else if doubtful {
            p.tags.push((None, "Some requests may be forged".into()));
            p.sub = "Some of these were imported from a time when visitors could fake their address, so they may be from someone else.".into();
        }
        let held = one(db, "SELECT sum(n) FROM suppressed WHERE src=?1", [id])?;
        let mut f = vec![
            ("Network", cell(if org.is_empty() { "Unknown" } else { &org }).link(explore("org", &org)).sub(if asn > 0 { format!("AS{asn}") } else { String::new() })),
            ("Place", cell(match (cc.as_str(), city.as_str()) { ("ZZ", _) => "Unknown".into(), (c, "") => c.to_string(), (c, t) => format!("{t}, {c}") }).sub("approximate")),
            ("Requests", cell(num(n)).sub(format!("{} of them attacks", num(bad)))),
            ("First seen", cell(when(first))),
            ("Last seen", cell(when(last)).sub(ago(last))),
        ];
        if held > 0 { f.push(("Counted only", cell(num(held)).sub("over the limit, so not stored in full"))); }
        let g = rows(db, "SELECT grp,sum(n) FROM src_hour WHERE src=?1 GROUP BY grp ORDER BY 2 DESC", [id], |r| Ok((r.get::<_, u8>(0)?, r.get::<_, i64>(1)?)))?;
        let max = g.first().map_or(1, |x| x.1);
        p.rows.push(vec![card("Address", Body::Facts(f)), card("What it does", table(&["Category", "#Requests"],
            g.iter().map(|(g, n)| vec![cell(group_name(*g)).dot(*g).bar(*n, max).link(url("/explore", &[("q", &format!("ip:{ip} cat:{}", cat_slug(*g))), ("r", "all"), ("own", "1")])), number(*n)]).collect(), ""))]);
        let hourly = rows(db, "SELECT hour,grp,sum(n) FROM src_hour WHERE src=?1 GROUP BY hour,grp", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let key = if now_ms() - first < DAY - HOUR { "24h" } else if now_ms() - first < 6 * DAY { "7d" } else { "all" };
        let v = View::new(&HashMap::from([("r".to_string(), key.to_string())]), key);
        p.rows.push(vec![card("Requests over time", Body::Chart(chart("Requests over time", &trend(&v, &hourly, first))))]);
        let top = |sql: &str, key: &'static str, title: &str, head: &'static str| -> Sql<Card> {
            let r = rows(db, sql, [id], |r| { let s: String = r.get(0)?; let c = if s.is_empty() { cell("(none)") } else { mono(&s) };
                Ok(vec![c.link(url("/explore", &[("q", &format!("ip:{ip} {}", term(key, &s))), ("r", "all"), ("own", "1")])), number(r.get(1)?)]) })?;
            Ok(card(title, table(&[head, "#Requests"], r, "None kept.")))
        };
        // The latest requests are plenty to show what an address is up to.
        let recent = "(SELECT * FROM event WHERE src=?1 ORDER BY ts DESC LIMIT 20000)";
        p.rows.push(vec![
            top(&format!("SELECT (SELECT val FROM norm WHERE id=x.k),x.n FROM (SELECT norm k,count(*) n FROM {recent} GROUP BY norm) x ORDER BY 2 DESC LIMIT 15"), "norm", "Paths tried", "Path")?,
            top(&format!("SELECT r.name,count(*) FROM {recent} e JOIN event_rule x ON x.event=e.id JOIN rule r ON r.id=x.rule GROUP BY r.id ORDER BY 2 DESC LIMIT 15"), "rule", "Attacks", "Attack")?]);
        p.rows.push(vec![
            top(&format!("SELECT (SELECT val FROM ua WHERE id=x.k),x.n FROM (SELECT ua k,count(*) n FROM {recent} GROUP BY ua) x ORDER BY 2 DESC LIMIT 8"), "ua", "User agents", "User agent")?,
            top(&format!("SELECT (SELECT val FROM host WHERE id=x.k),x.n FROM (SELECT host k,count(*) n FROM {recent} GROUP BY host) x ORDER BY 2 DESC LIMIT 8"), "host", "Names it asked for", "Name")?]);
        let c = rows(db, "SELECT c.user,c.secret,count(*) FROM cred_event x JOIN cred c ON c.id=x.cred WHERE x.src=?1 GROUP BY c.id ORDER BY 3 DESC LIMIT 20", [id],
            |r| Ok(vec![user(&r.get::<_, String>(0)?), mono(r.get::<_, String>(1)?), number(r.get(2)?)]))?;
        if !c.is_empty() { p.rows.push(vec![card("Passwords tried", table(&["Username", "Password", "#Attempts"], c, ""))]); }
        let ev = rows(db, &format!("{LIST}e.src=?1 ORDER BY e.ts DESC,e.id DESC LIMIT 25"), [id], item)?;
        p.rows.push(vec![card("Latest requests", listing(&ev))]);
        p.rows.push(vec![card("", Body::Links(vec![(url("/explore", &[("q", &term("ip", &ip)), ("r", "all"), ("own", "1")]), "All its requests".into())]))]);
        Ok(Some(p))
    })
    .await
}

// ---- Credentials ----

fn user(s: &str) -> Cell {
    if s.is_empty() { cell("(none)") } else { mono(s) }
}

/// Client IDs seen with more than one kind of software: something copied the token.
const COPIED: &str = "EXISTS(SELECT 1 FROM token_agent a WHERE a.token=t.id GROUP BY a.client HAVING count(*)>1)";

fn state(last: i64, rotated: Option<i64>, copied: bool) -> &'static str {
    match rotated {
        Some(at) if last > at => "Rotated, but still being sent",
        Some(_) => "Rotated",
        None if copied => "Copied by something else",
        None if last > now_ms() - 14 * DAY => "Exposed, still arriving",
        None => "Exposed",
    }
}

async fn credentials(State(app): State<App>) -> Out {
    page(&app, move |db| {
        let mut p = Page::new("/credentials", "Credentials");
        p.sub = "All time.".into();
        let own = rows(db, &format!("SELECT t.id,t.shown,t.kind,t.app,t.n,t.last,t.rotated,(SELECT count(DISTINCT src) FROM token_event WHERE token=t.id),{COPIED} FROM token t WHERE own=1 ORDER BY rotated IS NOT NULL,last DESC LIMIT 100"), [], |r| {
            Ok(vec![mono(r.get::<_, String>(1)?).link(format!("/token/{}", r.get::<_, i64>(0)?)), cell(r.get::<_, String>(2)?).sub(r.get::<_, String>(3)?), number(r.get(7)?), number(r.get(4)?), time(r.get(5)?), cell(state(r.get(5)?, r.get(6)?, r.get(8)?))])
        })?;
        p.rows.push(vec![
            card("Your tokens to rotate", table(&["Token", "Kind", "#Addresses", "#Requests", "Last seen", "State"], own, "None of your tokens have been seen.")).sub("Sent by your own apps, or by someone holding a copy"),
            card("Has my token been exposed?", Body::Checker)]);
        let t = rows(db, "SELECT t.id,t.shown,t.kind,t.masked,t.n,t.last,(SELECT count(DISTINCT src) FROM token_event WHERE token=t.id) s FROM token t WHERE own=0 ORDER BY s DESC,n DESC LIMIT 100", [], |r| {
            Ok(vec![mono(short(&r.get::<_, String>(1)?, 80)).link(format!("/token/{}", r.get::<_, i64>(0)?)), cell(r.get::<_, String>(2)?).sub(if r.get(3)? { "Masked: the request was not an attack" } else { "" }), number(r.get(6)?), number(r.get(4)?), time(r.get(5)?)])
        })?;
        p.rows.push(vec![card("Tokens and keys tried", table(&["Value", "Kind", "#Addresses", "#Requests", "Last seen"], t, "None yet."))]);
        let c = rows(db, "SELECT c.user,c.secret,c.place,c.n,c.last,(SELECT count(DISTINCT src) FROM cred_event WHERE cred=c.id) s FROM cred c ORDER BY s DESC,n DESC LIMIT 200", [], |r| {
            Ok(vec![user(&r.get::<_, String>(0)?), mono(r.get::<_, String>(1)?), cell(r.get::<_, String>(2)?), number(r.get(5)?), number(r.get(3)?), time(r.get(4)?)])
        })?;
        p.rows.push(vec![card("Usernames and passwords", table(&["Username", "Password", "Found in", "#Addresses", "#Attempts", "Last seen"], c, "None yet.")).sub("Up to 200, most widely tried first")]);
        Ok(Some(p))
    })
    .await
}

async fn find_token(State(app): State<App>, Query(q): Query<Params>) -> Out {
    let fp = q.get("fp").cloned().unwrap_or_default();
    let id: Option<i64> = app.pool.run(move |db| db.query_row("SELECT id FROM token WHERE fp=?1", [fp], |r| r.get(0)).optional()).await?;
    Ok(id.unwrap_or(0).to_string().into_response())
}

async fn token(State(app): State<App>, Path(id): Path<i64>) -> Out {
    page(&app, move |db| {
        type T = (String, String, bool, bool, i64, String, i64, i64, i64, Option<i64>, bool, Option<String>);
        let t: Option<T> = db.query_row(&format!("SELECT shown,kind,own,masked,len,app,first,last,n,rotated,{COPIED},fp FROM token t WHERE id=?1"), [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?))).optional()?;
        let Some((shown, kind, own, masked, len, app_name, first, last, n, rotated, copied, fp)) = t else { return Ok(None) };
        let mut p = Page::new("/credentials", &shown);
        p.mono_title = true;
        p.back = Some(("/credentials", "Credentials"));
        p.tags.push((None, vis(&kind)));
        if own { p.tags.push((None, state(last, rotated, copied).into())); }
        p.sub = format!("{} characters. {} requests. First seen {}, last seen {}.", num(len), num(n), when(first), when(last));
        if own {
            p.action = Some(if rotated.is_some() { (format!("/token/{id}/undo"), "Not rotated after all") } else { (format!("/token/{id}/rotated"), "Mark as rotated") });
            let mut why = vec!["Something sent this token to your public address under a name nginx has no site for, so the honeypot received it.".to_string()];
            if copied { why.push("The same app identity arrived from more than one kind of software. That means the token was copied, by a security scanner or by someone else.".into()); }
            why.push("This shows exposure. A thief would use the token on the real service, which the honeypot never sees, so check that service for unfamiliar devices.".into());
            p.rows.push(vec![card("What this means", Body::Text(why)), card("What to do", Body::Steps(vec![
                "Stop the app reaching the honeypot first, or the new token will be captured too.".into(),
                format!("In the service itself, revoke this token{}.", if app_name.is_empty() { String::new() } else { format!(" by removing the device “{}”", vis(&app_name)) }),
                "Sign in again on that device, then mark this token as rotated.".into()]))]);
        } else if masked {
            p.rows.push(vec![card("", Body::Text(vec!["This value is masked because the request carrying it was not an attack, so it may belong to a real person.".into()]))]);
        }
        let days = rows(db, "SELECT day,n FROM token_day WHERE token=?1", [id], |r| // Rounded up, because in some time zones days start partway through an hour.
            Ok(((day_start(r.get(0)?) + HOUR - 1) / HOUR, 6u8, r.get(1)?)))?;
        let v = View::new(&HashMap::from([("r".to_string(), "all".to_string())]), "all");
        p.rows.push(vec![card("Requests per day", Body::Chart(chart("Requests per day", &trend(&v, &days, first))))]);
        let s = rows(db, "SELECT s.ip,s.org,s.cc,x.n FROM (SELECT src,count(*) n FROM token_event WHERE token=?1 GROUP BY src) x JOIN source s ON s.id=x.src ORDER BY x.n DESC LIMIT 20", [id],
            |r| { let ip: String = r.get(0)?; Ok(vec![address(&ip).sub(place(&r.get::<_, String>(1)?, &r.get::<_, String>(2)?)), number(r.get(3)?)]) })?;
        let a = rows(db, "SELECT a.agent,a.client,a.n,a.last,s.ip FROM token_agent a JOIN source s ON s.id=a.src WHERE token=?1 ORDER BY a.client,a.n DESC LIMIT 20", [id],
            |r| { let ag: String = r.get(0)?; Ok(vec![mono(if ag.is_empty() { "(no user agent)" } else { &ag }).sub(format!("first from {}", r.get::<_, String>(4)?)), mono(r.get::<_, String>(1)?), number(r.get(2)?), time(r.get(3)?)]) })?;
        let mut row = vec![card("Sent from", table(&["Address", "#Requests"], s, "The requests have been removed to save space."))];
        if own { row.push(card("Software that sent it", table(&["User agent, without numbers", "App ID", "#Requests", "Last seen"], a, "The app gave no ID.")).sub("Two kinds of software with one app ID means a copy")); }
        p.rows.push(row);
        let ev = rows(db, &format!("{LIST}e.id IN (SELECT event FROM token_event WHERE token=?1 ORDER BY event DESC LIMIT 20) ORDER BY e.id DESC"), [id], item)?;
        p.rows.push(vec![card("Latest requests", listing(&ev))]);
        p.rows.push(vec![card("", Body::Links(vec![(url("/explore", &[("q", &format!("token:{id}")), ("r", "all"), ("own", "1")]), "All requests with this token".into())]))]);
        if let Some(fp) = fp { p.rows.push(vec![card("SHA-256 fingerprint", Body::Pre(fp))]); }
        Ok(Some(p))
    })
    .await
}

async fn rotate(State(app): State<App>, Path((id, state)): Path<(i64, String)>) -> Out {
    let at = match state.as_str() {
        "rotated" => Some(now_ms()),
        "undo" => None,
        _ => return Err(missing("action")),
    };
    let (done, ok) = oneshot::channel();
    let sent = match app.tx.upgrade() {
        Some(tx) => tx.send(Msg::Rotated { token: id, at, done }).await.is_ok(),
        None => false,
    };
    if !sent || !ok.await.unwrap_or(false) {
        return Err(missing("token"));
    }
    app.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    Ok(Redirect::to(&format!("/token/{id}")).into_response())
}

// ---- Health and live view ----

async fn health(State(app): State<App>) -> Out {
    let (rules, geo) = (app.rules.clone(), app.geo.clone());
    page(&app, move |db| {
        let mut p = Page::new("/health", "Health");
        let h = now_ms() / HOUR - 23;
        let (received, dropped, malformed): (i64, i64, i64) = db.query_row("SELECT coalesce(sum(received),0),coalesce(sum(dropped),0),coalesce(sum(malformed),0) FROM health WHERE hour>=?1", [h], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let held = one(db, "SELECT sum(n) FROM suppressed WHERE hour>=?1", [h])?;
        let last_report = one(db, "SELECT max(hour) FROM health", [])? * HOUR;
        let last = one(db, "SELECT max(ts) FROM event", [])?;
        if last_report < now_ms() - 2 * HOUR {
            p.alert = Some(("The collector has not reported for over an hour. It may be stopped.".into(), "/health".into(), "Check again"));
        }
        p.rows.push(vec![
            card("Last 24 hours", Body::Facts(vec![
                ("Received", cell(num(received))),
                ("Counted only", cell(num(held)).sub("over the limit for one address, so not stored in full")),
                ("Lost", cell(num(dropped)).sub("the queue was full, or the client was too slow")),
                ("Not valid HTTP", cell(num(malformed)).sub("stored as raw bytes")),
                ("Last request", if last > 0 { cell(when(last)).sub(ago(last)) } else { cell("None yet") }),
            ])),
            card("Storage", Body::Facts(vec![
                ("Requests kept", cell(num(one(db, "SELECT count(*) FROM event", [])?))),
                ("Oldest kept", { let t = one(db, "SELECT min(ts) FROM event", [])?; if t > 0 { cell(date_year(t)) } else { cell("None yet") } }),
                ("Database size", cell(bytes(store::used_bytes(db)?))),
                ("Addresses", cell(num(one(db, "SELECT count(*) FROM source", [])?))),
                ("Distinct paths", cell(num(one(db, "SELECT count(*) FROM norm", [])?))),
            ]))]);
        let mut f = vec![
            ("Version", cell(env!("CARGO_PKG_VERSION"))),
            ("Attack rules", cell(num(rules.rules.len() as i64)).sub(format!("set {}", rules.version))),
        ];
        if rules.skipped > 0 { f.push(("Rules skipped", cell(num(rules.skipped as i64)).sub("their patterns aren’t supported"))); }
        for (name, built) in geo.about() {
            let t = built * 1000;
            f.push(("GeoIP", cell(name).sub(format!("built {}{}", date_year(t), if now_ms() - t > 60 * DAY { ", getting old" } else { "" }))));
        }
        if geo.about().is_empty() { f.push(("GeoIP", cell("No databases found"))); }
        p.rows.push(vec![card("Software and data", Body::Facts(f))]);
        Ok(Some(p))
    })
    .await
}

async fn live(State(app): State<App>) -> impl IntoResponse {
    let s = BroadcastStream::new(app.live.subscribe()).filter_map(|e| e.ok()).map(|e| {
        let v = serde_json::json!({"id": e.id, "time": when(e.ts), "ip": e.ip, "cc": e.cc, "method": vis(&e.method), "path": vis(&e.path), "grp": e.grp, "what": vis(&e.what), "own": e.own});
        Ok::<_, std::convert::Infallible>(Sse::default().data(v.to_string()))
    });
    SseStream::new(s).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::super::rules;
    use super::*;

    #[test]
    fn csv_cells_cannot_become_formulas() {
        assert_eq!(csv("=cmd|'/c calc'!A1"), "\"'=cmd|'/c calc'!A1\"");
        assert_eq!(csv("a\"b"), "\"a\"\"b\"");
    }

    #[test]
    fn requests_are_counted_by_country() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let hour = now_ms() / HOUR;
        // Address, country, your own traffic, category, requests.
        for (id, cc, own, grp, n) in [(1, "US", 0, 1, 60), (2, "US", 0, 5, 30), (3, "NZ", 0, 5, 9), (4, "ZZ", 0, 5, 1), (5, "NZ", 1, 5, 500)] {
            db.execute("INSERT INTO source(id,ip,cc,city,asn,org,own,first,last) VALUES(?1,?1,?2,'',0,'',?3,0,0)", params![id, cc, own]).unwrap();
            db.execute("INSERT INTO src_hour VALUES(?1,?2,?3,?4,?5)", params![hour, id, own, grp, n]).unwrap();
        }
        let v = View::new(&HashMap::new(), "24h");
        let c = countries(&db, &v, 10).unwrap();
        let Body::Table(t) = c.body else { panic!() };
        let got: Vec<Vec<&str>> = t.rows.iter().map(|r| r.iter().map(|c| c.text.as_str()).chain([r[3].sub.as_str()]).collect()).collect();
        assert_eq!(got, [["United States", "2", "60", "90", "90.0%"], ["New Zealand", "1", "0", "9", "9.0%"], ["Unknown", "1", "0", "1", "1.0%"]]);
        assert!(c.sub.starts_with("2 countries."), "{}", c.sub);
    }

    #[test]
    fn country_names() {
        for (cc, name) in [("NZ", "New Zealand"), ("ZZ", "Unknown"), ("", "Unknown"), ("Q9", "Q9")] {
            assert_eq!(country(cc), name);
        }
    }

    #[test]
    fn ports_are_dropped_from_host_names() {
        for (h, want) in [("a.b", "a.b"), ("a.b:80", "a.b"), ("[::1]", "[::1]"), ("[::1]:80", "[::1]"), ("[2001:db8::2]", "[2001:db8::2]"), ("", "")] {
            assert_eq!(host_name(h), want);
        }
    }

    #[test]
    fn groups_agree_with_the_sql() {
        // Queries use `grp<=4` for attacks.
        for g in 0..7 {
            assert_eq!(rules::hostile(g), g <= 4);
        }
    }
}
