//! Building blocks for pages. All text shown to you passes through `vis` and the escaping template.
use super::rules::GROUPS;
use askama::Template;
use jiff::{Timestamp, ToSpan, tz::TimeZone};
use std::sync::LazyLock;

static ZONE: LazyLock<TimeZone> = LazyLock::new(|| {
    let name = crate::net::env_or("TZ", "UTC");
    TimeZone::get(&name).unwrap_or_else(|_| {
        eprintln!("serve: unknown TZ {name:?}, using UTC");
        TimeZone::UTC
    })
});

/// Makes control, invisible and text-direction characters visible, so text can't disguise itself.
pub fn vis(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' | '\t' => out.push(c),
            '\u{00}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{ad}'
            | '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}' => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

pub fn short(s: &str, n: usize) -> String {
    let v = vis(s).replace(['\n', '\t'], " ");
    if v.chars().count() <= n { v } else { v.chars().take(n).chain(['…']).collect() }
}

/// 1234567 as 1,234,567.
pub fn num(n: i64) -> String {
    let d = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

pub fn bytes(n: i64) -> String {
    let (mut v, mut u) = (n as f64, "bytes");
    for x in ["KB", "MB", "GB", "TB"] {
        if v < 1024.0 {
            break;
        }
        (v, u) = (v / 1024.0, x);
    }
    if u == "bytes" { format!("{} bytes", num(n)) } else { format!("{v:.1} {u}") }
}

fn fmt(ts: i64, f: &str) -> String {
    Timestamp::from_millisecond(ts).map_or("unknown".into(), |t| t.to_zoned_datetime(ZONE.clone()).strftime(f).to_string())
}
pub fn when(ts: i64) -> String {
    fmt(ts, "%-d %b, %H:%M")
}
pub fn when_full(ts: i64) -> String {
    fmt(ts, "%-d %b %Y, %H:%M:%S%.3f %Z")
}
pub fn date(ts: i64) -> String {
    fmt(ts, "%-d %b")
}
pub fn date_year(ts: i64) -> String {
    fmt(ts, "%-d %b %Y")
}
pub fn iso(ts: i64) -> String {
    Timestamp::from_millisecond(ts).map_or(String::new(), |t| t.to_string())
}

/// Days since 1970 in the local time zone.
pub fn day_of(ts: i64) -> i64 {
    let offset = Timestamp::from_millisecond(ts).map_or(0, |t| ZONE.to_offset(t).seconds());
    (ts + i64::from(offset) * 1000).div_euclid(super::store::DAY)
}

/// The instant a local day begins.
pub fn day_start(day: i64) -> i64 {
    let d = jiff::civil::date(1970, 1, 1).checked_add(day.days());
    d.and_then(|d| d.to_zoned_datetime(ZONE.clone())).map_or(day * super::store::DAY, |z| z.timestamp().as_millisecond())
}

/// Parses YYYY-MM-DD as a local day number.
pub fn parse_day(s: &str) -> Option<i64> {
    let z = s.parse::<jiff::civil::Date>().ok()?.to_zoned_datetime(ZONE.clone()).ok()?;
    Some(day_of(z.timestamp().as_millisecond()))
}

pub fn ago(ts: i64) -> String {
    let s = (crate::record::now_ms() - ts).max(0) / 1000;
    match s {
        0..90 => format!("{s} seconds ago"),
        90..5400 => format!("{} minutes ago", s / 60),
        5400..172_800 => format!("{} hours ago", s / 3600),
        _ => format!("{} days ago", s / 86400),
    }
}

/// The English name for a two-letter country code, or the code itself if it has none.
pub fn country(cc: &str) -> &str {
    if cc.is_empty() || cc == "ZZ" {
        return "Unknown";
    }
    include_str!("countries.txt").lines().filter_map(|l| l.split_once(' ')).find(|c| c.0 == cc).map_or(cc, |c| c.1)
}

pub fn purpose_label(p: &str) -> &str {
    match p {
        "rce" => "Code execution",
        "path_traversal" => "Path traversal",
        "injection" => "Injection",
        "malware_comm" => "Malware traffic",
        "crypto_mining" => "Crypto mining",
        "config_exposure" => "Secret or config file",
        "credential_theft" => "Login attempt",
        "device_infiltration" => "Router or device",
        "proxy_abuse" => "Proxy abuse",
        "open_redirect" => "Open redirect",
        "app_discovery" => "App discovery",
        "api_probe" => "API probe",
        "research_scanner" => "Research scanner",
        "mass_scanner" => "Mass scanner",
        "protocol_probe" => "Not HTTP",
        "basic_probe" => "Home page",
        "resource_discovery" => "Unknown path",
        "own_app" => "One of your apps",
        _ => "Unclassified",
    }
}

pub fn url(path: &str, q: &[(&str, &str)]) -> String {
    let mut s = form_urlencoded::Serializer::new(String::new());
    q.iter().filter(|(_, v)| !v.is_empty()).for_each(|(k, v)| {
        s.append_pair(k, v);
    });
    let s = s.finish();
    if s.is_empty() { path.into() } else { format!("{path}?{s}") }
}

/// A filter for the search box that matches exactly this value.
pub fn term(key: &str, v: &str) -> String {
    let partial = ["host", "path", "ua", "org", "rule"].contains(&key); // Unquoted, these match part of a value.
    if partial || v.is_empty() || v.contains(|c: char| c.is_whitespace() || c == '"') {
        format!("{key}:\"{}\"", v.replace('"', "\"\""))
    } else {
        format!("{key}:{v}")
    }
}

pub fn explore(key: &str, v: &str) -> String {
    url("/explore", &[("q", &term(key, v)), ("r", "all")])
}

#[derive(Default, Clone)]
pub struct Cell {
    pub text: String,
    pub sub: String,
    pub href: String,
    /// Space-separated CSS classes: `n` number, `m` monospace, `t2` quiet.
    pub class: &'static str,
    /// Colour dot for a group.
    pub dot: Option<u8>,
    /// 0 to 100, drawn as a bar under the text.
    pub bar: Option<String>,
}

pub fn cell(s: impl AsRef<str>) -> Cell {
    Cell { text: vis(s.as_ref()), ..Cell::default() }
}
pub fn mono(s: impl AsRef<str>) -> Cell {
    Cell { text: short(s.as_ref(), 180), class: "m", ..Cell::default() }
}
pub fn number(n: i64) -> Cell {
    Cell { text: num(n), class: "n", ..Cell::default() }
}
pub fn time(ts: i64) -> Cell {
    Cell { text: if ts == 0 { String::new() } else { when(ts) }, class: "nw", ..Cell::default() }
}

impl Cell {
    pub fn link(mut self, href: impl Into<String>) -> Cell {
        self.href = href.into();
        self
    }
    pub fn sub(mut self, s: impl AsRef<str>) -> Cell {
        self.sub = short(s.as_ref(), 160);
        self
    }
    pub fn dot(mut self, g: u8) -> Cell {
        self.dot = Some(g.min(6));
        self
    }
    pub fn bar(mut self, n: i64, max: i64) -> Cell {
        self.bar = Some(format!("{:.1}", 100.0 * n as f64 / max.max(1) as f64));
        self
    }
}

pub struct Table {
    /// Column titles. A leading `#` right-aligns the column.
    pub heads: Vec<&'static str>,
    pub rows: Vec<Vec<Cell>>,
    pub empty: &'static str,
}

pub struct Tile {
    pub label: &'static str,
    pub value: String,
    pub note: String,
    pub href: String,
}

pub struct Rect {
    pub x: String,
    pub y: String,
    pub w: String,
    pub h: String,
    pub g: usize,
}
pub struct Column {
    pub x: String,
    pub w: String,
    pub label: String,
    pub total: String,
    /// `group index, name, count` lines for the tooltip.
    pub detail: String,
    pub cells: Vec<String>,
}
#[derive(Default)]
pub struct Chart {
    pub rects: Vec<Rect>,
    pub columns: Vec<Column>,
    pub y: Vec<String>,
    pub x: Vec<String>,
    pub legend: Vec<(usize, &'static str)>,
    pub label: String,
}

/// Stacked columns. Each bucket is a label and a count per group.
pub fn chart(label: &str, buckets: &[(String, [i64; 7])]) -> Chart {
    let top = buckets.iter().map(|b| b.1.iter().sum::<i64>()).max().unwrap_or(0).max(1);
    let step = nice_step(top);
    let max = (top + step - 1) / step * step;
    let used: Vec<usize> = (0..7).filter(|g| buckets.iter().any(|b| b.1[*g] > 0)).collect();
    let w = 1000.0 / buckets.len().max(1) as f64;
    let mut c = Chart {
        label: vis(label),
        legend: used.iter().map(|g| (*g, GROUPS[*g])).collect(),
        y: (0..=max / step).rev().map(|i| num(i * step)).collect(),
        ..Chart::default()
    };
    for (i, (name, v)) in buckets.iter().enumerate() {
        let x = i as f64 * w;
        let mut y = 200.0;
        for g in &used {
            let h = 200.0 * v[*g] as f64 / max as f64;
            y -= h;
            if v[*g] > 0 {
                c.rects.push(Rect { x: f(x + w * 0.1), y: f(y), w: f(w * 0.8), h: f(h), g: *g });
            }
        }
        c.columns.push(Column {
            x: f(x),
            w: f(w),
            label: vis(name),
            total: num(v.iter().sum()),
            detail: used.iter().rev().filter(|g| v[**g] > 0).map(|g| format!("{g}|{}|{}", GROUPS[*g], num(v[*g]))).collect::<Vec<_>>().join("\n"),
            cells: used.iter().map(|g| num(v[*g])).collect(),
        });
    }
    let n = buckets.len();
    let marks = n.min(6);
    c.x = (0..marks).map(|i| buckets[if marks == 1 { 0 } else { i * (n - 1) / (marks - 1) }].0.clone()).collect();
    c
}

fn f(v: f64) -> String {
    format!("{v:.2}")
}

fn nice_step(top: i64) -> i64 {
    let mut p = 1;
    loop {
        for m in [1, 2, 5] {
            if top <= m * p * 4 {
                return m * p;
            }
        }
        p *= 10;
    }
}

pub enum Body {
    Tiles(Vec<Tile>),
    Table(Table),
    Chart(Chart),
    Facts(Vec<(&'static str, Cell)>),
    Pre(String),
    Text(Vec<String>),
    Steps(Vec<String>),
    Search { q: String, by: String, r: String, own: bool, error: String, options: Vec<(&'static str, &'static str)> },
    Checker,
    Live { own: bool },
    Links(Vec<(String, String)>),
}

pub struct Card {
    pub title: String,
    pub sub: String,
    pub body: Body,
}

pub fn card(title: impl Into<String>, body: Body) -> Card {
    Card { title: title.into(), sub: String::new(), body }
}
impl Card {
    pub fn sub(mut self, s: impl Into<String>) -> Card {
        self.sub = s.into();
        self
    }
}
pub fn table(heads: &[&'static str], rows: Vec<Vec<Cell>>, empty: &'static str) -> Body {
    Body::Table(Table { heads: heads.to_vec(), rows, empty })
}

pub struct Link {
    pub label: String,
    pub href: String,
    pub on: bool,
}

#[derive(Template)]
#[template(path = "page.html")]
pub struct Page {
    pub nav: &'static str,
    pub title: String,
    /// Shown above the title when the page is one item from a list.
    pub back: Option<(&'static str, &'static str)>,
    pub mono_title: bool,
    pub sub: String,
    pub tags: Vec<(Option<u8>, String)>,
    pub alert: Option<(String, String, &'static str)>,
    pub ranges: Vec<Link>,
    pub own: Option<Link>,
    /// A button that posts: address and label.
    pub action: Option<(String, &'static str)>,
    /// Each row holds one card, or two side by side.
    pub rows: Vec<Vec<Card>>,
    pub nav_items: &'static [(&'static str, &'static str)],
}

pub const NAV: &[(&str, &str)] = &[
    ("/", "Overview"),
    ("/explore", "Explore"),
    ("/attacks", "Attacks"),
    ("/sources", "Sources"),
    ("/credentials", "Credentials"),
    ("/health", "Health"),
];

impl Page {
    pub fn new(nav: &'static str, title: impl AsRef<str>) -> Page {
        Page {
            nav,
            title: short(title.as_ref(), 300),
            back: None,
            mono_title: false,
            sub: String::new(),
            tags: vec![],
            alert: None,
            ranges: vec![],
            own: None,
            action: None,
            rows: vec![],
            nav_items: NAV,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_is_escaped_and_visible() {
        let evil = "\"><script>alert(1)</script>\u{202e}\u{0}'";
        let mut p = Page::new("/", evil);
        p.sub = vis(evil);
        p.tags = vec![(None, vis(evil))];
        p.rows = vec![vec![
            card(vis(evil), table(&["A"], vec![vec![mono(evil).sub(evil).link(explore("path", evil))]], "")),
            card("b", Body::Pre(vis(evil))),
            card("c", Body::Facts(vec![("k", cell(evil))])),
            card("d", Body::Search { q: vis(evil), by: vis(evil), r: vis(evil), own: true, error: vis(evil), options: vec![] }),
            card("e", Body::Chart(chart(evil, &[(vis(evil), [1; 7])]))),
        ]];
        let html = p.render().unwrap();
        assert!(!html.contains("<script>alert"), "{html}");
        assert!(!html.contains('\u{202e}') && !html.contains('\u{0}'));
        // Only the page's own script tag, and no quote from the payload left to end an attribute.
        assert_eq!(html.matches("<script").count(), 1);
        assert!(!html.contains("\"><script>"));
        assert!(html.contains("\\u{202e}"));
    }

    #[test]
    fn numbers_and_charts() {
        assert_eq!(num(1234567), "1,234,567");
        assert_eq!(num(-12), "-12");
        assert_eq!(bytes(1536), "1.5 KB");
        let c = chart("x", &[("a".into(), [3, 0, 0, 0, 0, 0, 4]), ("b".into(), [0; 7])]);
        assert_eq!(c.y, ["8", "6", "4", "2", "0"]);
        assert_eq!(c.legend.len(), 2);
        chart("empty", &[]);
    }

    #[test]
    fn days_round_trip() {
        for d in [0, 20_000, 20_454] {
            assert_eq!(day_of(day_start(d)), d);
            assert_eq!(day_of(day_start(d) - 1), d - 1);
        }
    }
}
