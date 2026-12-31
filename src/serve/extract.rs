//! Pulls credentials and tokens out of a request, and masks the ones that may be real.
//!
//! Three cases:
//! - Tokens for services you run (Plex, Jellyfin, Sonarr...) are always masked, whoever sent them.
//! - Other tokens and cookies are kept in full only when the request was an attack.
//! - Requests from your own network, or for your own LAN-only sites, keep no values and no body,
//!   even when they look like an attack: a wrong guess would store a working session.
use crate::record::{Event, MAX_BODY, cut};
use percent_encoding::percent_decode_str;
use regex::{Captures, Regex, RegexBuilder};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_FOUND: usize = 20;
const MAX_VALUE: usize = 512;
const MAX_PAIRS: usize = 2000;
/// Real tokens are at least this long. Shorter ones are masked, but never counted as yours.
const REAL_TOKEN: usize = 16;

#[derive(Debug, PartialEq, Clone)]
pub struct Cred {
    pub user: String,
    pub secret: String,
    pub place: &'static str,
}

#[derive(Debug, PartialEq, Clone)]
pub struct Token {
    pub kind: String,
    /// Yours, rather than something an attacker is trying.
    pub own: bool,
    pub masked: bool,
    pub shown: String,
    pub len: usize,
    /// SHA-256 of the value. Absent for masked values short enough to guess.
    pub fp: Option<String>,
    /// The app and device that sent it, when it says.
    pub app: String,
    /// Who is holding it: a client ID plus the shape of its user agent. A second shape for the
    /// same client ID means something copied the token.
    pub client: String,
    pub agent: String,
}

#[derive(Debug, Default)]
pub struct Found {
    pub creds: Vec<Cred>,
    pub tokens: Vec<Token>,
}

pub struct Extractor {
    service: Regex,
    media_browser: Regex,
    arr_path: Regex,
    jelly_path: Regex,
    media_path: Regex,
    api_key: Regex,
    cloud: Regex,
    multipart: Regex,
    xml_pair: Regex,
    query_value: Regex,
    pair: Regex,
    json_pair: Regex,
}

/// How far the classifier's verdict lets us keep secrets.
#[derive(Clone, Copy, Debug)]
pub struct Trust {
    /// The request matched an attack.
    pub hostile: bool,
    /// The sender or the site is yours, so assume every secret is real.
    pub private: bool,
}

const USER_KEYS: &[&str] = &[
    "username", "user", "usr", "uname", "log", "email", "login_username", "loginuser", "login", "user_name",
    "userid", "account", "j_username", "name",
];
const PASS_KEYS: &[&str] = &[
    "password", "pass", "pwd", "psd", "passwd", "loginpwd", "login_password", "credential", "j_password",
    "user_password", "userpass", "passwrd",
];
const TOKEN_KEYS: &[&str] = &[
    "token", "_token", "access_token", "accesstoken", "auth_token", "authtoken", "api_token", "apitoken", "api_key",
    "apikey", "api-key", "secret", "secretkey", "secret_key", "client_secret", "private_token", "refresh_token",
    "id_token", "jwt", "authkey", "auth_key", "session_token", "local_access_token", "reset_token",
];
const TOKEN_HEADERS: &[&str] = &[
    "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "private-token", "x-token", "token",
    "x-vault-token", "x-gitlab-token", "x-csrf-token", "x-immich-user-token", "x-api-token",
];

fn re(p: &str) -> Regex {
    RegexBuilder::new(p).case_insensitive(true).build().unwrap_or_else(|e| panic!("built-in pattern: {e}"))
}

pub fn sha(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Enough to recognise a value you hold, not enough to use it.
pub fn mask(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let keep = match c.len() {
        16.. => 4,
        8.. => 2,
        _ => return "[hidden]".into(),
    };
    let (a, b) = (&c[..keep], &c[c.len() - keep..]);
    format!("{}…{}", a.iter().collect::<String>(), b.iter().collect::<String>())
}

fn decode(s: &str) -> String {
    percent_decode_str(&s.replace('+', " ")).decode_utf8_lossy().into_owned()
}

fn has(keys: &[&str], k: &str) -> bool {
    keys.iter().any(|x| x.eq_ignore_ascii_case(k))
}

impl Extractor {
    pub fn new() -> Extractor {
        const V: &str = r"([A-Za-z0-9_.\-]{8,400})";
        Extractor {
            service: re(&format!(r#"\b(X-Plex-Token|X-Emby-Token|X-MediaBrowser-Token)((?:=|%3D|%253D|"?\s*:\s*"?))"?{V}"#)),
            media_browser: re(&format!(r#"\b(Token)(=\\?"){V}"#)),
            arr_path: re(r"^/(?:sonarr/|radarr/|lidarr/|prowlarr/)?api/v[1-5]/(?:system|queue|series|movie|calendar|command|history|artist|indexer|health|rootfolder|request|settings)\b"),
            jelly_path: re(r"^/(?:emby/|jellyfin/)?(?:Videos|Audio|Items|Sessions|System|Users|Playback|socket|Shows|Library)\b"),
            media_path: re(r"^/(?:\?|$|(?:emby/|jellyfin/)?(?::|accounts|activities|audio|clients|devices|hubs|identity|items|library|livetv|media|music|photo|playback|player|playlists|playqueues|servers|sessions|shows|socket|status|system|transcode|users|video|videos|web)(?:[/?]|$))"),
            api_key: re(&format!(r"([?&])(api_?key=){V}")),
            cloud: RegexBuilder::new(r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,}|xox[baprs]-[\w-]{10,}|sk-[\w-]{20,}|AIza[\w-]{35}|glpat-[\w-]{20,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)")
                .build()
                .unwrap_or_else(|e| panic!("built-in pattern: {e}")),
            multipart: re(r#"name="([^"\r\n]{1,64})"\r?\n\r?\n([^\r\n]{0,200})"#),
            xml_pair: re(r"<value>\s*(?:<string>)?([^<]{1,200})(?:</string>)?\s*</value>\s*(?:</param>\s*<param>\s*)?<value>\s*(?:<string>)?([^<]{1,200})(?:</string>)?\s*</value>"),
            query_value: re(r"([?&;][^=&;#]*=)([^&;#]+)"),
            pair: re(r"((?:^|[?&])([^=&?#]*)=)([^&#]*)"),
            json_pair: re(r#"("([^"\\]{1,64})"\s*:\s*")((?:[^"\\]|\\.)*)"#),
        }
    }

    /// True when the request looks like an app for a service you run: a plausible token, on an
    /// address such an app uses. Anyone can add a token to a request, so one alone proves nothing.
    pub fn is_own_app(&self, e: &Event) -> bool {
        let real = |r: &Regex, s: &str| r.captures_iter(s).any(|c| c[3].len() >= REAL_TOKEN);
        let api = self.arr_path.is_match(&e.path) || self.jelly_path.is_match(&e.path);
        (self.media_path.is_match(&e.path)
            && (real(&self.service, &e.path)
                || e.headers.iter().any(|(k, v)| real(&self.service, &format!("{k}: {v}")))
                || e.headers.iter().any(|(_, v)| v.contains("MediaBrowser") && real(&self.media_browser, v))))
            || (api && (real(&self.api_key, &e.path) || headers(e, "x-api-key").any(|v| v.len() >= REAL_TOKEN)))
    }

    /// Finds secrets and rewrites the event and body so that only what may be kept remains.
    pub fn run(&self, e: &mut Event, body: &mut Vec<u8>, t: Trust) -> Found {
        let mut f = Found::default();
        self.own_tokens(e, body, t, &mut f);
        if t.private {
            self.redact(e, body);
            return f;
        }
        self.creds(e, body, &mut f);
        self.other_tokens(e, body, t, &mut f);
        body.truncate(MAX_BODY); // A mask can be longer than what it replaced.
        f.creds.truncate(MAX_FOUND);
        f.tokens.truncate(MAX_FOUND);
        f
    }

    fn own_tokens(&self, e: &mut Event, body: &mut Vec<u8>, t: Trust, f: &mut Found) {
        let mut found: Vec<(&'static str, String)> = vec![];
        let mut note = |kind: &'static str, v: &str| {
            if !found.iter().any(|x| x.1 == v) {
                found.push((kind, v.to_string()));
            }
        };
        let kind = |k: &str| if k.eq_ignore_ascii_case("x-plex-token") { "Plex token" } else { "Jellyfin token" };
        let text = String::from_utf8_lossy(body).into_owned();
        let mut sources = vec![e.path.clone(), text, e.xff.clone()];
        sources.extend(e.headers.iter().map(|(k, v)| format!("{k}: {v}")));
        for s in &sources {
            for c in self.service.captures_iter(s) {
                note(kind(&c[1]), &c[3]);
            }
            if s.contains("MediaBrowser") {
                self.media_browser.captures_iter(s).for_each(|c| note("Jellyfin token", &c[3]));
            }
        }
        let api = if self.arr_path.is_match(&e.path) {
            Some("API key for Sonarr, Radarr or similar")
        } else if self.jelly_path.is_match(&e.path) {
            Some("Jellyfin token")
        } else {
            None
        };
        if let Some(k) = api {
            self.api_key.captures_iter(&e.path).for_each(|c| note(k, &c[3]));
            // As short as `V` allows. Anything less isn't a key, and would match ordinary text.
            headers(e, "x-api-key").map(str::trim).filter(|v| v.len() >= 8).for_each(|v| note(k, v));
        }
        if found.is_empty() {
            return;
        }
        let q = |k: &str| query(&e.path).find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|x| x.1);
        let get = |k: &str| q(k).or_else(|| header(e, k).map(String::from)).unwrap_or_default();
        let device = get("X-Plex-Device-Name");
        let mut app = get("X-Plex-Product");
        if !app.is_empty() {
            for (sep, v, end) in [(" on ", get("X-Plex-Platform"), ""), (" (", device, ")")] {
                if !v.is_empty() {
                    app += &format!("{sep}{v}{end}");
                }
            }
        }
        cut(&mut app, 160);
        let client = get("X-Plex-Client-Identifier");
        let client = if client.is_empty() { String::new() } else { sha(&client)[..16].to_string() };
        let mut agent: String =
            header(e, "user-agent").unwrap_or("").chars().filter(|c| c.is_ascii_alphabetic() || *c == ' ').collect();
        cut(&mut agent, 80);
        if found.len() > MAX_FOUND {
            self.hide_everything(e, body);
        }
        for (kind, v) in found.into_iter().take(MAX_FOUND) {
            replace_all(e, body, &v, &mask(&v));
            let chars = v.chars().count();
            f.tokens.push(Token {
                kind: kind.into(),
                own: !t.hostile && chars >= REAL_TOKEN,
                masked: true,
                shown: mask(&v),
                len: chars,
                fp: (chars >= 16).then(|| sha(&v)),
                app: app.clone(),
                client: client.clone(),
                agent: agent.clone(),
            });
        }
    }

    /// For requests with more secrets than we track one by one. No real client sends these.
    fn hide_everything(&self, e: &mut Event, body: &mut Vec<u8>) {
        let hide = |s: &mut String| {
            *s = self.service.replace_all(s, "$1$2[hidden]").into_owned();
            *s = self.cloud.replace_all(s, "[hidden]").into_owned();
        };
        hide(&mut e.path);
        e.xff.clear();
        for (k, v) in &mut e.headers {
            if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("user-agent") {
                *v = "[hidden]".into();
            }
            hide(v);
        }
        self.redact(e, body);
    }

    /// Masks values by their name, which catches spellings that a search for the value misses.
    fn mask_named(&self, s: &str) -> String {
        let fix = |c: &Captures, v: String| {
            if !has(TOKEN_KEYS, &decode(&c[2])) || v.is_empty() || v.contains('…') || v == "[hidden]" {
                c[0].to_string()
            } else {
                format!("{}{}", &c[1], mask(&v))
            }
        };
        let s = self.pair.replace_all(s, |c: &Captures| fix(c, decode(&c[3])));
        self.json_pair.replace_all(&s, |c: &Captures| fix(c, c[3].to_string())).into_owned()
    }

    /// For requests that may be yours: keep the shape, drop every value.
    fn redact(&self, e: &mut Event, body: &mut Vec<u8>) {
        let hide = |c: &Captures| format!("{}[hidden]", &c[1]);
        e.path = self.query_value.replace_all(&e.path, hide).into_owned();
        for (k, v) in &mut e.headers {
            let l = k.to_ascii_lowercase();
            if l == "referer" {
                *v = self.query_value.replace_all(v, hide).into_owned();
            } else if ["cookie", "auth", "token", "key", "secret", "session", "credential", "jwt"]
                .iter()
                .any(|w| l.contains(w))
            {
                *v = "[hidden]".into();
            }
        }
        body.clear();
    }

    fn creds(&self, e: &Event, body: &[u8], f: &mut Found) {
        let mut add = |user: &str, secret: &str, place| {
            let c = Cred { user: short(user), secret: short(secret), place };
            if !secret.is_empty() && !secret.contains('…') && !f.creds.contains(&c) && f.creds.len() < MAX_FOUND {
                f.creds.push(c);
            }
        };
        for v in headers(e, "authorization") {
            if let Some(b) = strip_ci(v, "basic ")
                && let Some(s) = b64(b)
                && let Some((u, p)) = s.split_once(':')
            {
                add(u, p, "Basic header");
            }
        }
        let mut pairs = |p: Vec<(String, String)>, place| {
            let pick = |keys: &[&str]| {
                keys.iter().find_map(|k| p.iter().find(|(n, v)| n.eq_ignore_ascii_case(k) && !v.is_empty()))
            };
            if let Some((_, pass)) = pick(PASS_KEYS) {
                add(pick(USER_KEYS).map_or("", |x| x.1.as_str()), pass, place);
            }
        };
        pairs(query(&e.path).collect(), "Query string");
        if body.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(body);
        match text.trim_start().as_bytes().first() {
            Some(b'{' | b'[') => pairs(json(&text), "JSON body"),
            Some(b'<') if text.contains("methodCall") => {
                for c in self.xml_pair.captures_iter(&text).take(MAX_FOUND) {
                    add(c[1].trim(), c[2].trim(), "XML-RPC");
                }
            }
            _ if text.contains("form-data") => {
                pairs(self.multipart.captures_iter(&text).map(|c| (c[1].into(), c[2].into())).collect(), "Multipart form")
            }
            _ => pairs(form(&text), "Form body"),
        }
    }

    fn other_tokens(&self, e: &mut Event, body: &mut Vec<u8>, t: Trust, f: &mut Found) {
        let mut found: Vec<(String, String)> = vec![];
        let mut add = |kind: &str, v: &str| {
            let v = v.trim();
            if v.len() >= 4 && !v.contains('…') && !found.iter().any(|x| x.1 == v) {
                found.push((kind.to_string(), v.to_string()));
            }
        };
        for (k, v) in &e.headers {
            if has(TOKEN_HEADERS, k) {
                add(&format!("{} header", k.to_ascii_lowercase()), v);
            }
            if k.eq_ignore_ascii_case("authorization") {
                match v.trim().split_once(' ') {
                    Some((s, _)) if s.eq_ignore_ascii_case("basic") || s.eq_ignore_ascii_case("digest") => {}
                    Some((_, v)) => add(if v.starts_with("eyJ") { "JWT" } else { "Bearer token" }, v),
                    None => add("authorization header", v),
                }
            }
        }
        let text = String::from_utf8_lossy(body).into_owned();
        let mut pairs: Vec<(String, String)> = query(&e.path).collect();
        pairs.extend(match text.trim_start().as_bytes().first() {
            Some(b'{' | b'[') => json(&text),
            _ => form(&text),
        });
        for (k, v) in &pairs {
            if has(TOKEN_KEYS, k) {
                add(k, v);
            }
        }
        for s in [&e.path, &text] {
            for c in self.cloud.captures_iter(s) {
                let kind = match &c[1] {
                    v if v.starts_with("AKIA") => "AWS access key",
                    v if v.starts_with("eyJ") => "JWT",
                    v if v.starts_with("gh") || v.starts_with("github") => "GitHub token",
                    v if v.starts_with("AIza") => "Google API key",
                    v if v.starts_with("glpat") => "GitLab token",
                    v if v.starts_with("xox") => "Slack token",
                    _ => "API key",
                };
                add(kind, &c[1]);
            }
        }
        if !t.hostile && (found.len() > MAX_FOUND || pairs.len() >= MAX_PAIRS) {
            self.hide_everything(e, body);
        }
        for (kind, v) in found.into_iter().take(MAX_FOUND) {
            let chars = v.chars().count();
            let shown = if t.hostile { v.clone() } else { mask(&v) };
            if !t.hostile {
                replace_all(e, body, &v, &shown);
            }
            f.tokens.push(Token {
                kind: short(&kind),
                own: false,
                masked: !t.hostile,
                shown: { let mut s = shown; cut(&mut s, MAX_VALUE); s },
                len: chars,
                fp: (t.hostile || chars >= 16).then(|| sha(&v)),
                app: String::new(),
                client: String::new(),
                agent: String::new(),
            });
        }
        if !t.hostile {
            e.path = self.mask_named(&e.path);
            if let Ok(s) = std::str::from_utf8(body) {
                *body = self.mask_named(s).into_bytes();
            }
            // Browsers attach cookies by themselves, so an ordinary visitor's may be real.
            for (k, v) in &mut e.headers {
                if k.eq_ignore_ascii_case("cookie") {
                    let kept: Vec<String> = v
                        .split(';')
                        .map(|c| match c.split_once('=') {
                            Some((n, v)) => format!("{}={}", n.trim(), mask(v)),
                            None => mask(c.trim()),
                        })
                        .collect();
                    *v = kept.join("; ");
                }
            }
        }
    }
}

fn short(s: &str) -> String {
    let mut s = s.to_string();
    cut(&mut s, 200);
    s
}

fn header<'a>(e: &'a Event, k: &str) -> Option<&'a str> {
    e.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|x| x.1.as_str())
}

fn headers<'a>(e: &'a Event, k: &str) -> impl Iterator<Item = &'a str> {
    e.headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(k)).map(|x| x.1.as_str())
}

fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len()).filter(|p| p.eq_ignore_ascii_case(prefix))?;
    s.get(prefix.len()..)
}

fn b64(s: &str) -> Option<String> {
    use base64::Engine;
    let v = base64::engine::general_purpose::STANDARD_NO_PAD.decode(s.trim().trim_end_matches('=')).ok()?;
    Some(crate::record::text(&v))
}

fn query(path: &str) -> impl Iterator<Item = (String, String)> {
    let q = path.split_once('?').map_or("", |x| x.1);
    form(q).into_iter()
}

fn form(s: &str) -> Vec<(String, String)> {
    s.split('&').filter_map(|p| p.split_once('=')).take(MAX_PAIRS).map(|(k, v)| (decode(k), decode(v))).collect()
}

/// Every string and number in a JSON document, with its key. serde_json caps the nesting.
fn json(s: &str) -> Vec<(String, String)> {
    fn walk(v: &Value, out: &mut Vec<(String, String)>) {
        if out.len() >= MAX_PAIRS {
            return;
        }
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    match v {
                        Value::String(s) => out.push((k.clone(), s.clone())),
                        Value::Number(n) => out.push((k.clone(), n.to_string())),
                        _ => walk(v, out),
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = vec![];
    if let Ok(v) = serde_json::from_str(s) {
        walk(&v, &mut out);
    }
    out
}

/// Replaces a secret everywhere it occurs, both as written and percent-encoded.
fn replace_all(e: &mut Event, body: &mut Vec<u8>, secret: &str, with: &str) {
    let forms = [
        secret.to_string(),
        percent_encoding::utf8_percent_encode(secret, percent_encoding::NON_ALPHANUMERIC).to_string(),
        form_urlencoded::byte_serialize(secret.as_bytes()).collect(),
    ];
    for s in forms.iter().filter(|s| !s.is_empty()) {
        let fix = |t: &mut String| {
            if t.contains(s.as_str()) {
                *t = t.replace(s.as_str(), with);
            }
        };
        fix(&mut e.path);
        fix(&mut e.xff);
        e.headers.iter_mut().for_each(|(_, v)| fix(v));
        if body.windows(s.len()).any(|w| w == s.as_bytes()) {
            let mut out = Vec::with_capacity(body.len());
            let mut i = 0;
            while i < body.len() {
                if body[i..].starts_with(s.as_bytes()) {
                    out.extend_from_slice(with.as_bytes());
                    i += s.len();
                } else {
                    out.push(body[i]);
                    i += 1;
                }
            }
            *body = out;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Compiling the patterns dominates a debug build, so every case shares one set.
    static SHARED: std::sync::LazyLock<Extractor> = std::sync::LazyLock::new(Extractor::new);
    const PLEX: &str = "AbCdEfGhIjKlMnOpQrSt";

    fn run(path: &str, headers: &[(&str, &str)], body: &str, hostile: bool, private: bool) -> (Event, String, Found) {
        let mut e = Event {
            path: path.into(),
            headers: headers.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
            ..Event::default()
        };
        let mut b = body.as_bytes().to_vec();
        let f = SHARED.run(&mut e, &mut b, Trust { hostile, private });
        (e, String::from_utf8_lossy(&b).into_owned(), f)
    }

    fn everything(e: &Event, b: &str, f: &Found) -> String {
        format!("{e:?} {b} {f:?}")
    }

    #[test]
    fn plex_tokens_never_survive_anywhere() {
        for hostile in [false, true] {
            let nested = format!("/p?url=http%3A%2F%2F127.0.0.1%2Fx%3FX-Plex-Token%3D{PLEX}%26a%3D1&X-Plex-Token={PLEX}");
            let refr = format!("https://app.plex.tv/?X-Plex-Token={PLEX}");
            let (e, b, f) = run(
                &nested,
                &[("X-Plex-Token", PLEX), ("Referer", &refr), ("Cookie", &format!("t={PLEX}"))],
                &format!("{{\"X-Plex-Token\": \"{PLEX}\"}}"),
                hostile,
                false,
            );
            assert!(!everything(&e, &b, &f).contains(PLEX), "{e:?} {b}");
            assert_eq!(f.tokens.len(), 1, "{f:?}");
            assert_eq!(f.tokens[0].shown, "AbCd…QrSt");
            assert_eq!(f.tokens[0].fp, Some(sha(PLEX)));
            assert_eq!(f.tokens[0].own, !hostile);
        }
    }

    #[test]
    fn plex_app_is_described() {
        let p = format!("/media/providers?X-Plex-Product=Plex%20for%20Mac&X-Plex-Platform=macos&X-Plex-Device-Name=Desk&X-Plex-Token={PLEX}");
        assert_eq!(run(&p, &[], "", false, false).2.tokens[0].app, "Plex for Mac on macos (Desk)");
    }

    #[test]
    fn media_server_and_arr_keys_are_masked() {
        let k = "0123456789abcdef0123456789abcdef";
        for (p, h) in [
            (format!("/Items/1?api_key={k}"), vec![]),
            (format!("/api/v3/queue?apikey={k}"), vec![]),
            ("/api/v3/system/status".to_string(), vec![("X-Api-Key", k.to_string())]),
            ("/x".to_string(), vec![("Authorization", format!("MediaBrowser Client=\"a\", Token=\"{k}\""))]),
            ("/x".to_string(), vec![("X-Emby-Token", k.to_string())]),
        ] {
            let h: Vec<_> = h.iter().map(|(a, b)| (*a, b.as_str())).collect();
            let (e, b, f) = run(&p, &h, "", true, false);
            assert!(!everything(&e, &b, &f).contains(k), "{p}: {e:?} {f:?}");
            assert_eq!(f.tokens.len(), 1, "{p}: {f:?}");
        }
    }

    #[test]
    fn private_requests_keep_no_values() {
        let (e, b, f) = run(
            "/identity/connect/token?x=SECRETSECRET&y=SECRETSECRET",
            &[
                ("Authorization", "Bearer SECRETSECRET"),
                ("Cookie", "s=SECRETSECRET"),
                ("X-Api-Key", "SECRETSECRET"),
                ("Referer", "https://a/?k=SECRETSECRET"),
            ],
            "username=me&password=SECRETSECRET",
            true,
            true,
        );
        assert!(!everything(&e, &b, &f).contains("SECRETSECRET"), "{e:?} {b}");
        assert!(e.path.starts_with("/identity/connect/token?x=[hidden]"));
    }

    #[test]
    fn visitors_cookies_and_bearers_are_masked_but_attackers_are_not() {
        let h = [("Cookie", "sid=0123456789abcdefXYZ"), ("Authorization", "Bearer zyxwvutsrqponmlkjih")];
        let (e, b, f) = run("/", &h, "", false, false);
        let all = everything(&e, &b, &f);
        assert!(!all.contains("0123456789abcdefXYZ") && !all.contains("zyxwvutsrqponmlkjih"), "{all}");
        let (e, _, f) = run("/apisix/admin", &h, "", true, false);
        assert!(e.headers[0].1.contains("0123456789abcdefXYZ"));
        assert_eq!(f.tokens[0].shown, "zyxwvutsrqponmlkjih");
    }

    #[test]
    fn credentials_are_found_in_every_format() {
        let c = |p: &str, h: &[(&str, &str)], b: &str| {
            let f = run(p, h, b, true, false).2;
            assert!(!f.creds.is_empty(), "nothing in {p} {b}");
            (f.creds[0].user.clone(), f.creds[0].secret.clone(), f.creds[0].place)
        };
        let want = |place| ("admin".to_string(), "p@ss w".to_string(), place);
        assert_eq!(c("/", &[("authorization", "Basic YWRtaW46cEBzcyB3")], ""), want("Basic header"));
        assert_eq!(c("/l?username=admin&psd=p%40ss+w", &[], ""), want("Query string"));
        assert_eq!(c("/l", &[], "log=admin&pwd=p%40ss+w"), want("Form body"));
        assert_eq!(c("/l", &[], r#"{"a":[{"user":"admin","password":"p@ss w"}]}"#), want("JSON body"));
        let mp = "--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nadmin\r\n--b\r\nContent-Disposition: form-data; name=\"pass\"\r\n\r\np@ss w\r\n--b--";
        assert_eq!(c("/l", &[], mp), want("Multipart form"));
        let xml = "<?xml version=\"1.0\"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>admin</string></value></param><param><value>p@ss w</value></param></params></methodCall>";
        assert_eq!(c("/xmlrpc.php", &[], xml), want("XML-RPC"));
    }

    #[test]
    fn masks() {
        assert_eq!(mask("abc"), "[hidden]");
        assert_eq!(mask("abcdefgh"), "ab…gh");
        assert_eq!(mask(PLEX), "AbCd…QrSt");
        let f = run("/?token=shortone", &[], "", false, false).2;
        assert_eq!(f.tokens[0].fp, None, "a short masked value must not have a guessable hash");
    }

    #[test]
    fn hostile_input_never_panics() {
        for b in ["{", "[[[[", "=&=&=", "name=\"\r\n\r\n", "<methodCall><value>", "é=é…", "\u{0}", "%", "%f", "%zz=%"] {
            for p in ["?", "/?=&%", "/é?password=%ff%fe", "/?token=ééééééééé"] {
                for h in [[("authorization", "é")], [("authorization", "Basic é")], [("cookie", ";=;é=é")]] {
                    for m in [(true, false), (false, false), (false, true)] {
                        run(p, &h, b, m.0, m.1);
                    }
                }
            }
        }
        run("/", &[], &"[".repeat(60_000), true, false);
    }

    #[test]
    fn empty_and_tiny_keys_are_harmless() {
        for v in ["", " ", "a", "abc"] {
            let (e, b, f) = run("/api/v3/queue", &[("X-Api-Key", v), ("Accept", "a/b abc")], "banana abc", true, false);
            assert_eq!((b.as_str(), e.headers[1].1.as_str()), ("banana abc", "a/b abc"), "{v:?}");
            assert!(f.tokens.iter().all(|t| !t.own), "{f:?}");
        }
    }

    #[test]
    fn every_secret_is_hidden_however_many_there_are() {
        let many: Vec<String> = (0..60).map(|i| format!("SECRETvalue{i:04}xyz")).collect();
        let plex: String = many.iter().map(|v| format!("&X-Plex-Token={v}")).collect();
        let (e, b, f) = run(&format!("/p?{}", &plex[1..]), &[], "", false, false);
        assert!(!everything(&e, &b, &f).contains("SECRETvalue"), "{e:?}");
        let other: String = many.iter().map(|v| format!("&token={v}")).collect();
        let (e, b, f) = run(&format!("/p?{}", &other[1..]), &[], "", false, false);
        assert!(!everything(&e, &b, &f).contains("SECRETvalue"), "{e:?}");
        let keys = [("X-Api-Key", "SECRETvalue0001xyz"), ("X-Api-Key", "SECRETvalue0002xyz")];
        let (e, b, f) = run("/api/v3/queue", &keys, "", true, false);
        assert!(!everything(&e, &b, &f).contains("SECRETvalue"), "{e:?}");
        let (e, b, f) = run(&format!("/p?{}=SECRETvalue", "k".repeat(300)), &[], "", true, true);
        assert!(!everything(&e, &b, &f).contains("SECRETvalue"), "{e:?}");
        let filler = "a=b&".repeat(5000);
        let (e, b, f) = run("/p", &[], &format!("{filler}token=SECRETvalue"), false, false);
        assert!(!everything(&e, &b, &f).contains("SECRETvalue"));
    }

    #[test]
    fn unusual_spellings_are_still_masked() {
        for (p, h, b) in [
            ("/p?token=SECRET%2fvalue%2fhere", vec![], ""),
            ("/p?%74oken=SECRET%2fvalue%2fhere", vec![], ""),
            ("/p", vec![], r#"{"a": 1, "token" : "SECRET\/value\u002fhere"}"#),
            ("/p", vec![], "x=1&api_key=SECRET%2fvalue%2fhere"),
            ("/p", vec![("Authorization", "SECRETvaluehere")], ""),
        ] {
            let (e, b, f) = run(p, &h, b, false, false);
            assert!(!everything(&e, &b, &f).contains("SECRET"), "{e:?} {b}");
        }
        let big = "SECRET".repeat(1000);
        let (e, b, f) = run("/p", &[("X-Auth-Token", &big)], "", false, false);
        assert!(!everything(&e, &b, &f).contains(&"SECRET".repeat(2)));
    }
}
