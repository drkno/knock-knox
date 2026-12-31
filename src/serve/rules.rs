//! Names and categorises requests.
//!
//! `rules/http_exploits.json` is knock-knock's attack database, unmodified so it can be refreshed
//! by copying the file. The general heuristics below are ported from the same project (MIT).
//! `rules/local.json` holds our additions, which only apply where knock-knock has no named match.
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const UPSTREAM: &str = include_str!("../../rules/http_exploits.json");
const LOCAL: &str = include_str!("../../rules/local.json");

/// Upstream patterns that use lookahead, which a linear-time engine doesn't support.
/// Each becomes a pattern plus an exclusion. A test fails if upstream adds another.
const REWRITES: &[(&str, &str, &str)] = &[(
    r"^/\.(?!well-known(?:/|$))[^/]+/[^/]+\.(?:json|ya?ml|toml)(?:\b|$)",
    r"^/\.[^/]+/[^/]+\.(?:json|ya?ml|toml)(?:\b|$)",
    r"^/\.well-known(?:/|$)",
)];

#[derive(Deserialize)]
struct RawRule {
    name: String,
    cve: Option<String>,
    purpose: Option<String>,
    #[serde(default = "default_priority")]
    priority: i64,
    method_pattern: Option<String>,
    path_pattern: Option<String>,
    body_pattern: Option<String>,
    ua_pattern: Option<String>,
}

fn default_priority() -> i64 {
    1000
}

pub struct Rule {
    pub name: String,
    pub cve: Option<String>,
    pub purpose: String,
    priority: i64,
    local: bool,
    method: Option<Regex>,
    path: Option<Regex>,
    not_path: Option<Regex>,
    body: Option<Regex>,
    ua: Option<Regex>,
}

pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub ua: &'a str,
    pub body: &'a str,
}

#[derive(Debug, Default, PartialEq)]
pub struct Verdict {
    pub purpose: String,
    /// Indexes into `Rules::rules`. The first decides the name; the rest also matched.
    pub matched: Vec<usize>,
}

pub struct Rules {
    pub rules: Vec<Rule>,
    /// Identifies this rule set, stored with every event.
    pub version: String,
    pub skipped: usize,
    h: Heuristics,
}

fn re(p: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(p).case_insensitive(true).size_limit(4 << 20).build()
}

fn must(p: &str) -> Regex {
    re(p).unwrap_or_else(|e| panic!("built-in pattern: {e}"))
}

impl Rules {
    /// Uses the built-in rules, or files of the same names in `dir` when present.
    pub fn load(dir: Option<&std::path::Path>) -> std::io::Result<Rules> {
        let get = |name: &str, built_in: &str| match dir.map(|d| d.join(name)) {
            Some(p) if p.is_file() => std::fs::read_to_string(p),
            _ => Ok(built_in.to_string()),
        };
        let (a, b) = (get("http_exploits.json", UPSTREAM)?, get("local.json", LOCAL)?);
        Rules::parse(&[&a, &b])
    }

    fn parse(files: &[&str]) -> std::io::Result<Rules> {
        let mut rules = Vec::new();
        let mut skipped = 0;
        let mut hash = Sha256::new();
        for (n, f) in files.iter().enumerate() {
            hash.update(f.as_bytes());
            let raw: Vec<RawRule> = serde_json::from_str(f).map_err(std::io::Error::other)?;
            for r in raw {
                match compile(r) {
                    Ok(Some(r)) => rules.push(Rule { local: n > 0, ..r }),
                    Ok(None) => {}
                    Err(name) => {
                        eprintln!("rules: skipped {name:?}, its pattern isn't supported");
                        skipped += 1;
                    }
                }
            }
        }
        rules.sort_by_key(|r| r.priority); // Stable, so file order breaks ties.
        let version = hash.finalize().iter().take(4).map(|b| format!("{b:02x}")).collect();
        Ok(Rules { rules, version, skipped, h: Heuristics::new() })
    }

    pub fn classify(&self, r: &Request) -> Verdict {
        let h = &self.h;
        if r.method.starts_with(|c: char| c.is_control()) || r.method == "(raw)" {
            return Verdict { purpose: "protocol_probe".into(), matched: vec![] };
        }
        let mut matched: Vec<usize> =
            self.rules.iter().enumerate().filter(|(_, x)| x.matches(r)).map(|(i, _)| i).collect();
        let grp = |i: &usize| group(&self.rules[*i].purpose);
        let local = |i: &usize| self.rules[*i].local;
        if matched.iter().any(|i| !local(i)) {
            // Ours fill gaps. Beside an upstream match, only an extra exploit is worth adding.
            matched.retain(|i| !local(i) || grp(i) == 0);
            if let Some(i) = matched.iter().find(|i| local(i))
                && matched.first().is_some_and(|f| grp(f) > 0)
            {
                return Verdict { purpose: self.rules[*i].purpose.clone(), matched };
            }
        } else if let Some(i) = matched.first() {
            // Take our name, but never a milder purpose than the general heuristics give.
            let (ours, general) = (self.rules[*i].purpose.as_str(), h.purpose(r));
            let worst = if group(general) < group(ours) { general } else { ours };
            return Verdict { purpose: worst.into(), matched };
        }
        let purpose = match matched.first().map(|i| self.rules[*i].purpose.as_str()) {
            // A broad product name must not hide a payload in the same request.
            Some("app_discovery" | "config_exposure" | "resource_discovery" | "api_probe")
                if h.rce_payload.is_match(r.path) || h.rce_body.is_match(r.body) || h.rce_ua.is_match(r.ua) =>
            {
                "rce"
            }
            Some("app_discovery" | "config_exposure" | "resource_discovery" | "api_probe")
                if h.metadata.is_match(r.path) || h.metadata.is_match(r.body) =>
            {
                "credential_theft"
            }
            Some(p) => p,
            None => h.purpose(r),
        };
        Verdict { purpose: purpose.into(), matched }
    }
}

fn compile(r: RawRule) -> Result<Option<Rule>, String> {
    let name = r.name;
    let one = |p: Option<String>| p.map(|p| re(&p)).transpose().map_err(|_| name.clone());
    let (path, not_path) = match REWRITES.iter().find(|x| Some(x.0) == r.path_pattern.as_deref()) {
        Some((_, yes, no)) => (Some(yes.to_string()), Some(no.to_string())),
        None => (r.path_pattern, None),
    };
    let rule = Rule {
        cve: r.cve,
        purpose: r.purpose.unwrap_or_else(|| "unknown".into()),
        priority: r.priority,
        local: false,
        method: one(r.method_pattern)?,
        path: one(path)?,
        not_path: one(not_path)?,
        body: one(r.body_pattern)?,
        ua: one(r.ua_pattern)?,
        name: name.clone(),
    };
    let empty = rule.method.is_none() && rule.path.is_none() && rule.body.is_none() && rule.ua.is_none();
    Ok((!empty).then_some(rule))
}

impl Rule {
    fn matches(&self, r: &Request) -> bool {
        let ok = |p: &Option<Regex>, s: &str| p.as_ref().is_none_or(|p| p.is_match(s));
        ok(&self.method, r.method)
            && ok(&self.path, r.path)
            && ok(&self.ua, r.ua)
            && ok(&self.body, r.body)
            && !self.not_path.as_ref().is_some_and(|p| p.is_match(r.path))
    }
}

struct Heuristics {
    rce_payload: Regex,
    metadata: Regex,
    rce_path: Regex,
    rce_body: Regex,
    rce_ua: Regex,
    cred_path: Regex,
    cred_body: Regex,
    loginish: Regex,
    device: Regex,
    config: Regex,
    vendor: Regex,
    hidden: Regex,
    traversal: Regex,
    proxy: Regex,
    redirect: Regex,
    ssrf: Regex,
    recon_ua: Regex,
    mining: Regex,
    mass_ua: Regex,
    app: Regex,
    file: Regex,
}

impl Heuristics {
    fn new() -> Heuristics {
        Heuristics {
            rce_payload: must(r"(?:[?&;]|^/)(?:cmd|exec|command|shell|run|system|passthru|popen|eval)\s*=|\$\{jndi:|\$\{\$\{|%24%7b%24%7b|%24%7bjndi"),
            metadata: must(r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200"),
            rce_path: must(r"\$\{jndi:|\$\{\$\{|%24%7b%24%7b|%24%7bjndi|/cgi-bin/(?:admin|login|luci|test|bash|sh|cmd|exec|run)|(?:[?&;]|^/)(?:cmd|exec|command|shell|run|system|passthru|popen|eval)\s*=|/shell\b|/cgi-bin/(?:vendor_ipcam_cgi|web_shell_cmd)\.cgi"),
            rce_body: must(r"\$\{jndi:|\$\{\$\{|%24%7b%24%7b|eval\s*\(|base64_decode\s*\(|system\s*\(|passthru\s*\(|shell_exec\s*\(|popen\s*\(|\|\s*(?:sh|bash|cmd\.exe)|[;&|]\s*(?:curl|wget)\s|`[^`]{1,120}`"),
            rce_ua: must(r"\$\{jndi:|;?\s*(?:wget|curl|bash|sh)\s+http"),
            cred_path: must(r"/\.git/(?:credentials|COMMIT_EDITMSG|packed-refs)|/wp-admin/|/administrator(?:/|$)|/admin(?:istration)?/(?:login|index|auth|signin)|/(?:login|signin|auth|account/login|user/login|session/new)(?:[?/]|$)|/+api/v1/users/login|/+(?:phpMyAdmin|pma|myadmin|mysql|dbadmin|sqlmanager)(?:/|$)|/RDWeb/"),
            cred_body: must(r"(?:^|&)(?:user(?:name)?|log(?:in)?|email|pass(?:word|wd)?|pwd)\s*="),
            loginish: must(r"/(?:login|signin|auth|session|account|user|wp-|admin)"),
            device: must(r"/goform/|/cgi-bin/luci(?:/|$)|/cgi-bin/(?:login|admin|diagnostic|ping|traceroute)\.cgi|/setup\.cgi|/apply\.cgi|/boaform/|/GponForm/|/api/auth/login|/Streaming/Channels/|/stssys\.htm|/rpSys\.htm|/cgi-bin/supervisor/CloudSetup\.cgi|/cgi-bin/qcmap_web_cgi"),
            config: must(r"(?:^|/)\.env(?:[-_a-zA-Z0-9.]*|$)|(?:^|/)%2eenv(?:%2e[-_a-zA-Z0-9]*|$)|(?:^|/)[a-z][a-z0-9_-]*\.env(?:\b|$)|(?:^|/)\.git/(?:HEAD|config|FETCH_HEAD|index|credentials)|/wp-config\.php|/(?:config|configuration|settings|web|local|appsettings|secrets|credentials|application|database)\.(?:php|inc|bak|old|yml|yaml|json|toml|env|xml)(?:\b|$)|/\.htaccess|/\.htpasswd|/\.gitlab-ci\.yml|/phpinfo[s]?(?:\.php\d?)?(?:\.txt|\.bak|\.old|/|$)|[?&]phpinfo=|/web\.config|/(?:dump|backup|db|database)\.(?:sql|gz|zip|tar)|/(?:credentials|secrets|keys|token|auth|access)(?:\.json|\.yml|\.env|[-_]keys|$)|/aws(?:credentials|config)|/server-status|/metrics(?:/|$)"),
            vendor: must(r"/vendor/([^/]+)/"),
            hidden: must(r"/((?:\.[^/]+/)+)(?:memory\.json|sftp\.json)(?:\b|$)"),
            traversal: must(r"\.\.[/\\]|\.\.(?:%2f|%5c)|(?:\.%(?:25)?2e|%(?:25)?2e\.|%2e%2e)(?:/|\\|%(?:25)?2f|%(?:25)?5c)|/etc/(?:passwd|shadow|hosts)|/proc/self/"),
            proxy: must(r"^https?://"),
            redirect: must(r"[?&](?:url|redir|goto|u|next|r|go)=https?://"),
            ssrf: must(r"169\.254\.169\.254|localhost|127\.0\.0\.1|0\.0\.0\.0|::1|metadata\.google\.internal"),
            recon_ua: must(r"\+https?://\S+/methodology"),
            mining: must(r#""method"\s*:\s*"login"|"params"\s*:\s*\{.*"login"\s*:\s*"|"method"\s*:\s*"(?:getwork|eth_getWork|eth_submitWork|submitwork|mining\.(?:subscribe|authorize|submit))"#),
            mass_ua: must(r"zgrab|masscan|Go-http-client|python-requests|libwww-perl|curl/|wget/|Nuclei|Nikto|sqlmap|nmap|dirbuster|gobuster|wfuzz|hydra"),
            app: must(r"\.(?:php|asp|aspx|jsp|jspx|cgi|do|action)(?:[?#]|$)|/_profiler/|^/(?:env|info|version|test|app|v1|sdk|admin|config|debug|api|wsman|CFIDE|webfig|WebInterface|geoip|download)(?:/|$)|/[^/]+/info(?:/|$)"),
            file: must(r"/[^/?#]+\.[A-Za-z0-9]{1,8}(?:[?#]|$)|/[^/?#]{2,}(?:[?#]|$)"),
        }
    }

    fn purpose(&self, r: &Request) -> &'static str {
        let (m, p, ua, b) = (r.method, r.path, r.ua, r.body);
        let both = |x: &Regex| x.is_match(p) || x.is_match(b);
        let get = m == "GET" || m == "HEAD";
        let vendor = || self.vendor.captures_iter(p).any(|c| !c[1].to_ascii_lowercase().starts_with("phpunit"));
        let hidden = || self.hidden.captures_iter(p).any(|c| !c[1].to_ascii_lowercase().starts_with(".well-known/"));
        if matches!(m, "T3" | "SSTP_DUPLEX_POST" | "FOX") {
            "protocol_probe"
        } else if m.contains("|'|'|") || b.contains("|'|'|") {
            "malware_comm"
        } else if self.mining.is_match(b) || ua.to_ascii_uppercase().contains("XMRIG") {
            "crypto_mining"
        } else if self.rce_path.is_match(p) || self.rce_body.is_match(b) || self.rce_ua.is_match(ua) {
            "rce"
        } else if self.cred_path.is_match(p)
            || (matches!(m, "POST" | "PUT") && self.cred_body.is_match(b) && self.loginish.is_match(p))
        {
            "credential_theft"
        } else if self.device.is_match(p) {
            "device_infiltration"
        } else if self.config.is_match(p) || vendor() || hidden() {
            "config_exposure"
        } else if both(&self.traversal) {
            "path_traversal"
        } else if m == "CONNECT" || self.proxy.is_match(p) || both(&self.ssrf) {
            "proxy_abuse"
        } else if self.redirect.is_match(p) {
            "open_redirect"
        } else if self.recon_ua.is_match(ua)
            || matches!(p, "/robots.txt" | "/security.txt" | "/.well-known/security.txt" | "/sitemap.xml" | "/humans.txt")
        {
            "research_scanner"
        } else if get && matches!(p, "/" | "") {
            "basic_probe"
        } else if get && self.app.is_match(p) {
            "app_discovery"
        } else if get && self.file.is_match(p) {
            "resource_discovery"
        } else if ua.is_empty() || self.mass_ua.is_match(ua) {
            "mass_scanner"
        } else {
            "unknown"
        }
    }
}

/// The seven groups the dashboard colours by, in fixed order.
pub const GROUPS: [&str; 7] =
    ["Exploits", "Secret files", "Login attempts", "Devices", "Proxy abuse", "Scanning", "Unclassified"];

pub fn group(purpose: &str) -> u8 {
    match purpose {
        "rce" | "path_traversal" | "injection" | "malware_comm" | "crypto_mining" => 0,
        "config_exposure" => 1,
        "credential_theft" => 2,
        "device_infiltration" => 3,
        "proxy_abuse" | "open_redirect" => 4,
        "app_discovery" | "api_probe" | "research_scanner" | "mass_scanner" | "protocol_probe" | "basic_probe" => 5,
        _ => 6,
    }
}

/// Clearly an attack, rather than looking around.
pub fn hostile(group: u8) -> bool {
    group <= 4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Golden {
        method: String,
        path: String,
        ua: String,
        body: String,
        expected_purpose: String,
        expected_name: Option<String>,
    }

    #[test]
    fn agrees_with_upstream_on_its_own_test_cases() {
        let rules = Rules::parse(&[UPSTREAM]).unwrap();
        assert_eq!(rules.skipped, 0, "an upstream pattern needs an entry in REWRITES");
        let cases: Vec<Golden> =
            serde_json::from_str(include_str!("../../tests/data/http_classifier_golden.json")).unwrap();
        let mut bad = vec![];
        for c in &cases {
            let v = rules.classify(&Request { method: &c.method, path: &c.path, ua: &c.ua, body: &c.body });
            let name = v.matched.first().map(|i| rules.rules[*i].name.clone());
            if name != c.expected_name || v.purpose != c.expected_purpose {
                bad.push(format!("{} {} -> {name:?}/{} want {:?}/{}", c.method, c.path, v.purpose, c.expected_name, c.expected_purpose));
            }
        }
        assert!(cases.len() > 300);
        assert!(bad.is_empty(), "{} of {} differ:\n{}", bad.len(), cases.len(), bad.join("\n"));
    }

    #[test]
    fn local_rules_name_what_upstream_does_not() {
        let r = Rules::load(None).unwrap();
        assert_eq!(r.skipped, 0);
        for (m, p, b, name) in [
            ("GET", "/backend/.env", "", "Environment file"),
            ("GET", "/.boto", "", "Cloud credentials"),
            ("GET", "/api/fs/read?path=/proc/self/environ", "", "Reads system files"),
            ("GET", "/.git-credentials", "", "Source control files"),
            ("POST", "/api/session/reset_password", "{}", "Metabase password reset injection"),
            ("GET", "/s?q=%3Cscript%3Ealert(1)", "", "Script injection test"),
            ("GET", "/i?id=1+UNION+ALL+SELECT+1,2", "", "SQL injection"),
            ("GET", "/zz9.php", "", "Planted PHP shell hunting"),
            ("POST", "/m", r#"{"method": "tools/call"}"#, "MCP tool call to run commands"),
        ] {
            let v = r.classify(&Request { method: m, path: p, ua: "x", body: b });
            let names: Vec<_> = v.matched.iter().map(|i| r.rules[*i].name.as_str()).collect();
            assert!(names.contains(&name), "{p}: {names:?}");
        }
        let v = r.classify(&Request { method: "GET", path: "/x.php?cmd=id", ua: "x", body: "" });
        assert_eq!(v.purpose, "rce");
    }
}
