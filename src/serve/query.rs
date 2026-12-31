//! The search language: `path:.env country:US -org:google body:"wget"`.
//! Values are always bound as parameters; only fixed SQL fragments are ever joined together.
use super::view::parse_day;
use super::{rules, view};
use crate::record::{F_DOUBTFUL, F_IMPORTED};
use rusqlite::types::Value;

#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub sql: String,
    pub args: Vec<Value>,
    pub error: String,
    /// The search says whether to include your own traffic, so don't add the default.
    pub own_set: bool,
}

/// Splits on spaces, keeping quoted parts together.
fn words(q: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted) = (vec![], String::new(), false);
    for c in q.chars().take(2000) {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out.truncate(20);
    out
}

fn like(v: &str) -> Value {
    Value::Text(format!("%{}%", escape(v)))
}
fn escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

const CATS: [&str; 7] = ["exploits", "secrets", "logins", "devices", "proxy", "scanning", "unclassified"];
pub fn cat_slug(g: u8) -> &'static str {
    CATS[usize::from(g.min(6))]
}

pub fn parse(q: &str) -> Filter {
    let mut f = Filter { sql: "1".into(), ..Filter::default() };
    for w in words(q) {
        let (not, w) = match w.strip_prefix('-') {
            Some(r) if !r.is_empty() => (true, r.to_string()),
            _ => (false, w),
        };
        let (key, raw) = match w.split_once(':') {
            Some((k, v)) if !k.starts_with('"') => (k.to_ascii_lowercase(), v.to_string()),
            _ => (String::new(), w.clone()),
        };
        // Quotes mean the whole value, so "" finds requests where the field was missing. Inside
        // them, "" stands for one quote.
        let exact = raw.starts_with('"') && raw.ends_with('"') && raw.len() > 1;
        let v = if exact { raw[1..raw.len() - 1].replace("\"\"", "\"") } else { raw.replace('"', "") };
        let text = |table: &str| match exact {
            true => (format!("e.{table} IN (SELECT id FROM {table} WHERE val=?)"), Value::Text(v.clone())),
            _ => (format!("e.{table} IN (SELECT id FROM {table} WHERE val LIKE ? ESCAPE '\\')"), like(&v)),
        };
        let src = |c: &str| format!("e.src IN (SELECT id FROM source WHERE {c})");
        let (sql, arg) = match key.as_str() {
            "ip" if v.ends_with('*') => {
                (src("ip LIKE ? ESCAPE '\\'"), Value::Text(format!("{}%", escape(v.trim_end_matches('*')))))
            }
            "ip" => (src("ip=?"), Value::Text(v)),
            "asn" => match v.trim_start_matches(['A', 'S', 'a', 's']).parse() {
                Ok(n) => (src("asn=?"), Value::Integer(n)),
                Err(_) => return bad(f, "asn: needs a number, such as asn:8075"),
            },
            "org" if exact => (src("org=?"), Value::Text(v)),
            "org" => (src("org LIKE ? ESCAPE '\\'"), like(&v)),
            "country" | "cc" => (src("cc=?"), Value::Text(v.to_ascii_uppercase())),
            "host" => text("host"),
            "path" => text("path"),
            "ua" => text("ua"),
            "header" => ("e.headers IN (SELECT id FROM headers WHERE val LIKE ? ESCAPE '\\')".into(), like(&v)),
            "norm" => ("e.norm IN (SELECT id FROM norm WHERE val=?)".into(), Value::Text(v)),
            "method" => ("e.method=?".into(), Value::Text(v.to_ascii_uppercase())),
            "body" => ("(e.body IS NOT NULL AND e.body IN (SELECT id FROM body WHERE instr(val, ?)>0))".into(), Value::Blob(v.into_bytes())),
            "rule" if exact => {
                ("e.id IN (SELECT event FROM event_rule WHERE rule IN (SELECT id FROM rule WHERE name=?))".into(), Value::Text(v))
            }
            "rule" => (
                "e.id IN (SELECT event FROM event_rule WHERE rule IN (SELECT id FROM rule WHERE name LIKE ? ESCAPE '\\'))".into(),
                like(&v),
            ),
            "cve" => (
                "e.id IN (SELECT event FROM event_rule WHERE rule IN (SELECT id FROM rule WHERE cve LIKE ? ESCAPE '\\'))".into(),
                like(&v),
            ),
            "cat" => match CATS.iter().position(|c| *c == v.to_ascii_lowercase()) {
                Some(g) => ("e.grp=?".into(), Value::Integer(g as i64)),
                None => return bad(f, &format!("cat: is one of {}", CATS.join(", "))),
            },
            "purpose" => ("e.purpose=?".into(), Value::Text(v.to_ascii_lowercase())),
            "own" => {
                f.own_set = true;
                ("e.own=?".into(), Value::Integer(yes(&v).into()))
            }
            "imported" | "forgeable" => {
                let bit = if key == "imported" { F_IMPORTED } else { F_DOUBTFUL };
                let is = if yes(&v) { "<>" } else { "=" };
                (format!("(e.flags&?){is}0"), Value::Integer(bit.into()))
            }
            "token" => match v.parse() {
                Ok(n) => ("e.id IN (SELECT event FROM token_event WHERE token=?)".into(), Value::Integer(n)),
                Err(_) => return bad(f, "token: needs a number"),
            },
            "on" => match parse_day(&v) {
                Some(d) => {
                    f.sql += if not { " AND NOT (e.ts>=? AND e.ts<?)" } else { " AND (e.ts>=? AND e.ts<?)" };
                    f.args.push(Value::Integer(view::day_start(d)));
                    f.args.push(Value::Integer(view::day_start(d + 1)));
                    continue;
                }
                None => return bad(f, "on: needs a date, such as on:2026-12-31"),
            },
            // Not a filter we know, so treat the whole word as text to look for in the path.
            _ => {
                let v = w.replace('"', "");
                ("e.path IN (SELECT id FROM path WHERE val LIKE ? ESCAPE '\\')".into(), like(&v))
            }
        };
        f.sql += if not { " AND NOT " } else { " AND " };
        f.sql += &sql;
        f.args.push(arg);
    }
    f
}

fn yes(v: &str) -> bool {
    !matches!(v.to_ascii_lowercase().as_str(), "no" | "0" | "false")
}

fn bad(mut f: Filter, why: &str) -> Filter {
    f.error = why.into();
    f.sql = "0".into();
    f.args.clear();
    f
}

/// Choices for "Group by": key, label, SQL expression, and the search filter each value links to.
pub const GROUPS: &[(&str, &str, &str, &str)] = &[
    ("", "List requests", "", ""),
    ("path", "Group by path", "(SELECT val FROM norm WHERE id=e.norm)", "norm"),
    ("ip", "Group by address", "(SELECT ip FROM source WHERE id=e.src)", "ip"),
    ("org", "Group by network", "(SELECT org FROM source WHERE id=e.src)", "org"),
    ("country", "Group by country", "(SELECT cc FROM source WHERE id=e.src)", "country"),
    ("host", "Group by hostname", "(SELECT val FROM host WHERE id=e.host)", "host"),
    ("ua", "Group by user agent", "(SELECT val FROM ua WHERE id=e.ua)", "ua"),
    ("method", "Group by method", "e.method", "method"),
    ("purpose", "Group by purpose", "e.purpose", "purpose"),
];

pub fn describe(by: &str, v: &str) -> String {
    match by {
        "purpose" => view::purpose_label(v).to_string(),
        _ if v.is_empty() => "(none)".into(),
        "country" => view::country(v).into(),
        "ip" if v == "0.0.0.0" => "Unknown address".into(),
        _ => v.to_string(),
    }
}

pub fn group_name(g: u8) -> &'static str {
    rules::GROUPS[usize::from(g.min(6))]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_run_and_never_inject() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        for q in [
            "",
            ".env",
            "path:.env country:us -org:\"Google Cloud\" body:\"wget x\"",
            "ip:1.2.* asn:AS8075 cve:2021 cat:exploits method:post own:yes on:2026-12-31 -on:2026-12-30",
            "path:' OR 1=1 --",
            "x:y http://a.b/c",
            "\"unclosed",
            "- -- -: : :x ua:\"\" org:\"\" rule:\"a\" header:x token:1 norm:/ purpose:rce",
            "path:%_\\ é",
            "imported:yes -forgeable:yes forgeable:no",
        ] {
            let f = parse(q);
            assert_eq!(f.error, "", "{q}");
            assert_eq!(f.sql.matches('?').count(), f.args.len(), "{q}: {}", f.sql);
            assert!(!f.sql.contains("OR 1=1"));
            let n: i64 = db
                .prepare(&format!("SELECT count(*) FROM event e WHERE {}", f.sql))
                .unwrap()
                .query_row(rusqlite::params_from_iter(f.args), |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0);
        }
        for q in ["asn:x", "cat:nope", "on:yesterday", "token:x"] {
            assert_ne!(parse(q).error, "", "{q}");
        }
    }

    #[test]
    fn imported_requests_can_be_told_apart() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        for flags in [0, F_IMPORTED | 4, F_IMPORTED | F_DOUBTFUL] {
            db.execute(
                "INSERT INTO event(ts,src,method,scheme,port,proto,sni,xff,host,path,norm,ua,tls,headers,body_len,purpose,grp,own,private,flags,rules)
                 VALUES(1,1,'','',0,'','','',1,1,1,1,1,1,0,'',6,0,0,?1,'')",
                [flags],
            )
            .unwrap();
        }
        for (q, n) in [("imported:yes", 2), ("imported:no", 1), ("-imported:yes", 1), ("forgeable:yes", 1), ("forgeable:no", 2), ("imported:yes forgeable:no", 1)] {
            let f = parse(q);
            let found: i64 = db.prepare(&format!("SELECT count(*) FROM event e WHERE {}", f.sql)).unwrap().query_row(rusqlite::params_from_iter(f.args), |r| r.get(0)).unwrap();
            assert_eq!(found, n, "{q}");
        }
    }

    #[test]
    fn links_find_exactly_their_value() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let vals = ["", "a.b", "xa.b", "a.b:80", "say \"hi\" x", "\"", "\"\"", "a\tb", "-x", "é 100%_\\"];
        for (i, v) in vals.iter().enumerate() {
            db.execute("INSERT INTO ua VALUES(?1,?1,?2)", rusqlite::params![i as i64, v]).unwrap();
        }
        for (i, v) in vals.iter().enumerate() {
            let f = parse(&format!("method:get {} path:x", view::term("ua", v)));
            let id: Vec<i64> = db
                .prepare("SELECT id FROM ua WHERE val=?")
                .unwrap()
                .query_map([&f.args[1]], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!((id, f.args.len()), (vec![i as i64], 3), "{v:?}: {f:?}");
        }
        for (q, n) in [("own:no", 0), ("own:0", 0), ("own:false", 0), ("own:yes", 1)] {
            assert_eq!(parse(q).args, [Value::Integer(n)]);
        }
    }
}
