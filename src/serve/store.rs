//! The only code that writes to the database, on one thread.
use super::extract::{Extractor, Trust};
use super::geo::{Geo, Place};
use super::rules::{self, Request, Rules};
use crate::record::{Event, Frame, MAX_BODY, MAX_HEADER_BYTES, MAX_HEADERS, MAX_PATH, cut, now_ms};
use base64::Engine;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};

pub const HOUR: i64 = 3_600_000;
pub const DAY: i64 = 24 * HOUR;
pub const DIM_PATH: i64 = 1;
pub const DIM_HOST: i64 = 2;

const BATCH: usize = 500;
/// Values seen fewer times than this are forgotten once none of their requests remain.
const RARE: i64 = 5;
/// Your tokens are always kept, but anyone can invent one, so only this many rare ones are.
const KEEP_TOKENS: i64 = 1000;
/// Kinds of sender remembered for each token. Two are enough to show it was copied.
const MAX_AGENTS: i64 = 200;

pub enum Msg {
    Frame(Frame),
    Rotated { token: i64, at: Option<i64>, done: tokio::sync::oneshot::Sender<bool> },
}

/// A new request, for the live view.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Live {
    pub id: i64,
    pub ts: i64,
    pub ip: String,
    pub cc: String,
    pub method: String,
    pub path: String,
    pub grp: u8,
    pub what: String,
    pub own: bool,
}

pub struct Writer {
    pub db: Connection,
    pub rules: Arc<Rules>,
    pub geo: Arc<Geo>,
    pub own: Vec<Net>,
    pub monitor_agents: Vec<String>,
    pub max_bytes: i64,
    pub live: broadcast::Sender<Live>,
    pub x: Extractor,
}

/// An address range in CIDR form.
#[derive(Clone, Debug)]
pub struct Net(u128, u8);

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let (a, bits) = s.trim().split_once('/').map_or((s.trim(), None), |(a, b)| (a, Some(b)));
        let ip: std::net::IpAddr = a.parse().ok()?;
        let (max, extra) = if ip.is_ipv4() { (32, 96) } else { (128, 0) };
        let bits: u8 = bits.map_or(Some(max), |b| b.parse().ok()).filter(|b| *b <= max)?;
        Some(Net(as_bits(ip), bits + extra))
    }
    pub fn contains(&self, ip: &str) -> bool {
        let Ok(ip) = ip.parse() else { return false };
        self.1 == 0 || (as_bits(ip) ^ self.0) >> (128 - self.1) == 0
    }
}

fn as_bits(ip: std::net::IpAddr) -> u128 {
    match ip {
        std::net::IpAddr::V4(a) => a.to_ipv6_mapped().to_bits(),
        std::net::IpAddr::V6(a) => a.to_bits(),
    }
}

pub fn open_writer(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "synchronous", "NORMAL")?;
    db.pragma_update(None, "cache_size", -32_000)?;
    db.pragma_update(None, "journal_size_limit", 64 << 20)?;
    db.pragma_update(None, "temp_store", "MEMORY")?; // The container has nowhere else to write.
    db.set_prepared_statement_cache_capacity(64);
    db.execute_batch(include_str!("schema.sql"))?;
    Ok(db)
}

pub fn open_reader(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "query_only", true)?;
    db.pragma_update(None, "cache_size", -16_000)?;
    db.pragma_update(None, "temp_store", "MEMORY")?;
    db.set_prepared_statement_cache_capacity(64);
    Ok(db)
}

impl Writer {
    /// Applies messages in batches until every sender is gone.
    pub fn run(mut self, mut rx: mpsc::Receiver<Msg>) {
        if let Err(e) = self.refresh_sources() {
            eprintln!("store: could not update known addresses: {e}");
        }
        while let Some(first) = rx.blocking_recv() {
            let mut batch = vec![first];
            while batch.len() < BATCH
                && let Ok(m) = rx.try_recv()
            {
                batch.push(m);
            }
            self.save(batch);
            // Every batch, because a flood of large bodies fills a disk quickly.
            if used_bytes(&self.db).is_ok_and(|n| n > self.max_bytes)
                && let Err(e) = prune(&mut self.db, self.max_bytes / 100 * 95)
            {
                eprintln!("store: pruning failed: {e}");
            }
        }
    }

    /// Saves a batch. If something in it can't be saved, saves the rest one at a time, so a request
    /// that trips a bug costs only itself.
    fn save(&mut self, batch: Vec<Msg>) {
        let mut done = self.attempt(&batch);
        if done.is_err() && batch.len() > 1 {
            let (mut all, mut lost, mut last) = (vec![], 0, String::new());
            for m in batch.chunks(1) {
                match self.attempt(m) {
                    Ok(d) => all.extend(d),
                    Err(e) => {
                        all.push(Done::No);
                        lost += 1;
                        last = e;
                    }
                }
            }
            if lost > 0 {
                eprintln!("store: {lost} of {} records were not saved: {last}", batch.len());
            }
            done = Ok(all);
        }
        let done = done.unwrap_or_else(|e| {
            eprintln!("store: a record was not saved: {e}");
            vec![Done::No]
        });
        for (m, d) in batch.into_iter().zip(done) {
            match (m, d) {
                (Msg::Rotated { done, .. }, d) => drop(done.send(matches!(d, Done::Yes))),
                (_, Done::Event(l)) => drop(self.live.send(*l)),
                _ => {}
            }
        }
    }

    /// Saves everything or nothing. A panic rolls back too.
    fn attempt(&mut self, batch: &[Msg]) -> Result<Vec<Done>, String> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.apply(batch))) {
            Ok(r) => r.map_err(|e| e.to_string()),
            Err(_) => Err("a bug, reported above".into()),
        }
    }

    /// Looks every address up again, in case the settings or GeoIP databases changed.
    fn refresh_sources(&mut self) -> rusqlite::Result<()> {
        let tx = self.db.transaction()?;
        {
            let mut all = tx.prepare("SELECT id,ip,cc,city,asn,org,own FROM source")?;
            let mut set = tx.prepare("UPDATE source SET cc=?2,city=?3,asn=?4,org=?5,own=?6 WHERE id=?1")?;
            let mut rows = all.query([])?;
            let mut changes = vec![];
            while let Some(r) = rows.next()? {
                let (id, ip): (i64, String) = (r.get(0)?, r.get(1)?);
                let old: Known = (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
                let own = self.own.iter().any(|n| n.contains(&ip));
                let new = merge(&old, self.geo.find(&ip), self.geo.loaded());
                if new != old || own != r.get::<_, bool>(6)? {
                    changes.push((id, new, own));
                }
            }
            for (id, g, own) in changes {
                set.execute(params![id, g.0, g.1, g.2, g.3, own])?;
            }
        }
        tx.commit()
    }

    fn apply(&mut self, batch: &[Msg]) -> rusqlite::Result<Vec<Done>> {
        let mut out = Vec::with_capacity(batch.len());
        let ctx = Ctx {
            rules: &self.rules,
            geo: &self.geo,
            own: &self.own,
            monitor_agents: &self.monitor_agents,
            x: &self.x,
        };
        let tx = self.db.transaction()?;
        for m in batch {
            let mut done = Done::Yes;
            match m {
                Msg::Frame(Frame::Event(e)) => done = Done::Event(Box::new(ctx.event(&tx, e.as_ref().clone())?)),
                Msg::Frame(Frame::Suppressed { ts, ip, n }) => {
                    let ts = (*ts).min(now_ms());
                    let src = ctx.source(&tx, &clean_ip(ip), ts)?;
                    let n = (*n).min(10_000_000) as i64;
                    bump(&tx, "INSERT INTO suppressed VALUES(?1,?2,?3) ON CONFLICT DO UPDATE SET n=n+?3", params![ts / HOUR, src, n])?;
                }
                Msg::Frame(Frame::Stats { ts, received, dropped, malformed }) => {
                    let c = |n: &u64| (*n).min(1 << 40) as i64;
                    bump(
                        &tx,
                        "INSERT INTO health VALUES(?1,?2,?3,?4) ON CONFLICT DO UPDATE SET received=received+?2, dropped=dropped+?3, malformed=malformed+?4",
                        params![(*ts).min(now_ms()) / HOUR, c(received), c(dropped), c(malformed)],
                    )?;
                }
                Msg::Rotated { token, at, .. } => {
                    if tx.execute("UPDATE token SET rotated=?2 WHERE id=?1 AND own=1", params![token, at])? != 1 {
                        done = Done::No;
                    }
                }
            }
            out.push(done);
        }
        tx.commit()?;
        Ok(out)
    }
}

/// Country, city, network number and network name.
type Known = (String, String, i64, String);

/// Takes the new answer only from databases that are loaded.
fn merge(old: &Known, new: Place, (places, networks): (bool, bool)) -> Known {
    let (cc, city) = if places { (new.cc, new.city) } else { (old.0.clone(), old.1.clone()) };
    let (asn, org) = if networks { (new.asn, new.org) } else { (old.2, old.3.clone()) };
    (cc, city, asn, org)
}

/// What became of one message.
enum Done {
    Yes,
    No,
    Event(Box<Live>),
}

struct Ctx<'a> {
    rules: &'a Rules,
    geo: &'a Geo,
    own: &'a [Net],
    monitor_agents: &'a [String],
    x: &'a Extractor,
}

fn bump(tx: &Transaction, sql: &str, p: impl rusqlite::Params) -> rusqlite::Result<usize> {
    tx.prepare_cached(sql)?.execute(p)
}

fn clean_ip(s: &str) -> String {
    s.parse::<std::net::IpAddr>().map_or_else(|_| "0.0.0.0".into(), |a| a.to_canonical().to_string())
}

fn hash(b: &[u8]) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(&Sha256::digest(b)[..16]);
    out
}

/// Returns the row for a repeated value, adding it the first time. `table` is never user input.
fn intern(tx: &Transaction, table: &'static str, val: &dyn rusqlite::ToSql, bytes: &[u8]) -> rusqlite::Result<i64> {
    let h = hash(bytes);
    let found = tx
        .prepare_cached(&format!("SELECT id FROM {table} WHERE hash=?1"))?
        .query_row([&h[..]], |r| r.get(0))
        .optional()?;
    if let Some(id) = found {
        return Ok(id);
    }
    tx.prepare_cached(&format!("INSERT INTO {table}(hash,val) VALUES(?1,?2)"))?.execute(params![&h[..], val])?;
    Ok(tx.last_insert_rowid())
}

/// Folds spelling variants of a path together.
pub fn normalise(path: &str) -> String {
    let p = path.split(['?', '#']).next().unwrap_or("");
    let mut s = p.to_string();
    for _ in 0..2 {
        s = percent_encoding::percent_decode_str(&s).decode_utf8_lossy().into_owned();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        if !(c == '/' && out.ends_with('/')) {
            out.push(c);
        }
    }
    cut(&mut out, 512);
    if out.is_empty() { "/".into() } else { out }
}

impl Ctx<'_> {
    fn source(&self, tx: &Transaction, ip: &str, ts: i64) -> rusqlite::Result<i64> {
        let found = tx.prepare_cached("SELECT id FROM source WHERE ip=?1")?.query_row([ip], |r| r.get(0)).optional()?;
        if let Some(id) = found {
            return Ok(id);
        }
        let g = self.geo.find(ip);
        let own = self.own.iter().any(|n| n.contains(ip));
        tx.prepare_cached("INSERT INTO source(ip,cc,city,asn,org,own,first,last) VALUES(?1,?2,?3,?4,?5,?6,?7,?7)")?
            .execute(params![ip, g.cc, g.city, g.asn, g.org, own, ts])?;
        Ok(tx.last_insert_rowid())
    }

    fn event(&self, tx: &Transaction, mut e: Event) -> rusqlite::Result<Live> {
        // `collect` faces attackers, so check its limits again rather than trusting them.
        e.ts = e.ts.clamp(0, now_ms());
        e.ip = clean_ip(&e.ip);
        cut(&mut e.path, MAX_PATH);
        for (s, n) in [
            (&mut e.method, 64),
            (&mut e.scheme, 8),
            (&mut e.proto, 16),
            (&mut e.sni, 255),
            (&mut e.tls, 2048),
            (&mut e.xff, 512),
        ] {
            cut(s, n);
        }
        e.headers.truncate(MAX_HEADERS);
        let mut room = MAX_HEADER_BYTES;
        for (k, v) in &mut e.headers {
            cut(k, room.min(256));
            room -= k.len();
            cut(v, room);
            room -= v.len();
        }
        #[cfg(test)]
        assert!(e.method != "PANIC", "a test of surviving bugs");
        let mut body = base64::engine::general_purpose::STANDARD.decode(&e.body).unwrap_or_default();
        e.body = String::new();
        body.truncate(MAX_BODY);

        let ua = header(&e, "user-agent");
        let text = String::from_utf8_lossy(&body).into_owned();
        let v = self.rules.classify(&Request { method: &e.method, path: &e.path, ua: &ua, body: &text });
        let (mut purpose, mut matched) = (v.purpose, v.matched);
        let mut grp = rules::group(&purpose);
        let own_net = self.own.iter().any(|n| n.contains(&e.ip));
        let monitor = !rules::hostile(grp) && self.monitor_agents.iter().any(|a| ua.starts_with(a.as_str()));
        // Players put local URLs in their requests, which can look like proxy abuse. Nothing worse
        // is ever excused, or a token in the address would hide an attack.
        let own_app = grp >= 4 && self.x.is_own_app(&e);
        if own_app {
            (purpose, grp) = ("own_app".into(), 5);
            matched.clear();
        }
        // On your own sites, anything may simply be you, away from home. What the rules matched is
        // recorded either way.
        let private = own_net || e.private;
        let found = self.x.run(&mut e, &mut body, Trust { hostile: rules::hostile(grp), private });
        let own = own_net || monitor || own_app;

        let host = header(&e, "host").to_ascii_lowercase();
        let ua = header(&e, "user-agent");
        let headers = serde_json::to_string(&e.headers).unwrap_or_default();
        let norm = normalise(&e.path);
        let src = self.source(tx, &e.ip, e.ts)?;
        let host_id = intern(tx, "host", &host, host.as_bytes())?;
        let path_id = intern(tx, "path", &e.path, e.path.as_bytes())?;
        let norm_id = intern(tx, "norm", &norm, norm.as_bytes())?;
        let ua_id = intern(tx, "ua", &ua, ua.as_bytes())?;
        let tls_id = intern(tx, "tls", &e.tls, e.tls.as_bytes())?;
        let headers_id = intern(tx, "headers", &headers, headers.as_bytes())?;
        let body_id = if body.is_empty() { None } else { Some(intern(tx, "body", &body, &body)?) };
        tx.prepare_cached(
            "INSERT INTO event(ts,src,method,scheme,port,proto,sni,xff,host,path,norm,ua,tls,headers,body,body_len,purpose,grp,own,private,flags,rules)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
        )?
        .execute(params![
            e.ts, src, e.method, e.scheme, e.port, e.proto, e.sni, e.xff, host_id, path_id, norm_id, ua_id, tls_id,
            headers_id, body_id, e.body_len.min(1 << 40) as i64, purpose, grp, own, private, e.flags, self.rules.version
        ])?;
        let id = tx.last_insert_rowid();
        let (hour, day) = (e.ts / HOUR, super::view::day_of(e.ts));

        bump(tx, "UPDATE source SET n=n+1, bad=bad+?3, first=min(first,?2), last=max(last,?2) WHERE id=?1", params![src, e.ts, rules::hostile(grp)])?;
        bump(tx, "INSERT INTO src_hour VALUES(?1,?2,?3,?4,1) ON CONFLICT DO UPDATE SET n=n+1", params![hour, src, own, grp])?;
        for (dim, r) in [(DIM_PATH, norm_id), (DIM_HOST, host_id)] {
            bump(tx, "INSERT INTO dim_day VALUES(?1,?2,?3,?4,1) ON CONFLICT DO UPDATE SET n=n+1", params![day, dim, own, r])?;
        }
        if !own {
            let new = bump(tx, "INSERT OR IGNORE INTO norm_src VALUES(?1,?2)", params![norm_id, src])?;
            bump(
                tx,
                "UPDATE norm SET first=CASE WHEN first=0 THEN ?2 ELSE min(first,?2) END, last=max(last,?2), n=n+1, srcs=srcs+?3, named=max(named,?4) WHERE id=?1",
                params![norm_id, e.ts, new as i64, !matched.is_empty()],
            )?;
        }

        let mut what = String::new();
        let mut names: Vec<&str> = vec![];
        for i in matched {
            let r = &self.rules.rules[i];
            if names.contains(&r.name.as_str()) {
                continue;
            }
            names.push(&r.name);
            if what.is_empty() {
                what = r.name.clone();
            }
            let rule: i64 = tx
                .prepare_cached(
                    "INSERT INTO rule(name,cve,purpose,grp,first,last,n) VALUES(?1,?2,?3,?4,?5,?5,?6)
                     ON CONFLICT(name) DO UPDATE SET cve=?2, purpose=?3, grp=?4, n=n+?6, first=min(first,?5), last=max(last,?5) RETURNING id",
                )?
                .query_row(params![r.name, r.cve, r.purpose, rules::group(&r.purpose), e.ts, !own], |r| r.get(0))?;
            bump(tx, "INSERT OR IGNORE INTO event_rule VALUES(?1,?2)", params![rule, id])?;
            if !own {
                bump(tx, "INSERT INTO rule_hour VALUES(?1,?2,?3,1) ON CONFLICT DO UPDATE SET n=n+1", params![hour, rule, src])?;
            }
        }

        for c in found.creds {
            let cid: i64 = tx
                .prepare_cached(
                    "INSERT INTO cred(user,secret,place,first,last,n) VALUES(?1,?2,?3,?4,?4,1)
                     ON CONFLICT(user,secret,place) DO UPDATE SET n=n+1, first=min(first,?4), last=max(last,?4) RETURNING id",
                )?
                .query_row(params![c.user, c.secret, c.place, e.ts], |r| r.get(0))?;
            bump(tx, "INSERT OR IGNORE INTO cred_event VALUES(?1,?2,?3)", params![cid, id, src])?;
        }
        for t in found.tokens {
            let key = t.fp.clone().unwrap_or_else(|| format!("{}|{}|{}", t.kind, t.shown, t.len));
            // Once a token is known to be yours, a later attack carrying it doesn't change that.
            let tid: i64 = tx
                .prepare_cached(
                    "INSERT INTO token(key,fp,kind,own,masked,shown,len,app,first,last,n) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,1)
                     ON CONFLICT(key) DO UPDATE SET n=n+1, own=max(own,?4), first=min(first,?9), last=max(last,?9),
                       app=CASE WHEN app='' THEN ?8 ELSE app END RETURNING id",
                )?
                .query_row(params![key, t.fp, t.kind, t.own, t.masked, t.shown, t.len as i64, t.app, e.ts], |r| r.get(0))?;
            bump(tx, "INSERT OR IGNORE INTO token_event VALUES(?1,?2,?3)", params![tid, id, src])?;
            bump(tx, "INSERT INTO token_day VALUES(?1,?2,1) ON CONFLICT DO UPDATE SET n=n+1", params![tid, day])?;
            if !t.client.is_empty() {
                bump(
                    tx,
                    "INSERT INTO token_agent SELECT ?1,?2,?3,?4,?5,?5,1
                       WHERE (SELECT count(*) FROM token_agent WHERE token=?1)<?6 OR EXISTS(SELECT 1 FROM token_agent WHERE token=?1 AND client=?2 AND agent=?3)
                     ON CONFLICT DO UPDATE SET n=n+1, first=min(first,?5), last=max(last,?5)",
                    params![tid, t.client, t.agent, src, e.ts, MAX_AGENTS],
                )?;
            }
        }
        let cc = tx.prepare_cached("SELECT cc FROM source WHERE id=?1")?.query_row([src], |r| r.get(0))?;
        let mut path = e.path;
        cut(&mut path, 300);
        if what.is_empty() {
            what = super::view::purpose_label(&purpose).into();
        }
        Ok(Live { id, ts: e.ts, ip: e.ip, cc, method: e.method, path, grp, what, own })
    }
}

fn header(e: &Event, k: &str) -> String {
    e.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map_or(String::new(), |x| x.1.clone())
}

pub fn used_bytes(db: &Connection) -> rusqlite::Result<i64> {
    let p = |k: &str| db.pragma_query_value(None, k, |r| r.get::<_, i64>(0));
    Ok((p("page_count")? - p("freelist_count")?) * p("page_size")?)
}

/// Drops the oldest requests until the database fits, along with values nothing else refers to.
/// Totals, passwords and tokens outlive their requests, unless they were seen only a few times:
/// otherwise a stream of random ones would fill the space and push out every real request.
pub fn prune(db: &mut Connection, max: i64) -> rusqlite::Result<i64> {
    db.execute_batch("CREATE TEMP TABLE IF NOT EXISTS gone(kind TEXT, id INTEGER, PRIMARY KEY(kind,id)) WITHOUT ROWID")?;
    let mut gone = 0;
    while used_bytes(db)? > max {
        let tx = db.transaction()?;
        // IDs are in arrival order, which is close enough to time order.
        let ends: (Option<i64>, Option<i64>) = tx.query_row("SELECT (SELECT min(id) FROM event),(SELECT max(id) FROM event)", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let (Some(first), Some(newest)) = ends else { break };
        let last = first + ((newest - first) / 20).clamp(0, 50_000);

        // Only what these requests referred to can become unused, so check nothing else.
        tx.execute("DELETE FROM gone", [])?;
        for t in ["path", "headers", "body", "tls", "ua", "host", "norm", "src"] {
            tx.execute(&format!("INSERT OR IGNORE INTO gone SELECT '{t}',{t} FROM event WHERE id<=?1 AND {t} IS NOT NULL"), [last])?;
        }
        for t in ["cred", "token"] {
            tx.execute(&format!("INSERT OR IGNORE INTO gone SELECT '{t}',{t} FROM {t}_event WHERE event<=?1"), [last])?;
        }
        let keep = |kind: &str, sql: &str, p: &[&dyn rusqlite::ToSql]| tx.execute(&format!("DELETE FROM gone WHERE kind='{kind}' AND ({sql})"), p);
        let drop_ = |table: &str, col: &str, kind: &str, more: &str| tx.execute(&format!("DELETE FROM {table} WHERE {col} IN (SELECT id FROM gone WHERE kind='{kind}'){more}"), []);
        let mine = format!(" OR (x.own AND (x.rotated IS NOT NULL OR x.id<=coalesce((SELECT id FROM token WHERE own ORDER BY id LIMIT 1 OFFSET {}),x.id)))", KEEP_TOKENS - 1);
        for (t, mine) in [("cred", ""), ("token", mine.as_str())] {
            keep(t, &format!("EXISTS(SELECT 1 FROM {t}_event e WHERE e.{t}=gone.id AND e.event>?1) OR EXISTS(SELECT 1 FROM {t} x WHERE x.id=gone.id AND (x.n>=?2{mine}))"), &[&last, &RARE])?;
        }
        keep("src", "EXISTS(SELECT 1 FROM source s WHERE s.id=gone.id AND (s.own OR s.n>=?2)) OR EXISTS(SELECT 1 FROM event e WHERE e.src=gone.id AND e.id>?1)
               OR EXISTS(SELECT 1 FROM token_agent a WHERE a.src=gone.id AND a.token NOT IN (SELECT id FROM gone WHERE kind='token'))", &[&last, &RARE])?;
        tx.execute(
            "DELETE FROM norm_src WHERE (norm,src) IN (SELECT norm,src FROM event WHERE id<=?1 AND src IN (SELECT id FROM gone WHERE kind='src'))",
            [last],
        )?;
        tx.execute(
            "DELETE FROM rule_hour WHERE (hour,rule,src) IN (SELECT e.ts/?2,x.rule,e.src FROM event e JOIN event_rule x ON x.event=e.id
               WHERE e.id<=?1 AND e.src IN (SELECT id FROM gone WHERE kind='src'))",
            [last, HOUR],
        )?;

        for t in ["event_rule", "cred_event", "token_event"] {
            tx.execute(&format!("DELETE FROM {t} WHERE event<=?1"), [last])?;
        }
        gone += tx.execute("DELETE FROM event WHERE id<=?1", [last])? as i64;

        for t in ["path", "headers", "body", "tls", "ua"] {
            keep(t, &format!("EXISTS(SELECT 1 FROM event e WHERE e.{t}=gone.id)"), &[])?;
            drop_(t, "id", t, "")?;
        }
        let rare = [&RARE as &dyn rusqlite::ToSql];
        for (t, dim) in [("norm", DIM_PATH), ("host", DIM_HOST)] {
            keep(t, &format!("EXISTS(SELECT 1 FROM event e WHERE e.{t}=gone.id) OR (SELECT coalesce(sum(n),0) FROM dim_day WHERE dim={dim} AND ref=gone.id)>=?1"), &rare)?;
            drop_("dim_day", "ref", t, &format!(" AND dim={dim}"))?;
            drop_(t, "id", t, "")?;
        }
        drop_("norm_src", "norm", "norm", "")?;
        for t in ["cred", "token"] {
            drop_(t, "id", t, "")?;
        }
        drop_("token_day", "token", "token", "")?;
        drop_("token_agent", "token", "token", "")?;
        drop_("src_hour", "src", "src", "")?;
        drop_("source", "id", "src", "")?;
        tx.commit()?;
    }
    Ok(gone)
}

/// A few read-only connections, so a slow page can't block collection.
pub struct Pool {
    path: PathBuf,
    free: std::sync::Mutex<Vec<Connection>>,
    slots: tokio::sync::Semaphore,
}

const READERS: usize = 4;
const QUERY_LIMIT: Duration = Duration::from_secs(15);

impl Pool {
    pub fn open(path: &Path) -> rusqlite::Result<Pool> {
        let free = (0..READERS).map(|_| open_reader(path)).collect::<Result<Vec<_>, _>>()?;
        Ok(Pool { path: path.to_path_buf(), free: std::sync::Mutex::new(free), slots: tokio::sync::Semaphore::new(READERS) })
    }

    pub async fn run<T, F>(self: &Arc<Self>, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let _slot = self.slots.acquire().await.map_err(|e| e.to_string())?;
        let me = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut free = me.free.lock().unwrap_or_else(|e| e.into_inner());
            let spare = free.pop();
            drop(free);
            let mut c = spare.map_or_else(|| open_reader(&me.path), Ok).map_err(|e| e.to_string())?;
            let end = Instant::now() + QUERY_LIMIT;
            let _ = c.progress_handler(10_000, Some(move || Instant::now() > end));
            let out = f(&c).map_err(|e| e.to_string());
            me.free.lock().unwrap_or_else(|e| e.into_inner()).push(c);
            out
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writer() -> Writer {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        Writer {
            db,
            rules: Arc::new(Rules::load(None).unwrap()),
            geo: Arc::default(),
            own: vec![Net::parse("192.168.0.0/16").unwrap()],
            monitor_agents: vec!["Uptime-Kuma".into()],
            max_bytes: i64::MAX,
            live: broadcast::channel(4).0,
            x: Extractor::new(),
        }
    }
    fn event(ip: &str, path: &str) -> Event {
        Event { ts: now_ms(), ip: ip.into(), method: "GET".into(), path: path.into(), ..Event::default() }
    }
    fn save(w: &mut Writer, e: Vec<Event>) -> Vec<Live> {
        let batch: Vec<Msg> = e.into_iter().map(|e| Msg::Frame(Frame::Event(Box::new(e)))).collect();
        let done = w.apply(&batch).unwrap();
        done.into_iter().filter_map(|d| if let Done::Event(l) = d { Some(*l) } else { None }).collect()
    }
    fn n(w: &Writer, sql: &str) -> i64 {
        w.db.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn networks() {
        let c = |n: &str, ip: &str| Net::parse(n).unwrap().contains(ip);
        assert!(c("192.168.0.0/16", "192.168.9.9") && !c("192.168.0.0/16", "192.169.0.1"));
        assert!(c("1.2.3.4", "1.2.3.4") && !c("1.2.3.4", "1.2.3.5") && c("0.0.0.0/0", "8.8.8.8") && !c("0.0.0.0/0", "2001:db8::1"));
        assert!(c("fc00::/7", "fd00::1") && !c("fc00::/7", "10.0.0.1"));
        assert!(Net::parse("1.2.3.4/33").is_none() && Net::parse("x").is_none());
    }

    #[test]
    fn normalising_merges_variants() {
        for p in ["/.env", "//.env", "/.ENV?x=1", "/%2eenv", "/%252eenv"] {
            assert_eq!(normalise(p), "/.env");
        }
        assert_eq!(normalise(""), "/");
    }

    #[test]
    fn own_traffic_is_separate_and_its_secrets_are_not_kept() {
        let mut w = writer();
        let mut kuma = event("9.9.9.9", "/admin/");
        kuma.headers = vec![("User-Agent".into(), "Uptime-Kuma/2.0".into())];
        let mut fake = event("9.9.9.8", "/.env");
        fake.headers = kuma.headers.clone();
        let mut site = event("9.9.9.7", "/identity/accounts/login?password=hunter2hunter2");
        site.private = true;
        let live = save(&mut w, vec![event("192.168.1.5", "/?password=hunter2hunter2"), kuma, fake, site, event("8.8.8.8", "/login?user=a&password=guess")]);
        assert_eq!(live.iter().map(|l| l.own).collect::<Vec<_>>(), [true, true, false, false, false], "an attack never counts as yours");
        assert_eq!(n(&w, "SELECT count(*) FROM path WHERE val LIKE '%hunter2%'"), 0);
        assert_eq!(n(&w, "SELECT count(*) FROM cred"), 1);
    }

    #[test]
    fn copied_tokens_are_noticed() {
        let mut w = writer();
        let mut a = event("9.9.9.9", "/media/providers?X-Plex-Client-Identifier=abc&X-Plex-Token=AbCdEfGhIjKlMnOpQrSt");
        a.headers = vec![("User-Agent".into(), "Plex; 1.115; macOS 15".into())];
        let mut newer = a.clone();
        newer.headers[0].1 = "Plex; 1.116; macOS 16".into();
        save(&mut w, vec![a.clone(), newer]);
        assert_eq!(n(&w, "SELECT count(*) FROM token_agent"), 1, "an update is not a copy");
        a.headers[0].1 = "Mozilla/5.0 (Windows NT 10.0)".into();
        save(&mut w, vec![a]);
        assert_eq!(n(&w, "SELECT count(*) FROM token_agent"), 2);
        assert_eq!(n(&w, "SELECT count(*) FROM token WHERE own=1 AND n=3"), 1);
    }

    #[test]
    fn pruning_drops_the_oldest_and_keeps_totals() {
        let mut w = writer();
        for i in 0..20 {
            save(&mut w, (0..200).map(|j| {
                let mut e = event("8.8.8.8", &format!("/p{i}/{j}?{}", "x".repeat(300)));
                e.ts -= 1_000_000 - i * 1000;
                e
            }).collect());
        }
        let (size, total) = (used_bytes(&w.db).unwrap(), n(&w, "SELECT sum(n) FROM src_hour"));
        let newest = n(&w, "SELECT max(id) FROM event");
        assert!(prune(&mut w.db, size / 2).unwrap() > 0);
        assert!(used_bytes(&w.db).unwrap() <= size / 2);
        assert_eq!(n(&w, "SELECT max(id) FROM event"), newest);
        assert_eq!(n(&w, "SELECT sum(n) FROM src_hour"), total);
        assert_eq!(n(&w, "SELECT count(*) FROM path p WHERE NOT EXISTS(SELECT 1 FROM event WHERE path=p.id)"), 0);
        prune(&mut w.db, 1).unwrap(); // Impossible to reach: it must stop, not loop.
        assert_eq!(n(&w, "SELECT count(*) FROM event"), 0);
    }

    #[test]
    fn a_lying_collector_is_contained() {
        let mut w = writer();
        let mut e = event("<script>", &"a".repeat(100_000));
        e.ts = i64::MAX;
        e.body = "!!not base64".into();
        e.body_len = u64::MAX;
        e.headers = vec![("h".repeat(9999), "v".repeat(99_999)); 500];
        save(&mut w, vec![e]);
        assert_eq!(n(&w, "SELECT count(*) FROM source WHERE ip='0.0.0.0'"), 1);
        assert_eq!(n(&w, "SELECT max(length(val)) FROM path"), MAX_PATH as i64);
        assert!(n(&w, "SELECT ts FROM event") <= now_ms());
    }

    #[test]
    fn a_token_in_the_address_does_not_hide_an_attack() {
        let mut w = writer();
        for p in ["/wp-login.php", "/xmlrpc.php", "/cgi-bin/luci", "/boaform/admin/formLogin"] {
            let live = save(&mut w, vec![
                event("9.9.9.9", &format!("{p}?a=12345678")),
                event("9.9.9.9", &format!("{p}?X-Plex-Token=12345678")),
                event("9.9.9.9", &format!("{p}?X-Plex-Token=1234567890abcdefghij")),
            ]);
            assert!(live.iter().all(|l| !l.own && l.grp == live[0].grp && l.what == live[0].what), "{p}: {live:?}");
        }
        let live = save(&mut w, vec![event("9.9.9.9", "/photo/:/transcode?url=http://127.0.0.1:32400/x&X-Plex-Token=AbCdEfGhIjKlMnOpQrSt")]);
        assert!(live[0].own, "{live:?}");
    }

    #[test]
    fn your_own_sites_never_store_live_sessions() {
        for p in ["/config.json", "/settings.json", "/metrics", "/login?next=https://a.b/", "/x?u=http://localhost/", "/boaform/x", "/?cmd=id"] {
            let mut w = writer();
            let mut e = event("9.9.9.9", p);
            e.private = true;
            e.headers = vec![("Cookie".into(), "sid=SECRETSECRETSECRET".into()), ("Authorization".into(), "Bearer SECRETSECRETSECRET".into())];
            save(&mut w, vec![e]);
            for sql in ["SELECT count(*) FROM headers WHERE val LIKE '%SECRETSECRET%'", "SELECT count(*) FROM token WHERE shown LIKE '%SECRETSECRET%'"] {
                assert_eq!(n(&w, sql), 0, "{p}");
            }
        }
    }

    #[test]
    fn a_named_path_stays_named() {
        let mut w = writer();
        save(&mut w, vec![event("9.9.9.9", "/zz?id=1+UNION+ALL+SELECT+1"), event("9.9.9.9", "/zz")]);
        assert_eq!(n(&w, "SELECT named FROM norm WHERE val='/zz'"), 1);
    }

    #[test]
    fn excluding_a_body_keeps_requests_without_one() {
        let mut w = writer();
        let mut e = event("9.9.9.9", "/a");
        e.body = base64::engine::general_purpose::STANDARD.encode("wget x");
        save(&mut w, vec![e, event("9.9.9.9", "/b")]);
        let f = super::super::query::parse("-body:wget");
        let c: i64 = w.db.query_row(&format!("SELECT count(*) FROM event e WHERE {}", f.sql), rusqlite::params_from_iter(f.args), |r| r.get(0)).unwrap();
        assert_eq!(c, 1);
    }

    #[test]
    fn a_request_that_trips_a_bug_costs_only_itself() {
        let mut w = writer();
        let mut bad = event("9.9.9.9", "/bad");
        bad.method = "PANIC".into();
        let batch = [event("9.9.9.9", "/a"), bad.clone(), event("9.9.9.9", "/b")];
        w.save(batch.into_iter().map(|e| Msg::Frame(Frame::Event(Box::new(e)))).collect());
        w.save(vec![Msg::Frame(Frame::Event(Box::new(bad)))]);
        save(&mut w, vec![event("9.9.9.9", "/c")]);
        assert_eq!(n(&w, "SELECT count(*) FROM event"), 3);
        assert_eq!(n(&w, "SELECT n FROM source"), 3, "the failed attempt was rolled back");
    }

    #[test]
    fn junk_cannot_push_out_every_request() {
        let mut w = writer();
        let mut x = 0;
        let mut junk = |w: &mut Writer, count: usize| {
            save(w, (0..count).map(|_| {
                x += 1;
                let mut e = event(&format!("2001:db8::{x:x}"), &format!("/login?token=tokenvalue{x:08}&user=u&password=p{x}"));
                e.headers = vec![("Host".into(), format!("h{x}")), ("User-Agent".into(), format!("ua{x}"))];
                e
            }).collect());
        };
        let known: Vec<_> = (0..10).map(|_| event("8.8.8.8", "/known?user=a&password=common")).collect();
        save(&mut w, known);
        junk(&mut w, 2000);
        let limit = used_bytes(&w.db).unwrap();
        for _ in 0..8 {
            junk(&mut w, 1000);
            prune(&mut w.db, limit).unwrap();
        }
        assert!(n(&w, "SELECT count(*) FROM event") > 1000, "{} left", n(&w, "SELECT count(*) FROM event"));
        assert_eq!(n(&w, "SELECT n FROM norm WHERE val='/known'"), 10, "what was seen often is kept");
        assert_eq!(n(&w, "SELECT count(*) FROM cred WHERE secret='common'"), 1);
        for (t, c) in [("path", "path"), ("ua", "ua"), ("host", "host"), ("headers", "headers"), ("source", "src")] {
            let gone = n(&w, &format!("SELECT count(*) FROM event e WHERE NOT EXISTS(SELECT 1 FROM {t} t WHERE t.id=e.{c})"));
            assert_eq!(gone, 0, "{t} was removed while in use");
        }
    }

    #[test]
    fn settings_changes_reach_known_addresses() {
        let mut w = writer();
        save(&mut w, vec![event("9.9.9.9", "/")]);
        w.own.push(Net::parse("9.9.9.9").unwrap());
        w.refresh_sources().unwrap();
        assert_eq!(n(&w, "SELECT own FROM source"), 1);
    }

    #[test]
    fn pruning_keeps_who_sent_your_token() {
        let mut w = writer();
        save(&mut w, vec![event("9.9.9.9", "/media/providers?X-Plex-Client-Identifier=abc&X-Plex-Token=AbCdEfGhIjKlMnOpQrSt"), event("7.7.7.7", "/once")]);
        for _ in 0..3 {
            save(&mut w, (0..200).map(|i| event("8.8.8.8", &format!("/x{i}?{}", "y".repeat(300)))).collect());
        }
        prune(&mut w.db, 1).unwrap();
        assert_eq!(n(&w, "SELECT count(*) FROM token_agent a JOIN source s ON s.id=a.src WHERE s.ip='9.9.9.9'"), 1);
        let last = n(&w, "SELECT max(id) FROM source");
        w.db.execute("DELETE FROM source WHERE id=?1", [last]).unwrap();
        save(&mut w, vec![event("6.6.6.6", "/")]);
        assert!(n(&w, "SELECT id FROM source WHERE ip='6.6.6.6'") > last, "an address must not inherit another's history");
    }

    #[test]
    fn fake_tokens_cannot_fill_the_disk() {
        let mut w = writer();
        let url = |c: usize, t: usize| format!("/media/providers?X-Plex-Client-Identifier=c{c}&X-Plex-Token=AbCdEfGhIjKlMnOp{t:06}");
        save(&mut w, vec![event("9.9.9.9", &url(0, 0))]);
        for b in 0..4 {
            save(&mut w, (1..1001).map(|i| event("8.8.8.8", &url(1, b * 1000 + i))).collect());
        }
        save(&mut w, (0..1000).map(|i| event("8.8.8.8", &url(i, 0))).collect());
        prune(&mut w.db, 1).unwrap();
        assert!(n(&w, "SELECT count(*) FROM token") <= 1001);
        assert!(n(&w, "SELECT count(*) FROM token_agent WHERE token=1") <= 200);
        assert_eq!(n(&w, "SELECT n FROM token WHERE id=1"), 1001, "the first ones seen are kept");
    }

    #[test]
    fn a_missing_geoip_file_does_not_erase_what_was_known() {
        let old = ("NZ".to_string(), "Auckland".to_string(), 64500, "Example".to_string());
        let new = || super::super::geo::Place { cc: "AU".into(), city: "Sydney".into(), asn: 64501, org: "Other".into() };
        assert_eq!(merge(&old, new(), (true, false)), ("AU".into(), "Sydney".into(), 64500, "Example".into()));
        assert_eq!(merge(&old, new(), (false, true)), ("NZ".into(), "Auckland".into(), 64501, "Other".into()));
        assert_eq!(merge(&old, new(), (false, false)), old);
    }
}
