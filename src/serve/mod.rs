//! Stores what `collect` passes on, and serves the dashboard.
mod extract;
mod geo;
mod query;
mod rules;
mod store;
mod view;
mod web;

use crate::net::{Addr, Listener, env_or};
use crate::record;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};

pub const DEFAULT_UI: &str = "unix:/run/hp-ui/ui.sock";
const DEFAULT_OWN: &str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,::1/128,fc00::/7,fe80::/10";

pub fn run() -> io::Result<()> {
    let events = Addr::from_env("EVENTS_SOCKET", crate::collect::DEFAULT_EVENTS)?;
    let ui = Addr::from_env("UI_LISTEN", DEFAULT_UI)?;
    let data = PathBuf::from(env_or("DATA_DIR", "/data"));
    let db = data.join("honeypot.db");
    let max_gb: f64 = env_or("MAX_DB_GB", "20").parse().unwrap_or(0.0);
    if !(max_gb >= 0.1 && max_gb.is_finite()) {
        return Err(io::Error::other("MAX_DB_GB must be a number, 0.1 or more"));
    }
    let list = |k: &str, d: &str| -> Vec<String> {
        env_or(k, d).split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    };
    let mut own = vec![];
    for n in list("OWN_NETWORKS", DEFAULT_OWN).iter().chain(&list("OWN_EXTRA", "")) {
        own.push(store::Net::parse(n).ok_or_else(|| io::Error::other(format!("bad network {n:?}")))?);
    }
    let rules_dir = PathBuf::from(env_or("RULES_DIR", "/rules"));
    let rules = Arc::new(rules::Rules::load(Some(&rules_dir))?);
    // A mounted folder wins over the databases built into the image.
    let geo = Arc::new(geo::Geo::open(&[Path::new(&env_or("GEOIP_DIR", "/geoip")), Path::new("/usr/share/geoip")]));
    if geo.about().len() < 2 {
        eprintln!("serve: no GeoIP databases found, so places and networks will be unknown");
    }

    let sql = |e: rusqlite::Error| io::Error::other(format!("{}: {e}", db.display()));
    let writer_db = store::open_writer(&db).map_err(sql)?;
    let pool = Arc::new(store::Pool::open(&db).map_err(sql)?);
    let (live, _) = broadcast::channel(256);
    let (tx, rx) = mpsc::channel(4096);
    let writer = store::Writer {
        db: writer_db,
        rules: rules.clone(),
        geo: geo.clone(),
        own,
        monitor_agents: list("MONITOR_AGENTS", "Uptime-Kuma"),
        max_bytes: (max_gb * f64::from(1 << 30)) as i64,
        live: live.clone(),
        x: extract::Extractor::new(),
    };
    let writing = std::thread::Builder::new().name("store".into()).spawn(move || writer.run(rx))?;

    let app = web::router(web::App {
        pool,
        live,
        tx: tx.downgrade(),
        rules,
        geo,
        hosts: list("UI_HOSTS", ""),
        cache: Arc::default(),
    });
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let result = rt.block_on(async move {
        let events = Listener::bind(&events, 0o660).await?;
        let ui = Listener::bind(&ui, 0o666).await?;
        println!("serve: ready");
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            r = async { axum::serve(ui, app).await } => r,
            () = ingest(events, tx.clone()) => Ok(()),
            // Without storage there is nothing to serve, so stop, and let Docker start again.
            () = tx.closed() => Err(io::Error::other("the storage thread stopped")),
            _ = term.recv() => Ok(()),
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    });
    drop(rt); // Ends every task holding the queue, so the writer finishes what it has and stops.
    let _ = writing.join();
    result
}

async fn ingest(listener: Listener, tx: mpsc::Sender<store::Msg>) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            // A bad frame ends the connection; `collect` reconnects.
            while let Ok(Some(f)) = record::read(&mut s).await {
                if tx.send(store::Msg::Frame(f)).await.is_err() {
                    return;
                }
            }
        });
    }
}
