//! One binary, two roles that share nothing but a socket:
//! `collect` answers attackers, `serve` stores what they sent and shows it to you.
mod collect;
mod net;
mod record;
mod serve;

use std::process::ExitCode;

fn main() -> ExitCode {
    let role = std::env::args().nth(1).unwrap_or_default();
    let result = match role.as_str() {
        "collect" => collect::run(),
        "serve" => serve::run(),
        "healthcheck" => net::healthcheck(),
        _ => {
            eprintln!("usage: knock-knox <collect|serve|healthcheck>");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{role}: {e}");
            ExitCode::FAILURE
        }
    }
}
