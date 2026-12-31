//! Offline address lookups. Works with DB-IP Lite and MaxMind GeoLite2 files alike.
use maxminddb::{Reader, geoip2};
use std::net::IpAddr;
use std::path::Path;

#[derive(Default, Clone, Debug)]
pub struct Place {
    /// ISO code, or ZZ when unknown.
    pub cc: String,
    pub city: String,
    pub asn: i64,
    pub org: String,
}

#[derive(Default)]
pub struct Geo {
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

impl Geo {
    /// Takes the first file found for each kind; missing files only mean unknown places.
    pub fn open(dirs: &[&Path]) -> Geo {
        let find = |names: &[&str]| {
            dirs.iter().flat_map(|d| names.iter().map(move |n| d.join(n))).filter(|p| p.is_file()).find_map(|p| {
                Reader::open_readfile(&p).map_err(|e| eprintln!("geoip: ignoring {}: {e}", p.display())).ok()
            })
        };
        Geo { city: find(&["GeoLite2-City.mmdb", "city.mmdb"]), asn: find(&["GeoLite2-ASN.mmdb", "asn.mmdb"]) }
    }

    /// Which kinds are loaded: places, then networks.
    pub fn loaded(&self) -> (bool, bool) {
        (self.city.is_some(), self.asn.is_some())
    }

    /// Name and build time (seconds) of each loaded database.
    pub fn about(&self) -> Vec<(String, i64)> {
        [&self.city, &self.asn]
            .into_iter()
            .flatten()
            .map(|r| (r.metadata().database_type.clone(), r.metadata().build_epoch as i64))
            .collect()
    }

    pub fn find(&self, ip: &str) -> Place {
        let mut p = Place { cc: "ZZ".into(), ..Place::default() };
        let Ok(ip) = ip.parse::<IpAddr>() else { return p };
        if let Some(r) = &self.city
            && let Ok(l) = r.lookup(ip)
            && let Ok(Some(c)) = l.decode::<geoip2::City>()
        {
            if let Some(cc) = c.country.iso_code.filter(|c| c.len() == 2) {
                p.cc = cc.into();
            }
            p.city = c.city.names.english.unwrap_or("").into();
        }
        if let Some(r) = &self.asn
            && let Ok(l) = r.lookup(ip)
            && let Ok(Some(a)) = l.decode::<geoip2::Asn>()
        {
            p.asn = a.autonomous_system_number.unwrap_or(0).into();
            p.org = a.autonomous_system_organization.unwrap_or("").into();
        }
        p
    }
}
