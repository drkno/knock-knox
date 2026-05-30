use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use tokio::fs::File;
use tokio::io::AsyncWriteExt;
use maxminddb::Reader;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoInfo {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub isp: String,
    pub latitude: f64,
    pub longitude: f64,
}

pub struct GeoIpService {
    country_reader: Option<Arc<Reader<Vec<u8>>>>,
    asn_reader: Option<Arc<Reader<Vec<u8>>>>,
}

impl GeoIpService {
    pub async fn init() -> Self {
        let country_path = "dbip-country.mmdb";
        let asn_path = "dbip-asn.mmdb";

        // Download databases if they are missing
        if !Path::new(country_path).exists() {
            println!("[GeoIP] Downloading dbip-country.mmdb from jsDelivr CDN...");
            if let Err(e) = Self::download_db("https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-country-mmdb/dbip-country.mmdb", country_path).await {
                eprintln!("[GeoIP] Failed to download country database: {}", e);
            }
        }

        if !Path::new(asn_path).exists() {
            println!("[GeoIP] Downloading dbip-asn.mmdb from jsDelivr CDN...");
            if let Err(e) = Self::download_db("https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-asn-mmdb/dbip-asn.mmdb", asn_path).await {
                eprintln!("[GeoIP] Failed to download ASN database: {}", e);
            }
        }

        // Initialize readers
        let country_reader = match Reader::open_readfile(country_path) {
            Ok(r) => {
                println!("[GeoIP] Loaded country database successfully.");
                Some(Arc::new(r))
            }
            Err(e) => {
                eprintln!("[GeoIP] Warning: Failed to open country database: {}", e);
                None
            }
        };

        let asn_reader = match Reader::open_readfile(asn_path) {
            Ok(r) => {
                println!("[GeoIP] Loaded ASN database successfully.");
                Some(Arc::new(r))
            }
            Err(e) => {
                eprintln!("[GeoIP] Warning: Failed to open ASN database: {}", e);
                None
            }
        };

        GeoIpService {
            country_reader,
            asn_reader,
        }
    }

    async fn download_db(url: &str, dest_path: &str) -> Result<(), Box<dyn std::error::Error>> {
        let response = reqwest::get(url).await?;
        if !response.status().is_success() {
            return Err(format!("Server returned error: {}", response.status()).into());
        }

        let mut file = File::create(dest_path).await?;
        let content = response.bytes().await?;
        file.write_all(&content).await?;
        file.flush().await?;
        println!("[GeoIP] Downloaded {} successfully.", dest_path);
        Ok(())
    }

    pub fn resolve(&self, ip: IpAddr) -> GeoInfo {
        // For loopback / unspecified / private addresses return a stable
        // "local" result rather than substituting a random public IP.
        // This keeps ISP / country data accurate in the database.
        if ip.is_loopback() || ip.is_unspecified() || is_private_ip(ip) {
            return GeoInfo {
                ip: ip.to_string(),
                country: "Local Network".to_string(),
                country_code: "XX".to_string(),
                isp: "Unknown / Private".to_string(),
                latitude: 0.0,
                longitude: 0.0,
            };
        }

        let mut country_name = "Unknown".to_string();
        let mut country_code = "XX".to_string();
        let mut isp = "Unknown ISP".to_string();

        // 1. Resolve Country
        if let Some(ref reader) = self.country_reader {
            if let Ok(lookup_res) = reader.lookup(ip) {
                if let Ok(Some(c)) = lookup_res.decode::<maxminddb::geoip2::Country>() {
                    let country_obj = c.country;
                    if let Some(code) = country_obj.iso_code {
                        country_code = code.to_string();
                    }
                    let names = country_obj.names;
                    if let Some(en_name) = names.english {
                        country_name = en_name.to_string();
                    }
                }
            }
        }

        // 2. Resolve ISP (ASN)
        if let Some(ref reader) = self.asn_reader {
            if let Ok(lookup_res) = reader.lookup(ip) {
                if let Ok(Some(asn_val)) = lookup_res.decode::<serde_json::Value>() {
                    if let Some(org) = asn_val.get("autonomous_system_organization") {
                        if let Some(org_str) = org.as_str() {
                            isp = org_str.to_string();
                        }
                    }
                }
            }
        }

        // 3. Resolve static country center coordinates
        let (latitude, longitude) = get_country_coordinates(&country_code);

        GeoInfo {
            ip: ip.to_string(),
            country: country_name,
            country_code,
            isp,
            latitude,
            longitude,
        }
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => {
            ipv4.is_private() || ipv4.is_link_local()
        }
        IpAddr::V6(ipv6) => {
            // Simplified private check for IPv6
            let octets = ipv6.octets();
            octets[0] == 0xfd || octets[0] == 0xfc
        }
    }
}

fn get_country_coordinates(code: &str) -> (f64, f64) {
    match code {
        "US" => (37.0902, -95.7129),
        "CA" => (56.1304, -106.3468),
        "NZ" => (-40.9006, 174.8860),
        "AU" => (-25.2744, 133.7751),
        "CN" => (35.8617, 104.1954),
        "JP" => (36.2048, 138.2529),
        "GB" | "UK" => (55.3781, -3.4360),
        "FR" => (46.2276, 2.2137),
        "DE" => (51.1657, 10.4515),
        "BR" => (-14.2350, -51.9253),
        "ZA" => (-30.5595, 22.9375),
        "NL" => (52.1326, 5.2913),
        "RU" => (61.5240, 105.3188),
        "IN" => (20.5937, 78.9629),
        "IT" => (41.8719, 12.5674),
        "ES" => (40.4637, -3.7492),
        "MX" => (23.6345, -102.5528),
        "KR" => (35.9078, 127.7669),
        "SG" => (1.3521, 103.8198),
        "IE" => (53.4129, -8.2439),
        "SE" => (60.1282, 18.6435),
        "NO" => (60.4720, 8.4689),
        "FI" => (61.9241, 25.7482),
        "DK" => (56.2639, 9.5018),
        "CH" => (46.8182, 8.2275),
        "AT" => (47.5162, 14.5501),
        "BE" => (50.5039, 4.4699),
        "PL" => (51.9194, 19.1451),
        "TR" => (38.9637, 35.2433),
        "UA" => (48.3794, 31.1656),
        "GR" => (39.0742, 21.8243),
        "PT" => (39.3999, -8.2245),
        "AR" => (-38.4161, -63.6167),
        "CL" => (-35.6751, -71.5430),
        "CO" => (4.5709, -74.2973),
        "PE" => (-9.1900, -75.0152),
        "VE" => (6.4238, -66.5897),
        "EG" => (26.8206, 30.8025),
        "NG" => (9.0820, 8.6753),
        "KE" => (-1.2921, 36.8219),
        "ID" => (-0.7893, 113.9213),
        "MY" => (4.2105, 101.9758),
        "PH" => (12.8797, 121.7740),
        "TH" => (15.8700, 100.9925),
        "VN" => (14.0583, 108.2772),
        _ => (0.0, 0.0), // Default fallback
    }
}
