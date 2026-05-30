use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::RwLock;
use std::time::{Duration, Instant};

pub struct IgnoredIps {
    filepath: String,
    ips: RwLock<HashSet<IpAddr>>,
    last_loaded: RwLock<Instant>,
    cache_duration: Duration,
}

impl IgnoredIps {
    pub fn init() -> Self {
        let filepath = "ignored_ips.txt".to_string();
        let ips = HashSet::new();

        let service = IgnoredIps {
            filepath,
            ips: RwLock::new(ips),
            last_loaded: RwLock::new(Instant::now() - Duration::from_secs(3600)), // Force initial load
            cache_duration: Duration::from_secs(5), // Reload cache every 5 seconds
        };

        service.reload_if_needed();
        service
    }

    fn reload_if_needed(&self) {
        let now = Instant::now();
        let last = *self.last_loaded.read().unwrap();

        if now.duration_since(last) >= self.cache_duration {
            // Need reload
            let path = Path::new(&self.filepath);
            let mut new_ips = HashSet::new();

            if path.exists() {
                if let Ok(content) = std::fs::read_to_string(path) {
                    for line in content.lines() {
                        let cleaned = line.trim();
                        if cleaned.is_empty() || cleaned.starts_with('#') {
                            continue;
                        }
                        if let Ok(ip) = cleaned.parse::<IpAddr>() {
                            new_ips.insert(ip);
                        }
                    }
                }
            } else {
                // Create a template ignored_ips.txt file with instructions if missing
                let template = "# List IP addresses to ignore, one per line.\n# Lines starting with '#' are ignored.\n# Example:\n# 192.168.1.100\n";
                let _ = std::fs::write(path, template);
            }

            // Update state
            *self.ips.write().unwrap() = new_ips;
            *self.last_loaded.write().unwrap() = now;
        }
    }

    pub fn is_ignored(&self, ip: IpAddr) -> bool {
        self.reload_if_needed();
        let ips = self.ips.read().unwrap();
        ips.contains(&ip)
    }
}
