use sqlx::{sqlite::SqlitePoolOptions, Row, SqlitePool};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct HoneypotRequest {
    pub id: i64,
    pub timestamp: String,
    pub hostname: String,
    pub source_ip: String,
    pub path: String,
    pub payload: Option<String>,
    pub payload_size: i64,
    pub payload_hash: String,
    pub method: String,
    pub user_agent: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub exploit_name: Option<String>,
    pub cve: Option<String>,
    pub country: String,
    pub country_code: String,
    pub isp: String,
    pub latitude: f64,
    pub longitude: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatEntry {
    pub name: String,
    pub count: i64,
    pub extra: Option<String>, // e.g., cve for exploits, country_code for countries
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalStats {
    pub total_requests: i64,
    pub requests_per_minute: f64,
    pub seconds_since_last_request: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardStats {
    pub global: GlobalStats,
    pub top_ips: Vec<StatEntry>,
    pub top_exploits: Vec<StatEntry>,
    pub top_paths: Vec<StatEntry>,
    pub top_usernames: Vec<StatEntry>,
    pub top_passwords: Vec<StatEntry>,
    pub top_countries: Vec<StatEntry>,
    pub top_isps: Vec<StatEntry>,
    pub top_user_agents: Vec<StatEntry>,
    pub top_methods: Vec<StatEntry>,
    pub top_payload_hashes: Vec<StatEntry>,
    pub payload_size_buckets: Vec<StatEntry>,
}

#[derive(Clone)]
pub struct DbService {
    pool: SqlitePool,
}

impl DbService {
    pub async fn init() -> Result<Self, Box<dyn std::error::Error>> {
        let db_url = "sqlite://honeypot.db?mode=rwc";
        let pool = SqlitePoolOptions::new()
            .max_connections(10)
            .connect(db_url)
            .await?;

        // Initialize Schema
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                hostname TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                path TEXT NOT NULL,
                payload TEXT,
                payload_size INTEGER NOT NULL,
                payload_hash TEXT NOT NULL,
                method TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                username TEXT,
                password TEXT,
                exploit_name TEXT,
                cve TEXT,
                country TEXT NOT NULL,
                country_code TEXT NOT NULL,
                isp TEXT NOT NULL,
                latitude REAL NOT NULL,
                longitude REAL NOT NULL
            );"
        )
        .execute(&pool)
        .await?;

        // Add indices for performance
        let _ = sqlx::query("CREATE INDEX IF NOT EXISTS idx_requests_ip      ON requests(source_ip);").execute(&pool).await;
        let _ = sqlx::query("CREATE INDEX IF NOT EXISTS idx_requests_exploit  ON requests(exploit_name);").execute(&pool).await;
        let _ = sqlx::query("CREATE INDEX IF NOT EXISTS idx_requests_country  ON requests(country_code);").execute(&pool).await;
        let _ = sqlx::query("CREATE INDEX IF NOT EXISTS idx_requests_method   ON requests(method);").execute(&pool).await;
        let _ = sqlx::query("CREATE INDEX IF NOT EXISTS idx_requests_ua       ON requests(user_agent);").execute(&pool).await;
        let _ = sqlx::query("CREATE INDEX IF NOT EXISTS idx_requests_ts       ON requests(timestamp);").execute(&pool).await;

        Ok(DbService { pool })
    }

    pub async fn log_request(&self, req: &HoneypotRequest) -> Result<i64, sqlx::Error> {
        let result = sqlx::query(
            "INSERT INTO requests (
                timestamp, hostname, source_ip, path, payload, payload_size, payload_hash,
                method, user_agent, username, password, exploit_name, cve,
                country, country_code, isp, latitude, longitude
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"
        )
        .bind(&req.timestamp)
        .bind(&req.hostname)
        .bind(&req.source_ip)
        .bind(&req.path)
        .bind(&req.payload)
        .bind(req.payload_size)
        .bind(&req.payload_hash)
        .bind(&req.method)
        .bind(&req.user_agent)
        .bind(&req.username)
        .bind(&req.password)
        .bind(&req.exploit_name)
        .bind(&req.cve)
        .bind(&req.country)
        .bind(&req.country_code)
        .bind(&req.isp)
        .bind(req.latitude)
        .bind(req.longitude)
        .execute(&self.pool)
        .await?;

        Ok(result.last_insert_rowid())
    }

    pub async fn get_recent_requests(&self, limit: i64) -> Result<Vec<HoneypotRequest>, sqlx::Error> {
        let requests = sqlx::query_as::<_, HoneypotRequest>(
            "SELECT * FROM requests ORDER BY id DESC LIMIT ?;"
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(requests)
    }

    pub async fn get_global_stats(&self) -> Result<GlobalStats, sqlx::Error> {
        // Total count
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM requests;")
            .fetch_one(&self.pool)
            .await?;

        // RPM: count in the last 60 seconds
        let one_minute_ago = (Utc::now() - chrono::Duration::seconds(60)).to_rfc3339();
        let count_60s: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM requests WHERE timestamp > ?;")
            .bind(one_minute_ago)
            .fetch_one(&self.pool)
            .await?;

        // Seconds since last request
        let last_time_str: Option<String> = sqlx::query_scalar("SELECT timestamp FROM requests ORDER BY id DESC LIMIT 1;")
            .fetch_optional(&self.pool)
            .await?;

        let seconds_since_last_request = last_time_str.and_then(|t| {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&t) {
                let diff = Utc::now().signed_duration_since(dt.with_timezone(&Utc));
                Some(diff.num_seconds().max(0))
            } else {
                None
            }
        });

        Ok(GlobalStats {
            total_requests: total,
            requests_per_minute: count_60s as f64,
            seconds_since_last_request,
        })
    }

    pub async fn get_dashboard_stats(&self) -> Result<DashboardStats, sqlx::Error> {
        let global = self.get_global_stats().await?;

        let top_ips = self.fetch_top_stat("source_ip", None, 10).await?;
        let top_exploits = self.fetch_top_stat("exploit_name", Some("cve"), 10).await?;
        let top_paths = self.fetch_top_stat("path", None, 10).await?;
        let top_usernames = self.fetch_top_stat("username", None, 10).await?;
        let top_passwords = self.fetch_top_stat("password", None, 10).await?;
        let top_countries = self.fetch_top_stat("country", Some("country_code"), 100).await?;
        let top_isps = self.fetch_top_stat("isp", None, 10).await?;
        let top_user_agents = self.fetch_top_stat("user_agent", None, 10).await?;
        let top_methods = self.fetch_top_stat("method", None, 10).await?;
        let top_payload_hashes = self.fetch_top_stat("payload_hash", None, 10).await?;
        let payload_size_buckets = self.fetch_payload_size_buckets().await?;

        Ok(DashboardStats {
            global,
            top_ips,
            top_exploits,
            top_paths,
            top_usernames,
            top_passwords,
            top_countries,
            top_isps,
            top_user_agents,
            top_methods,
            top_payload_hashes,
            payload_size_buckets,
        })
    }

    async fn fetch_payload_size_buckets(&self) -> Result<Vec<StatEntry>, sqlx::Error> {
        // Group payload sizes into human-readable buckets
        let rows = sqlx::query(
            "SELECT
                CASE
                    WHEN payload_size = 0        THEN '0 B (empty)'
                    WHEN payload_size <= 256     THEN '1–256 B'
                    WHEN payload_size <= 1024    THEN '257 B–1 KB'
                    WHEN payload_size <= 4096    THEN '1–4 KB'
                    WHEN payload_size <= 16384   THEN '4–16 KB'
                    WHEN payload_size <= 65536   THEN '16–64 KB'
                    ELSE '> 64 KB'
                END as name,
                NULL as extra,
                COUNT(*) as count
             FROM requests
             GROUP BY name
             ORDER BY MIN(payload_size);"
        )
        .fetch_all(&self.pool)
        .await?;

        let mut entries = Vec::new();
        for row in rows {
            let name: String = row.get("name");
            let count: i64 = row.get("count");
            entries.push(StatEntry { name, count, extra: None });
        }
        Ok(entries)
    }

    async fn fetch_top_stat(&self, field: &str, extra_field: Option<&str>, limit: i64) -> Result<Vec<StatEntry>, sqlx::Error> {
        let query_str = if let Some(extra) = extra_field {
            format!(
                "SELECT {} as name, {} as extra, COUNT(*) as count FROM requests 
                 WHERE {} IS NOT NULL AND {} != '' 
                 GROUP BY name, extra ORDER BY count DESC LIMIT ?;",
                field, extra, field, field
            )
        } else {
            format!(
                "SELECT {} as name, NULL as extra, COUNT(*) as count FROM requests 
                 WHERE {} IS NOT NULL AND {} != '' 
                 GROUP BY name ORDER BY count DESC LIMIT ?;",
                field, field, field
            )
        };

        let rows = sqlx::query(&query_str)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;

        let mut entries = Vec::new();
        for row in rows {
            let name: String = row.get("name");
            let extra: Option<String> = row.try_get("extra").ok();
            let count: i64 = row.get("count");
            entries.push(StatEntry { name, count, extra });
        }

        Ok(entries)
    }

    pub async fn search_requests(&self, q: &str, limit: i64) -> Result<Vec<HoneypotRequest>, sqlx::Error> {
        let query_pattern = format!("%{}%", q);
        let requests = sqlx::query_as::<_, HoneypotRequest>(
            "SELECT * FROM requests 
             WHERE hostname LIKE ? 
                OR source_ip LIKE ? 
                OR path LIKE ? 
                OR payload LIKE ? 
                OR method LIKE ? 
                OR user_agent LIKE ? 
                OR username LIKE ? 
                OR password LIKE ? 
                OR exploit_name LIKE ? 
                OR country LIKE ? 
                OR isp LIKE ? 
             ORDER BY id DESC LIMIT ?;"
        )
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(&query_pattern)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(requests)
    }
}
