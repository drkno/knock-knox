use std::collections::HashMap;
use axum::http::StatusCode;

#[derive(Clone, Debug)]
pub struct TargetResponse {
    pub status: StatusCode,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub struct ProxyService {
    cached_response: TargetResponse,
}

impl ProxyService {
    pub async fn init() -> Self {
        println!("[Proxy] Using static honeypot response...");
        let fallback_html = std::fs::read_to_string("honeypot_response.html")
            .unwrap_or_else(|_| include_str!("../honeypot_response.html").to_string());

        let mut headers = HashMap::new();
        headers.insert("server".to_string(), "nginx".to_string());
        headers.insert("content-type".to_string(), "text/html".to_string());
        headers.insert("etag".to_string(), "\"692a3510-49f\"".to_string());
        headers.insert("vary".to_string(), "Accept-Encoding".to_string());

        let cached_response = TargetResponse {
            status: StatusCode::FORBIDDEN,
            headers,
            body: fallback_html.as_bytes().to_vec(),
        };

        ProxyService { cached_response }
    }

    pub fn get_response(&self) -> TargetResponse {
        self.cached_response.clone()
    }

}
