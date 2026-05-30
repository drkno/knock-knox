use base64::prelude::*;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Credentials {
    pub username: Option<String>,
    pub password: Option<String>,
}

pub fn parse_credentials(
    headers: &HashMap<String, String>,
    query_string: &str,
    body: &[u8],
) -> Credentials {
    let mut username = None;
    let mut password = None;

    // 1. Basic Auth Header
    if let Some(auth_val) = headers.get("authorization") {
        if auth_val.to_lowercase().starts_with("basic ") {
            let b64_part = &auth_val[6..];
            if let Ok(decoded_bytes) = BASE64_STANDARD.decode(b64_part.trim()) {
                if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
                    if let Some(colon_idx) = decoded_str.find(':') {
                        let u = decoded_str[..colon_idx].to_string();
                        let p = decoded_str[colon_idx + 1..].to_string();
                        if !u.is_empty() {
                            username = Some(u);
                        }
                        if !p.is_empty() {
                            password = Some(p);
                        }
                    }
                }
            }
        }
    }

    // 2. Query Parameters
    if username.is_none() || password.is_none() {
        if let Ok(params) = serde_urlencoded::from_str::<HashMap<String, String>>(query_string) {
            let (u, p) = extract_creds_from_map(&params);
            if username.is_none() {
                username = u;
            }
            if password.is_none() {
                password = p;
            }
        }
    }

    // 3. Request Body (JSON or Form-Urlencoded)
    if (username.is_none() || password.is_none()) && !body.is_empty() {
        // Try parsing as JSON first
        if let Ok(json_val) = serde_json::from_slice::<Value>(body) {
            if let Some(obj) = json_val.as_object() {
                let mut params = HashMap::new();
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        params.insert(k.clone(), s.to_string());
                    } else if let Some(n) = v.as_i64() {
                        params.insert(k.clone(), n.to_string());
                    } else if let Some(b) = v.as_bool() {
                        params.insert(k.clone(), b.to_string());
                    }
                }
                let (u, p) = extract_creds_from_map(&params);
                if username.is_none() {
                    username = u;
                }
                if password.is_none() {
                    password = p;
                }
            }
        } else {
            // Try parsing as Form-Urlencoded
            if let Ok(params) = serde_urlencoded::from_bytes::<HashMap<String, String>>(body) {
                let (u, p) = extract_creds_from_map(&params);
                if username.is_none() {
                    username = u;
                }
                if password.is_none() {
                    password = p;
                }
            }
        }
    }

    Credentials { username, password }
}

fn extract_creds_from_map(map: &HashMap<String, String>) -> (Option<String>, Option<String>) {
    let mut username = None;
    let mut password = None;

    // Standard credential keys
    let user_keys = ["username", "user", "email", "login", "uname", "userid"];
    let pass_keys = ["password", "pass", "pwd", "passwd", "secret"];

    for &k in &user_keys {
        if let Some(v) = find_case_insensitive(map, k) {
            username = Some(v.clone());
            break;
        }
    }

    for &k in &pass_keys {
        if let Some(v) = find_case_insensitive(map, k) {
            password = Some(v.clone());
            break;
        }
    }

    (username, password)
}

fn find_case_insensitive<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a String> {
    let key_lower = key.to_lowercase();
    for (k, v) in map {
        if k.to_lowercase() == key_lower {
            return Some(v);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_auth_parsing() {
        let mut headers = HashMap::new();
        // admin:password123 in Base64 is YWRtaW46cGFzc3dvcmQxMjM=
        headers.insert("authorization".to_string(), "Basic YWRtaW46cGFzc3dvcmQxMjM=".to_string());
        
        let creds = parse_credentials(&headers, "", &[]);
        assert_eq!(creds.username, Some("admin".to_string()));
        assert_eq!(creds.password, Some("password123".to_string()));
    }

    #[test]
    fn test_query_param_parsing() {
        let headers = HashMap::new();
        let query = "user=john_doe&pass=secret_pwd";
        
        let creds = parse_credentials(&headers, query, &[]);
        assert_eq!(creds.username, Some("john_doe".to_string()));
        assert_eq!(creds.password, Some("secret_pwd".to_string()));
    }

    #[test]
    fn test_json_body_parsing() {
        let headers = HashMap::new();
        let body = r#"{"username": "alice", "password": "super_secret"}"#.as_bytes();
        
        let creds = parse_credentials(&headers, "", body);
        assert_eq!(creds.username, Some("alice".to_string()));
        assert_eq!(creds.password, Some("super_secret".to_string()));
    }

    #[test]
    fn test_form_body_parsing() {
        let headers = HashMap::new();
        let body = b"email=bob%40example.com&pwd=form_password";
        
        let creds = parse_credentials(&headers, "", body);
        assert_eq!(creds.username, Some("bob@example.com".to_string()));
        assert_eq!(creds.password, Some("form_password".to_string()));
    }
}
