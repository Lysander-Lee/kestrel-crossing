use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use uuid::Uuid;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Default)]
struct ActiveSubState {
    active: bool,
    url: String,
    lan_enabled: bool,
    lan_url: String,
    shadowrocket_sub_uri: String,
    token: String,
    port: u16,
    scope: String,
    strategy: String,
    expires_at: u64,
    remaining_hits: u32,
    served_count: u32,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

#[derive(Clone, Default)]
pub struct SubscriptionManager {
    inner: Arc<Mutex<ActiveSubState>>,
}

impl SubscriptionManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn status(&self) -> Value {
        let mut st = self.inner.lock().expect("sub lock");
        let now = unix_now();
        if st.active && (now >= st.expires_at || st.remaining_hits == 0) {
            st.active = false;
            if let Some(tx) = st.shutdown_tx.take() {
                let _ = tx.send(());
            }
        }
        let rem_secs = if st.active {
            st.expires_at.saturating_sub(now)
        } else {
            0
        };
        json!({
            "active": st.active,
            "url": if st.active { st.url.as_str() } else { "" },
            "lan_enabled": if st.active { st.lan_enabled } else { false },
            "lan_url": if st.active { st.lan_url.as_str() } else { "" },
            "shadowrocket_sub_uri": if st.active { st.shadowrocket_sub_uri.as_str() } else { "" },
            "port": st.port,
            "scope": st.scope,
            "strategy": st.strategy,
            "remaining_seconds": rem_secs,
            "remaining_hits": st.remaining_hits,
            "served_count": st.served_count,
        })
    }

    pub fn stop(&self) -> Value {
        let mut st = self.inner.lock().expect("sub lock");
        st.active = false;
        st.lan_enabled = false;
        st.lan_url.clear();
        st.shadowrocket_sub_uri.clear();
        st.remaining_hits = 0;
        st.served_count = 0;
        if let Some(tx) = st.shutdown_tx.take() {
            let _ = tx.send(());
        }
        drop(st);
        self.status()
    }

    pub async fn start(
        &self,
        yaml_content: String,
        singbox_json_content: String,
        shadowrocket_conf_content: String,
        uri_base64_content: String,
        preferred_port: u16,
        ttl_seconds: u64,
        scope: String,
        strategy: String,
        allow_lan: bool,
    ) -> Result<Value, String> {
        let _ = self.stop();

        let bind_port = if preferred_port >= 1024 { preferred_port } else { 0 };
        let bind_ip = if allow_lan { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
        let listener = match TcpListener::bind(SocketAddr::from((bind_ip, bind_port))).await {
            Ok(l) => l,
            Err(_) => TcpListener::bind(SocketAddr::from((bind_ip, 0)))
                .await
                .map_err(|e| format!("无法绑定本地临时订阅端口：{e}"))?,
        };
        let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let token = Uuid::new_v4().simple().to_string();
        let url = format!("http://127.0.0.1:{actual_port}/sub?token={token}");
        let (lan_url, shadowrocket_sub_uri) = if allow_lan {
            if let Some(lan_ip) = crate::probe::detect_lan_ipv4() {
                let lu = format!("http://{lan_ip}:{actual_port}/sub?token={token}&format=uri");
                let sr = format!(
                    "sub://{}#Kestrel%20Crossing",
                    URL_SAFE_NO_PAD.encode(lu.as_bytes())
                );
                (lu, sr)
            } else {
                (String::new(), String::new())
            }
        } else {
            (String::new(), String::new())
        };
        let expires_at = unix_now() + ttl_seconds.clamp(30, 3600);
        let (tx, mut rx) = oneshot::channel::<()>();

        {
            let mut st = self.inner.lock().expect("sub lock");
            st.active = true;
            st.url = url;
            st.lan_enabled = allow_lan;
            st.lan_url = lan_url;
            st.shadowrocket_sub_uri = shadowrocket_sub_uri;
            st.token = token.clone();
            st.port = actual_port;
            st.scope = scope;
            st.strategy = strategy;
            st.expires_at = expires_at;
            st.remaining_hits = 10;
            st.served_count = 0;
            st.shutdown_tx = Some(tx);
        }

        let shared = Arc::clone(&self.inner);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept_res = listener.accept() => {
                        let Ok((mut stream, _)) = accept_res else { break };
                        let yaml_ref = yaml_content.clone();
                        let sb_ref = singbox_json_content.clone();
                        let sr_conf_ref = shadowrocket_conf_content.clone();
                        let uri_b64_ref = uri_base64_content.clone();
                        let token_ref = token.clone();
                        let state_ref = Arc::clone(&shared);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            let n = stream.read(&mut buf).await.unwrap_or(0);
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let mut lines = req.lines();
                            let first_line = lines.next().unwrap_or("");
                            let mut parts = first_line.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let target = parts.next().unwrap_or("");
                            let is_head = method.eq_ignore_ascii_case("HEAD");
                            let is_get = method.eq_ignore_ascii_case("GET");

                            let mut user_agent = String::new();
                            for line in lines {
                                if line.trim().is_empty() {
                                    break;
                                }
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("user-agent") {
                                        user_agent = v.trim().to_ascii_lowercase();
                                        break;
                                    }
                                }
                            }

                            let expected_prefix = format!("/sub?token={token_ref}");
                            let authorized = (is_get || is_head)
                                && (target == expected_prefix || target.starts_with(&format!("{expected_prefix}&")));

                            if authorized {
                                let allow = {
                                    let mut st = state_ref.lock().expect("sub lock");
                                    if st.active && unix_now() < st.expires_at && st.remaining_hits > 0 {
                                        if !is_head {
                                            st.remaining_hits -= 1;
                                            st.served_count += 1;
                                            if st.remaining_hits == 0 {
                                                st.active = false;
                                            }
                                        }
                                        true
                                    } else {
                                        st.active = false;
                                        false
                                    }
                                };
                                if allow {
                                    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
                                    let wants_singbox_explicit = query.split('&').any(|p| {
                                        matches!(p, "format=singbox" | "format=json")
                                    });
                                    let wants_sr_conf_explicit = query.split('&').any(|p| {
                                        matches!(p, "format=shadowrocket-conf" | "format=conf")
                                    });
                                    let wants_uri_explicit = query.split('&').any(|p| {
                                        matches!(p, "format=uri" | "format=base64" | "format=shadowrocket")
                                    });
                                    let wants_clash_explicit = query.split('&').any(|p| {
                                        matches!(p, "format=clash" | "format=yaml")
                                    });
                                    let ua_prefers_singbox = !wants_clash_explicit
                                        && !wants_uri_explicit
                                        && !wants_sr_conf_explicit
                                        && ["sing-box", "sfa", "sfi", "hiddify"]
                                            .iter()
                                            .any(|kw| user_agent.contains(kw));
                                    let ua_prefers_uri = !wants_clash_explicit
                                        && !wants_singbox_explicit
                                        && !wants_sr_conf_explicit
                                        && ["shadowrocket", "quantumult", "v2ray", "streisand"]
                                            .iter()
                                            .any(|kw| user_agent.contains(kw));

                                    let (content_type, disposition, body_str) =
                                        if wants_singbox_explicit || ua_prefers_singbox {
                                            (
                                                "application/json; charset=utf-8",
                                                "attachment; filename=\"Kestrel-Crossing-singbox.json\"",
                                                sb_ref.as_str(),
                                            )
                                        } else if wants_sr_conf_explicit {
                                            (
                                                "text/plain; charset=utf-8",
                                                "attachment; filename=\"Kestrel-Crossing.conf\"",
                                                sr_conf_ref.as_str(),
                                            )
                                        } else if wants_uri_explicit || ua_prefers_uri {
                                            (
                                                "text/plain; charset=utf-8",
                                                "inline",
                                                uri_b64_ref.as_str(),
                                            )
                                        } else {
                                            (
                                                "text/yaml; charset=utf-8",
                                                "attachment; filename=\"Personal VPN Manager.yaml\"",
                                                yaml_ref.as_str(),
                                            )
                                        };
                                    let body = body_str.as_bytes();
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Disposition: {disposition}\r\nprofile-update-interval: 24\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                    if !is_head {
                                        let _ = stream.write_all(body).await;
                                    }
                                    return;
                                }
                            }
                            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found").await;
                        });
                    }
                }
            }
        });

        Ok(self.status())
    }
}
