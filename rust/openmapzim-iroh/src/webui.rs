//! Embedded zero-CDN NoSignalMesh local operator Web UI (`GET /` and `GET /mesh/`).

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
};

use crate::sidecar::SidecarState;

pub const WEBUI_CSP: &str = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'self'";

pub const WEBUI_CSP_DESKTOP_EMBED: &str = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'self' tauri://localhost http://tauri.localhost https://tauri.localhost http://127.0.0.1:* http://localhost:*";

const WEBUI_HTML: &str = include_str!("../assets/webui.html");

/// Serves the self-contained dark tactical slate NoSignalMesh Web UI with strict CSP headers.
pub async fn handle_webui_index(State(state): State<SidecarState>) -> impl IntoResponse {
    let csp = if state.desktop_embed_token.is_some() {
        WEBUI_CSP_DESKTOP_EMBED
    } else {
        WEBUI_CSP
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, csp),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        WEBUI_HTML,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_html_without_script_and_style(html: &str) -> String {
        let mut out = String::with_capacity(html.len());
        let lower = html.to_ascii_lowercase();
        let mut cursor = 0usize;
        while cursor < html.len() {
            let next_script = lower[cursor..].find("<script").map(|i| cursor + i);
            let next_style = lower[cursor..].find("<style").map(|i| cursor + i);
            let next_tag = match (next_script, next_style) {
                (Some(a), Some(b)) => Some((a.min(b), a <= b)),
                (Some(a), None) => Some((a, true)),
                (None, Some(b)) => Some((b, false)),
                (None, None) => None,
            };
            let Some((pos, is_script)) = next_tag else {
                out.push_str(&html[cursor..]);
                break;
            };
            out.push_str(&html[cursor..pos]);
            let close_pat = if is_script { "</script>" } else { "</style>" };
            let open_end = html[pos..].find('>').map(|i| pos + i + 1).unwrap_or(html.len());
            out.push_str(&html[pos..open_end]);
            let Some(close_rel) = lower[open_end..].find(close_pat) else {
                break;
            };
            let close_pos = open_end + close_rel;
            out.push_str(&html[close_pos..close_pos + close_pat.len()]);
            cursor = close_pos + close_pat.len();
        }
        out
    }

    fn is_void_tag(name: &str) -> bool {
        matches!(
            name,
            "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input"
                | "link" | "meta" | "param" | "source" | "track" | "wbr"
        )
    }

    fn validate_balanced_html(html: &str) -> Result<(), String> {
        let stripped = extract_html_without_script_and_style(html);
        let bytes = stripped.as_bytes();
        let mut stack: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'<' {
                if stripped[i..].starts_with("<!--") {
                    let Some(end_rel) = stripped[i + 4..].find("-->") else {
                        return Err("Unclosed HTML comment".to_string());
                    };
                    i = i + 4 + end_rel + 3;
                    continue;
                }
                if stripped[i..].starts_with("<!") || stripped[i..].starts_with("<?") {
                    let Some(end_rel) = stripped[i..].find('>') else {
                        return Err("Unclosed declaration tag".to_string());
                    };
                    i += end_rel + 1;
                    continue;
                }
                let is_closing = i + 1 < bytes.len() && bytes[i + 1] == b'/';
                let name_start = if is_closing { i + 2 } else { i + 1 };
                let mut name_end = name_start;
                while name_end < bytes.len()
                    && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'-')
                {
                    name_end += 1;
                }
                let tag_name = stripped[name_start..name_end].to_ascii_lowercase();
                if tag_name.is_empty() {
                    i += 1;
                    continue;
                }
                // Walk until unquoted '>'
                let mut j = name_end;
                let mut quote: Option<u8> = None;
                while j < bytes.len() {
                    let b = bytes[j];
                    if let Some(q) = quote {
                        if b == q {
                            quote = None;
                        }
                    } else if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    } else if b == b'>' {
                        break;
                    }
                    j += 1;
                }
                if j >= bytes.len() {
                    return Err(format!("Unclosed tag <{tag_name}>"));
                }
                let self_closing = !is_closing && j > name_start && bytes[j - 1] == b'/';
                if is_closing {
                    match stack.pop() {
                        Some(top) if top == tag_name => {}
                        Some(top) => {
                            return Err(format!(
                                "Mismatched closing tag </{tag_name}>, expected </{top}>"
                            ));
                        }
                        None => return Err(format!("Unexpected closing tag </{tag_name}>")),
                    }
                } else if !self_closing && !is_void_tag(&tag_name) {
                    stack.push(tag_name);
                }
                i = j + 1;
            } else {
                i += 1;
            }
        }
        if !stack.is_empty() {
            return Err(format!("Unclosed HTML tags remaining: {stack:?}"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn webui_response_headers_and_csp() {
        let dir = tempfile::TempDir::new().unwrap();
        let id = crate::ticket::NodeIdentity::load_or_create_public(&dir.path().join("state")).unwrap();
        let store = crate::blob_store::BlobStore::open(&dir.path().join("blobs")).unwrap();
        let policy = crate::policy::PolicyEngine::in_memory(crate::policy::PolicyConfig::default());
        let mesh_router = crate::router::MeshRouter::spawn(
            id.secret_key.clone(),
            store,
            policy.clone(),
            crate::router::RouterConfig {
                site_name: "webui-test".to_string(),
                relay_mode: crate::policy::RelayModeConfig::Disabled,
                loopback_only: true,
                ..crate::router::RouterConfig::default()
            },
        )
        .await
        .unwrap();
        let priv_sync = crate::private_sync::PrivateSyncNode::spawn(
            &dir.path().join("state"),
            Some(&id.endpoint_id),
            crate::private_sync::PrivateSyncConfig {
                relay_mode: crate::policy::RelayModeConfig::Disabled,
                ..crate::private_sync::PrivateSyncConfig::default()
            },
        )
        .await
        .unwrap();
        let mut st = SidecarState::with_dirs(
            mesh_router,
            priv_sync,
            policy,
            None,
            Some(dir.path().join("state")),
            Some(dir.path().join("cache")),
        );

        let resp = handle_webui_index(State(st.clone())).await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(WEBUI_CSP)
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body bytes");
        let html = std::str::from_utf8(&body).expect("utf-8 html");
        assert!(html.contains("<!doctype html>") || html.contains("<!DOCTYPE html>"));
        assert!(html.len() > 4096);

        st.desktop_embed_token = Some("a".repeat(64));
        let resp_embed = handle_webui_index(State(st.clone())).await.into_response();
        assert_eq!(
            resp_embed
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(WEBUI_CSP_DESKTOP_EMBED)
        );

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[test]
    fn webui_has_zero_external_assets() {
        let lower = WEBUI_HTML.to_ascii_lowercase();
        for forbidden_tag in ["<script", "<link", "<img", "<iframe"] {
            let mut search_from = 0usize;
            while let Some(rel) = lower[search_from..].find(forbidden_tag) {
                let start = search_from + rel;
                let end = lower[start..].find('>').map(|i| start + i + 1).unwrap_or(lower.len());
                let tag = &lower[start..end];
                assert!(
                    !tag.contains("http://") && !tag.contains("https://"),
                    "Found external URL in tag: {tag}"
                );
                search_from = end;
            }
        }
        assert!(!lower.contains("@import"), "Found forbidden CSS @import");
        assert!(!lower.contains("fonts.googleapis.com"), "Found external font URL");
        assert!(!lower.contains("cdn."), "Found external CDN reference");
    }

    #[test]
    fn webui_branding_is_nosignalmesh_only() {
        let lower = WEBUI_HTML.to_ascii_lowercase();
        assert!(WEBUI_HTML.contains("<title>NoSignalMesh Console</title>"));
        assert!(WEBUI_HTML.contains("NoSignalMesh"));
        assert!(
            !lower.contains("terrazim"),
            "Unexpected TerraZIM brand reference in Web UI"
        );
    }

    #[test]
    fn webui_bundle_within_size_budget() {
        assert!(
            WEBUI_HTML.len() <= 512 * 1024,
            "webui.html exceeded 512 KiB budget: {} bytes",
            WEBUI_HTML.len()
        );
    }

    #[test]
    fn webui_contains_required_controls_and_endpoints() {
        for needle in [
            "storage-cap-slider",
            "storage-unlimited-toggle",
            "quickstart-btn",
            "Start Downloading & Seeding",
            "btn-refresh-bootstrap",
            "qr-svg-container",
            "preflight-drive-guard",
            "guided-downloads-card",
            "world_basemap",
            "single_state_starter",
            "regional_outdoors",
            "coastal_mariner",
            "polygon_slice",
            "data_hoarder",
            "Hide early test duplicates",
            "Already on disk",
            "Switch to Custom Area Slice",
            "blocked_insufficient_disk",
            "blocked_storage_cap",
            "warning_low_headroom",
            "/api/mesh/storage/preflight",
            "/api/mesh/bootstrap/status",
            "/api/mesh/bootstrap/refresh",
            "/api/mesh/quickstart",
            "/api/mesh/summary",
            "/api/mesh/stats",
            "/api/mesh/sync/jobs",
            "/api/mesh/inventory",
            "/api/mesh/qr",
            "/api/mesh/auth/login",
            "/api/mesh/auth/change-password",
            "/api/remote/idx/inspect",
            "/api/remote/slice/estimate",
            "/api/remote/slice/pull",
            "/api/catalog.json",
            "Open Offline Map",
            "terrain-uhd",
            "1m UHD Terrain",
            "trust_mode",
            "HOST_FORBIDDEN",
        ] {
            assert!(
                WEBUI_HTML.contains(needle),
                "Web UI missing required element/endpoint: {needle}"
            );
        }
    }

    #[test]
    fn webui_html_is_balanced() {
        validate_balanced_html(WEBUI_HTML).expect("webui.html must have balanced HTML tags");
    }
}
