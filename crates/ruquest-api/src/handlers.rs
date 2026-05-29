use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde_json::{json, Value};

type ApiError = (StatusCode, Json<Value>);

use crate::server::ApiState;

/// Check bearer token auth
fn check_auth(state: &ApiState, headers: &HeaderMap) -> Result<(), (StatusCode, Json<Value>)> {
    if state.secret.is_empty() {
        return Ok(());
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected = format!("Bearer {}", state.secret);
    if auth == expected {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": {"code": "UNAUTHORIZED", "message": "invalid or missing token"}})),
        ))
    }
}

pub async fn get_version(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    Ok(Json(json!({
        "name": "ruquest",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.start_time.elapsed().as_secs(),
    })))
}

pub async fn get_config(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<String, ApiError> {
    check_auth(&state, &headers)?;
    Ok(std::fs::read_to_string(&state.config_path).unwrap_or_else(|e| format!("error: {e}")))
}

pub async fn put_config(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: String,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    match ruquest_config::Config::from_toml(&body) {
        Ok(_config) => {
            if let Err(e) = std::fs::write(&state.config_path, &body) {
                return Ok(Json(
                    json!({ "ok": false, "error": format!("write failed: {e}") }),
                ));
            }
            Ok(Json(json!({ "ok": true })))
        }
        Err(e) => Ok(Json(
            json!({ "ok": false, "error": format!("invalid config: {e}") }),
        )),
    }
}

pub async fn reload_config(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    match ruquest_config::Config::from_file(std::path::Path::new(&state.config_path)) {
        Ok(_config) => {
            // TODO: rebuild runtime components from new config
            Ok(Json(
                json!({ "ok": true, "message": "config validated, runtime rebuild pending" }),
            ))
        }
        Err(e) => Ok(Json(json!({ "ok": false, "error": format!("{e}") }))),
    }
}

pub async fn get_proxies(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    let proxies = state.proxies.read().await;
    Ok(Json(json!(*proxies)))
}

pub async fn get_groups(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    // Build live group info from actual PolicyGroup objects
    let groups: Vec<Value> = state
        .policy_groups
        .values()
        .map(|g| {
            json!({
                "name": g.name(),
                "type": g.group_type(),
                "current": g.current().name(),
                "proxies": g.proxies().iter().map(|p| p.name().to_string()).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!(groups)))
}

pub async fn put_group(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;

    let selected = body.get("selected").and_then(|v| v.as_str());
    if let Some(selected) = selected {
        if let Some(group) = state.policy_groups.get(&name) {
            match group.set_selected(selected) {
                Ok(()) => {
                    return Ok(Json(json!({ "ok": true, "current": selected })));
                }
                Err(e) => {
                    return Ok(Json(json!({ "ok": false, "error": format!("{e}") })));
                }
            }
        }
        Ok(Json(json!({ "ok": false, "error": "group not found" })))
    } else {
        Ok(Json(
            json!({ "ok": false, "error": "missing 'selected' field" }),
        ))
    }
}

pub async fn get_rules(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    Ok(Json(json!(state.rules)))
}

pub async fn get_connections(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    let data = state.connections.list_json().await;
    Ok(Json(data))
}

pub async fn delete_connections(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    let closed = state.connections.close_all().await;
    Ok(Json(json!({ "ok": true, "closed": closed })))
}
