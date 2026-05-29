use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::Serialize;
use serde_json::json;
use tokio::sync::RwLock;

/// Tracks active connections for API visibility
#[derive(Clone)]
pub struct ConnectionTracker {
    inner: Arc<RwLock<HashMap<u64, ConnectionInfo>>>,
    total_upload: Arc<AtomicU64>,
    total_download: Arc<AtomicU64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionInfo {
    pub id: u64,
    pub src: String,
    pub destination: String,
    pub network: String,
    pub rule: String,
    pub policy: String,
    pub proxy: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub start_time: String,
}

impl ConnectionTracker {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            total_upload: Arc::new(AtomicU64::new(0)),
            total_download: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn add(&self, info: ConnectionInfo) {
        self.inner.write().await.insert(info.id, info);
    }

    pub async fn remove(&self, id: u64) -> Option<ConnectionInfo> {
        self.inner.write().await.remove(&id)
    }

    pub async fn update_traffic(&self, id: u64, upload: u64, download: u64) {
        if let Some(conn) = self.inner.write().await.get_mut(&id) {
            conn.upload_bytes = upload;
            conn.download_bytes = download;
        }
        self.total_upload.fetch_add(upload, Ordering::Relaxed);
        self.total_download.fetch_add(download, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl ruquest_api::ConnectionSource for ConnectionTracker {
    async fn list_json(&self) -> serde_json::Value {
        let conns: Vec<ConnectionInfo> = self.inner.read().await.values().cloned().collect();
        json!({
            "total_upload": self.total_upload.load(Ordering::Relaxed),
            "total_download": self.total_download.load(Ordering::Relaxed),
            "connections": conns,
        })
    }

    async fn close_all(&self) -> usize {
        let mut map = self.inner.write().await;
        let count = map.len();
        map.clear();
        count
    }
}
