use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Settings {
    pub listen: String,
    pub panel_listen: String,
    pub test_url: String,
    pub test_interval_sec: u64,
    pub fail_threshold: u32,
    pub test_timeout_sec: u64,
    pub sub_refresh_hours: u64,
    pub password: String,
    pub sort_mode: String,
    pub speed_test_url: String,
    pub speed_test_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            listen: "127.0.0.1:1080".into(),
            panel_listen: "127.0.0.1:8787".into(),
            test_url: "https://cp.cloudflare.com/generate_204".into(),
            test_interval_sec: 60,
            fail_threshold: 3,
            test_timeout_sec: 8,
            sub_refresh_hours: 6,
            password: String::new(),
            sort_mode: "ping".into(),
            speed_test_url: "https://speed.cloudflare.com/__down?bytes=16384".into(),
            speed_test_enabled: true,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Source {
    pub id: u64,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    #[serde(default)]
    pub last_fetch: u64,
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub node_count: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Node {
    pub id: u64,
    #[serde(default)]
    pub source_id: u64,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub link: String,
    pub enabled: bool,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub fail_count: u32,
    #[serde(default)]
    pub last_test: u64,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub speed_kbps: u64,
    #[serde(default)]
    pub ok_since: u64,
}

fn default_status() -> String {
    "untested".into()
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RemovedNode {
    #[serde(default)]
    pub source_id: u64,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub link: String,
    pub removed_at: u64,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProxyService {
    pub id: u64,
    pub name: String,
    pub port: u16,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_sort_mode")]
    pub sort_mode: String,
}

fn default_enabled() -> bool {
    true
}

fn default_sort_mode() -> String {
    "ping".into()
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct State {
    #[serde(default)]
    pub settings: Settings,
    #[serde(default = "one")]
    pub next_id: u64,
    #[serde(default = "one")]
    pub next_service_id: u64,
    #[serde(default)]
    pub sources: Vec<Source>,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub removed: Vec<RemovedNode>,
    #[serde(default)]
    pub services: Vec<ProxyService>,
    #[serde(default)]
    pub pinned_node: Option<u64>,
}

fn one() -> u64 {
    1
}

impl Default for State {
    fn default() -> Self {
        State {
            settings: Settings::default(),
            next_id: 1,
            next_service_id: 1,
            sources: vec![],
            nodes: vec![],
            removed: vec![],
            services: vec![],
            pinned_node: None,
        }
    }
}

#[derive(Default, Clone, Debug)]
pub struct Runtime {
    pub xray_running: bool,
    pub xray_pid: u32,
    pub xray_error: String,
    pub ports: std::collections::BTreeMap<u64, u16>,
    pub active_id: Option<u64>,
    pub service_active: std::collections::BTreeMap<u64, u64>,
    pub relay_errors: std::collections::BTreeMap<String, String>,
    pub last_test_cycle: u64,
    pub last_sub_refresh: u64,
}

pub struct App {
    pub state: State,
    pub rt: Runtime,
    pub tokens: std::collections::HashMap<String, u64>,
    pub dir: String,
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
