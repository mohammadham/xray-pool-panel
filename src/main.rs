mod http;
mod model;
mod parse;
mod xray;

use model::*;
use parse::parse_links_text;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub static DIRTY: AtomicBool = AtomicBool::new(false);
pub static TEST_NOW: AtomicBool = AtomicBool::new(false);
pub static REFRESH_NOW: AtomicBool = AtomicBool::new(false);

pub fn rand_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    let ok = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !ok {
        let t = now_secs();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((t.wrapping_mul(6364136223846793005).wrapping_add(i as u64)) >> 33) as u8;
        }
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

fn data_dir() -> String {
    std::env::var("XRAY_POOL_DIR").unwrap_or_else(|_| "./data".to_string())
}

pub fn save_state(a: &App) {
    let path = format!("{}/state.json", a.dir);
    if let Ok(s) = serde_json::to_string_pretty(&a.state) {
        let tmp = format!("{}.tmp", path);
        if fs::write(&tmp, s).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            let _ = fs::rename(&tmp, &path);
        }
    }
}

fn load_state(dir: &str) -> State {
    let path = format!("{}/state.json", dir);
    let mut st: State = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if st.settings.password.is_empty() {
        st.settings.password = rand_hex(8);
        eprintln!("xray-pool: generated panel password: {}", st.settings.password);
    }
    if st.next_id < 1 {
        st.next_id = 1;
    }
    let max_node = st.nodes.iter().map(|n| n.id).max().unwrap_or(0);
    if st.next_id <= max_node {
        st.next_id = max_node + 1;
    }
    if st.next_service_id < 1 {
        st.next_service_id = 1;
    }
    let max_svc = st.services.iter().map(|s| s.id).max().unwrap_or(0);
    if st.next_service_id <= max_svc {
        st.next_service_id = max_svc + 1;
    }
    st.settings.sort_mode = normalize_sort_mode(&st.settings.sort_mode).to_string();
    for s in st.services.iter_mut() {
        s.sort_mode = normalize_sort_mode(&s.sort_mode).to_string();
    }
    st
}

pub fn normalize_sort_mode(mode: &str) -> &'static str {
    match mode.trim().to_lowercase().as_str() {
        "speed" => "speed",
        "uptime" => "uptime",
        _ => "ping",
    }
}

/// Ready nodes ranked best-first for the selected metric.
/// ping: lowest latency, speed: highest download speed, uptime: longest healthy lifetime.
pub fn sort_nodes<'a>(
    nodes: &'a [Node],
    mode: &str,
    ports: &BTreeMap<u64, u16>,
) -> Vec<&'a Node> {
    let mut v: Vec<&Node> = nodes
        .iter()
        .filter(|n| n.enabled && n.status == "ok" && ports.contains_key(&n.id))
        .collect();
    match normalize_sort_mode(mode) {
        "speed" => v.sort_by(|a, b| {
            b.speed_kbps
                .cmp(&a.speed_kbps)
                .then(a.latency_ms.cmp(&b.latency_ms))
                .then(a.id.cmp(&b.id))
        }),
        "uptime" => {
            let key = |n: &Node| if n.ok_since == 0 { u64::MAX } else { n.ok_since };
            v.sort_by(|a, b| {
                key(a)
                    .cmp(&key(b))
                    .then(a.latency_ms.cmp(&b.latency_ms))
                    .then(a.id.cmp(&b.id))
            });
        }
        _ => v.sort_by(|a, b| {
            a.latency_ms
                .cmp(&b.latency_ms)
                .then(a.id.cmp(&b.id))
        }),
    }
    v
}

pub fn recompute_active(app: &mut App) {
    let ports = app.rt.ports.clone();
    let nodes = app.state.nodes.clone();
    let main_sort = normalize_sort_mode(&app.state.settings.sort_mode).to_string();
    let mut used: HashSet<u64> = HashSet::new();
    let mut main: Option<u64> = None;
    let mut svc: BTreeMap<u64, u64> = BTreeMap::new();

    let valid = |id: u64| {
        nodes
            .iter()
            .any(|n| n.id == id && n.enabled && n.status == "ok" && ports.contains_key(&n.id))
    };

    if let Some(pid) = app.state.pinned_node {
        if valid(pid) {
            main = Some(pid);
            used.insert(pid);
        } else {
            app.state.pinned_node = None;
        }
    }
    if main.is_none() {
        if let Some(n) = sort_nodes(&nodes, &main_sort, &ports)
            .into_iter()
            .find(|n| !used.contains(&n.id))
        {
            main = Some(n.id);
            used.insert(n.id);
        }
    }

    let mut services: Vec<(u64, String, bool)> = app
        .state
        .services
        .iter()
        .map(|s| {
            (
                s.id,
                normalize_sort_mode(&s.sort_mode).to_string(),
                s.enabled,
            )
        })
        .collect();
    services.sort_by_key(|x| x.0);
    for (sid, mode, enabled) in services {
        if !enabled {
            continue;
        }
        if let Some(n) = sort_nodes(&nodes, &mode, &ports)
            .into_iter()
            .find(|n| !used.contains(&n.id))
        {
            svc.insert(sid, n.id);
            used.insert(n.id);
        }
    }
    app.rt.active_id = main;
    app.rt.service_active = svc;
}

fn add_nodes_from_links(a: &mut App, links: Vec<parse::ParsedLink>, source_id: u64) -> (usize, usize) {
    let mut added = 0;
    let mut skipped = 0;
    for l in links {
        let dup = a.state.nodes.iter().any(|n| n.link == l.link)
            || a.state.removed.iter().any(|r| r.link == l.link);
        if dup {
            skipped += 1;
            continue;
        }
        let id = a.state.next_id;
        a.state.next_id += 1;
        a.state.nodes.push(Node {
            id,
            source_id,
            name: l.name,
            protocol: l.protocol,
            host: l.host,
            port: l.port,
            link: l.link,
            enabled: true,
            status: "untested".into(),
            latency_ms: 0,
            fail_count: 0,
            last_test: 0,
            last_error: String::new(),
            speed_kbps: 0,
            ok_since: 0,
        });
        added += 1;
    }
    (added, skipped)
}

pub fn add_manual_links(app: &Arc<Mutex<App>>, text: &str) -> Result<(usize, usize), String> {
    let links = parse_links_text(text);
    if links.is_empty() {
        return Err("هیچ کانفیگ معتبری پیدا نشد".into());
    }
    let mut a = app.lock().unwrap();
    let (added, skipped) = add_nodes_from_links(&mut a, links, 0);
    save_state(&a);
    drop(a);
    if added > 0 {
        DIRTY.store(true, Ordering::SeqCst);
        TEST_NOW.store(true, Ordering::SeqCst);
    }
    Ok((added, skipped))
}

pub fn refresh_source(app: &Arc<Mutex<App>>, source_id: u64) -> Result<(usize, usize), String> {
    let url = {
        let a = app.lock().unwrap();
        a.state
            .sources
            .iter()
            .find(|s| s.id == source_id)
            .map(|s| s.url.clone())
            .ok_or("source not found")?
    };
    let out = Command::new("curl")
        .args([
            "-sL",
            "--max-time",
            "40",
            "--connect-timeout",
            "10",
            "-A",
            "v2rayNG/1.8.0",
            &url,
        ])
        .output()
        .map_err(|e| format!("curl: {}", e))?;
    let now = now_secs();
    if !out.status.success() {
        let err = format!("curl exit {}", out.status.code().unwrap_or(-1));
        let mut a = app.lock().unwrap();
        if let Some(s) = a.state.sources.iter_mut().find(|s| s.id == source_id) {
            s.last_fetch = now;
            s.last_status = "error".into();
            s.last_error = err.clone();
        }
        save_state(&a);
        return Err(err);
    }
    let body = String::from_utf8_lossy(&out.stdout).to_string();
    let links = parse_links_text(&body);
    let mut a = app.lock().unwrap();
    let (added, skipped) = add_nodes_from_links(&mut a, links, source_id);
    let total = a
        .state
        .nodes
        .iter()
        .filter(|n| n.source_id == source_id)
        .count() as u32;
    if let Some(s) = a.state.sources.iter_mut().find(|s| s.id == source_id) {
        s.last_fetch = now;
        s.node_count = total;
        if total == 0 && added == 0 {
            s.last_status = "error".into();
            s.last_error = "هیچ کانفیگ پشتیبانی‌شده‌ای در سابسکرایب نبود".into();
        } else {
            s.last_status = "ok".into();
            s.last_error.clear();
        }
    }
    save_state(&a);
    drop(a);
    if added > 0 {
        DIRTY.store(true, Ordering::SeqCst);
        TEST_NOW.store(true, Ordering::SeqCst);
    }
    Ok((added, skipped))
}

pub fn spawn_refresh(app: &Arc<Mutex<App>>, source_id: u64) {
    let a = app.clone();
    std::thread::spawn(move || {
        let _ = refresh_source(&a, source_id);
    });
}

pub fn remove_node(app: &Arc<Mutex<App>>, id: u64, reason: &str) -> Result<(), String> {
    let mut a = app.lock().unwrap();
    let Some(pos) = a.state.nodes.iter().position(|n| n.id == id) else {
        return Err("نود پیدا نشد".into());
    };
    let n = a.state.nodes.remove(pos);
    a.state.removed.push(RemovedNode {
        source_id: n.source_id,
        name: n.name,
        protocol: n.protocol,
        host: n.host,
        port: n.port,
        link: n.link,
        removed_at: now_secs(),
        reason: reason.to_string(),
    });
    if a.state.pinned_node == Some(id) {
        a.state.pinned_node = None;
    }
    recompute_active(&mut a);
    save_state(&a);
    drop(a);
    DIRTY.store(true, Ordering::SeqCst);
    Ok(())
}

pub fn restore_removed(app: &Arc<Mutex<App>>, idx: usize) -> Result<(), String> {
    let mut a = app.lock().unwrap();
    if idx >= a.state.removed.len() {
        return Err("ردیف پیدا نشد".into());
    }
    let r = a.state.removed.remove(idx);
    let id = a.state.next_id;
    a.state.next_id += 1;
    a.state.nodes.push(Node {
        id,
        source_id: r.source_id,
        name: r.name,
        protocol: r.protocol,
        host: r.host,
        port: r.port,
        link: r.link,
        enabled: true,
        status: "untested".into(),
        latency_ms: 0,
        fail_count: 0,
        last_test: 0,
        last_error: String::new(),
        speed_kbps: 0,
        ok_since: 0,
    });
    save_state(&a);
    drop(a);
    DIRTY.store(true, Ordering::SeqCst);
    TEST_NOW.store(true, Ordering::SeqCst);
    Ok(())
}

pub fn unblock_removed(app: &Arc<Mutex<App>>, idx: Option<usize>) -> Result<(), String> {
    let mut a = app.lock().unwrap();
    match idx {
        Some(i) => {
            if i >= a.state.removed.len() {
                return Err("ردیف پیدا نشد".into());
            }
            a.state.removed.remove(i);
        }
        None => a.state.removed.clear(),
    }
    save_state(&a);
    Ok(())
}

pub fn set_node_enabled(app: &Arc<Mutex<App>>, id: u64, enabled: bool) -> Result<(), String> {
    let mut a = app.lock().unwrap();
    let Some(n) = a.state.nodes.iter_mut().find(|n| n.id == id) else {
        return Err("نود پیدا نشد".into());
    };
    n.enabled = enabled;
    if enabled {
        n.fail_count = 0;
        n.status = "untested".into();
        n.latency_ms = 0;
        n.speed_kbps = 0;
        n.ok_since = 0;
        n.last_error.clear();
    }
    if !enabled && a.state.pinned_node == Some(id) {
        a.state.pinned_node = None;
    }
    recompute_active(&mut a);
    save_state(&a);
    drop(a);
    DIRTY.store(true, Ordering::SeqCst);
    if enabled {
        TEST_NOW.store(true, Ordering::SeqCst);
    }
    Ok(())
}

pub fn delete_source(app: &Arc<Mutex<App>>, sid: u64) -> Result<(), String> {
    let mut a = app.lock().unwrap();
    let before = a.state.sources.len();
    a.state.sources.retain(|s| s.id != sid);
    if before == a.state.sources.len() {
        return Err("سابسکرایب پیدا نشد".into());
    }
    let had_nodes = a.state.nodes.iter().any(|n| n.source_id == sid);
    a.state.nodes.retain(|n| n.source_id != sid);
    if let Some(pid) = a.state.pinned_node {
        if !a.state.nodes.iter().any(|n| n.id == pid) {
            a.state.pinned_node = None;
        }
    }
    recompute_active(&mut a);
    save_state(&a);
    drop(a);
    if had_nodes {
        DIRTY.store(true, Ordering::SeqCst);
    }
    Ok(())
}

pub fn select_node(app: &Arc<Mutex<App>>, id: Option<u64>) -> Result<(), String> {
    let mut a = app.lock().unwrap();
    match id {
        Some(nid) => {
            let exists = a
                .state
                .nodes
                .iter()
                .any(|n| n.id == nid && n.enabled && n.status == "ok");
            if !exists {
                return Err("این نود در دسترس نیست".into());
            }
            a.state.pinned_node = Some(nid);
        }
        None => a.state.pinned_node = None,
    }
    recompute_active(&mut a);
    save_state(&a);
    Ok(())
}

fn parse_listen_port(addr: &str) -> Option<u16> {
    addr.rsplit_once(':').and_then(|(_, p)| p.trim().parse().ok())
}

fn port_reserved(a: &App, port: u16, exclude_service: Option<u64>) -> bool {
    if port < 1024 {
        return true;
    }
    if (23000..=23400).contains(&port) {
        return true;
    }
    if matches!(port, 1080 | 8787) {
        return true;
    }
    if parse_listen_port(&a.state.settings.listen) == Some(port) {
        return true;
    }
    if parse_listen_port(&a.state.settings.panel_listen) == Some(port) {
        return true;
    }
    a.state
        .services
        .iter()
        .any(|s| s.port == port && Some(s.id) != exclude_service)
}

fn next_free_service_port(a: &App) -> Option<u16> {
    (1081..=20000).find(|p| !port_reserved(a, *p, None))
}

pub fn create_service(
    app: &Arc<Mutex<App>>,
    name: &str,
    port: Option<u16>,
    sort_mode: &str,
) -> Result<u64, String> {
    let mut a = app.lock().unwrap();
    let port = match port {
        Some(p) if p > 0 => p,
        _ => next_free_service_port(&a).ok_or("پورت داخلی آزادی پیدا نشد")?,
    };
    if port_reserved(&a, port, None) {
        return Err(format!("پورت داخلی {} رزرو شده یا تکراری است", port));
    }
    let id = a.state.next_service_id.max(1);
    a.state.next_service_id = id + 1;
    let name = name.trim();
    let name = if name.is_empty() {
        format!("سرویس {}", id)
    } else {
        name.to_string()
    };
    a.state.services.push(ProxyService {
        id,
        name,
        port,
        enabled: true,
        sort_mode: normalize_sort_mode(sort_mode).to_string(),
    });
    recompute_active(&mut a);
    save_state(&a);
    Ok(id)
}

pub fn update_service(
    app: &Arc<Mutex<App>>,
    id: u64,
    patch: &serde_json::Value,
) -> Result<(), String> {
    let mut a = app.lock().unwrap();
    let Some(pos) = a.state.services.iter().position(|s| s.id == id) else {
        return Err("سرویس پیدا نشد".into());
    };
    if let Some(v) = patch.get("name").and_then(|x| x.as_str()) {
        let v = v.trim();
        if !v.is_empty() {
            a.state.services[pos].name = v.to_string();
        }
    }
    if let Some(v) = patch.get("sort_mode").and_then(|x| x.as_str()) {
        a.state.services[pos].sort_mode = normalize_sort_mode(v).to_string();
    }
    if let Some(v) = patch.get("enabled").and_then(|x| x.as_bool()) {
        a.state.services[pos].enabled = v;
    }
    if let Some(v) = patch.get("port").and_then(|x| x.as_u64()) {
        if v > 0 && v <= 65535 {
            let p = v as u16;
            let current = a.state.services[pos].port;
            if p != current && port_reserved(&a, p, Some(id)) {
                return Err(format!("پورت داخلی {} رزرو شده یا تکراری است", p));
            }
            a.state.services[pos].port = p;
        }
    }
    recompute_active(&mut a);
    save_state(&a);
    Ok(())
}

pub fn delete_service(app: &Arc<Mutex<App>>, id: u64) -> Result<(), String> {
    let mut a = app.lock().unwrap();
    let before = a.state.services.len();
    a.state.services.retain(|s| s.id != id);
    if before == a.state.services.len() {
        return Err("سرویس پیدا نشد".into());
    }
    a.rt.service_active.remove(&id);
    recompute_active(&mut a);
    save_state(&a);
    Ok(())
}

fn probe(port: u16, url: &str, timeout: u64) -> Result<u64, String> {
    let ct = timeout.min(5).to_string();
    let mt = timeout.to_string();
    let proxy = format!("127.0.0.1:{}", port);
    let out = Command::new("curl")
        .args([
            "-s",
            "-o",
            "/dev/null",
            "--max-time",
            &mt,
            "--connect-timeout",
            &ct,
            "-w",
            "%{http_code} %{time_total}",
            "--socks5-hostname",
            &proxy,
            url,
        ])
        .output()
        .map_err(|e| format!("curl: {}", e))?;
    if !out.status.success() {
        let code = out.status.code().unwrap_or(-1);
        let msg = match code {
            5 | 6 => "dns error",
            7 => "connect failed",
            28 => "timeout",
            35 | 51 | 60 => "tls error",
            52 | 56 => "connection reset",
            _ => "failed",
        };
        return Err(format!("{} (curl {})", msg, code));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut it = text.split_whitespace();
    let http = it.next().unwrap_or("000");
    let t: f64 = it.next().unwrap_or("0").parse().unwrap_or(0.0);
    if http == "000" {
        return Err("no response".into());
    }
    Ok((t * 1000.0).round() as u64)
}

fn speed_probe(port: u16, url: &str, timeout: u64) -> Result<u64, String> {
    let ct = timeout.min(5).to_string();
    let mt = timeout.to_string();
    let proxy = format!("127.0.0.1:{}", port);
    let out = Command::new("curl")
        .args([
            "-sL",
            "-o",
            "/dev/null",
            "--max-time",
            &mt,
            "--connect-timeout",
            &ct,
            "-w",
            "%{http_code} %{speed_download}",
            "--socks5-hostname",
            &proxy,
            url,
        ])
        .output()
        .map_err(|e| format!("curl: {}", e))?;
    if !out.status.success() {
        return Err(format!("curl {}", out.status.code().unwrap_or(-1)));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut it = text.split_whitespace();
    let http = it.next().unwrap_or("000");
    let speed: f64 = it.next().unwrap_or("0").parse().unwrap_or(0.0);
    if !http.starts_with('2') || speed <= 0.0 {
        return Err("no speed".into());
    }
    Ok((speed / 1024.0).round() as u64)
}

fn parallel_map<T, R, F>(items: &[T], workers: usize, f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    use std::sync::atomic::AtomicUsize;
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    let next = AtomicUsize::new(0);
    let f = &f;
    let results = &results;
    let next = &next;
    std::thread::scope(|s| {
        for _ in 0..workers.max(1).min(items.len().max(1)) {
            s.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= items.len() {
                    break;
                }
                let r = f(&items[i]);
                results.lock().unwrap()[i] = Some(r);
            });
        }
    });
    let out: Vec<R> = {
        let mut guard = results.lock().unwrap();
        guard.drain(..).map(|x| x.unwrap()).collect()
    };
    out
}

fn run_test_cycle(app: &Arc<Mutex<App>>) {
    let (jobs, url, timeout, speed_url, speed_enabled): (
        Vec<(u64, u16)>,
        String,
        u64,
        String,
        bool,
    ) = {
        let a = app.lock().unwrap();
        let url = a.state.settings.test_url.clone();
        let timeout = a.state.settings.test_timeout_sec.max(2);
        let jobs: Vec<(u64, u16)> = a
            .state
            .nodes
            .iter()
            .filter(|n| n.enabled)
            .filter_map(|n| a.rt.ports.get(&n.id).map(|p| (n.id, *p)))
            .collect();
        (
            jobs,
            url,
            timeout,
            a.state.settings.speed_test_url.clone(),
            a.state.settings.speed_test_enabled,
        )
    };
    if jobs.is_empty() {
        let mut a = app.lock().unwrap();
        if !a.state.nodes.iter().any(|n| n.enabled) {
            a.rt.last_test_cycle = now_secs();
        }
        return;
    }
    let results: Vec<(u64, Result<u64, String>)> =
        parallel_map(&jobs, 8, |(id, port)| (*id, probe(*port, &url, timeout)));

    let port_map: BTreeMap<u64, u16> = jobs.iter().cloned().collect();
    let mut speed_jobs: Vec<(u64, u16)> = Vec::new();
    let mut changed_config = false;
    let want_speed;
    {
        let mut a = app.lock().unwrap();
        let now = now_secs();
        let threshold = a.state.settings.fail_threshold.max(1);
        for (id, res) in results {
            let Some(pos) = a.state.nodes.iter().position(|n| n.id == id) else {
                continue;
            };
            match res {
                Ok(ms) => {
                    let n = &mut a.state.nodes[pos];
                    if n.status != "ok" || n.ok_since == 0 {
                        n.ok_since = now;
                    }
                    n.status = "ok".into();
                    n.latency_ms = ms;
                    n.fail_count = 0;
                    n.last_test = now;
                    n.last_error.clear();
                    if let Some(p) = port_map.get(&id) {
                        speed_jobs.push((id, *p));
                    }
                }
                Err(e) => {
                    let n = &mut a.state.nodes[pos];
                    n.status = "fail".into();
                    n.fail_count += 1;
                    n.last_test = now;
                    n.last_error = e;
                    n.ok_since = 0;
                    n.speed_kbps = 0;
                }
            }
            if a.state.nodes[pos].fail_count >= threshold {
                let n = a.state.nodes.remove(pos);
                eprintln!(
                    "xray-pool: removing node '{}' after {} failures",
                    n.name, threshold
                );
                a.state.removed.push(RemovedNode {
                    source_id: n.source_id,
                    name: n.name,
                    protocol: n.protocol,
                    host: n.host,
                    port: n.port,
                    link: n.link,
                    removed_at: now,
                    reason: format!("{} تست ناموفق پشت سر هم", threshold),
                });
                if a.state.pinned_node == Some(n.id) {
                    a.state.pinned_node = None;
                }
                changed_config = true;
            }
        }
        a.rt.last_test_cycle = now;
        want_speed = speed_enabled
            && !changed_config
            && !speed_jobs.is_empty()
            && (speed_url.starts_with("http://") || speed_url.starts_with("https://"));
        if !want_speed {
            recompute_active(&mut a);
            save_state(&a);
        }
        drop(a);
        if changed_config {
            DIRTY.store(true, Ordering::SeqCst);
        }
    }

    if want_speed {
        let speed_results: Vec<(u64, Result<u64, String>)> =
            parallel_map(&speed_jobs, 8, |(id, port)| {
                (*id, speed_probe(*port, &speed_url, timeout))
            });
        let mut a = app.lock().unwrap();
        for (id, res) in speed_results {
            if let Ok(kbps) = res {
                if let Some(n) = a.state.nodes.iter_mut().find(|n| n.id == id) {
                    if n.status == "ok" {
                        n.speed_kbps = kbps;
                    }
                }
            }
        }
        a.rt.last_test_cycle = now_secs();
        recompute_active(&mut a);
        save_state(&a);
    }
}

fn run_tester(app: Arc<Mutex<App>>) {
    loop {
        let now = now_secs();
        let (interval, due) = {
            let a = app.lock().unwrap();
            let iv = a.state.settings.test_interval_sec.max(5);
            let due = a.rt.last_test_cycle == 0 || now.saturating_sub(a.rt.last_test_cycle) >= iv;
            (iv, due)
        };
        let _ = interval;
        if TEST_NOW.swap(false, Ordering::SeqCst) || due {
            run_test_cycle(&app);
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

fn run_subs(app: Arc<Mutex<App>>) {
    loop {
        let now = now_secs();
        let (ids, due) = {
            let a = app.lock().unwrap();
            let hours = a.state.settings.sub_refresh_hours.max(1);
            let due =
                a.rt.last_sub_refresh == 0 || now.saturating_sub(a.rt.last_sub_refresh) >= hours * 3600;
            let ids: Vec<u64> = a
                .state
                .sources
                .iter()
                .filter(|s| s.enabled)
                .map(|s| s.id)
                .collect();
            (ids, due)
        };
        if REFRESH_NOW.swap(false, Ordering::SeqCst) || due {
            for id in ids {
                let _ = refresh_source(&app, id);
            }
            let mut a = app.lock().unwrap();
            a.rt.last_sub_refresh = now_secs();
            save_state(&a);
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

fn handle_conn(down: TcpStream, app: Arc<Mutex<App>>, service_id: u64) {
    let port = {
        let a = app.lock().unwrap();
        let node_id = if service_id == 0 {
            a.rt.active_id
        } else {
            a.rt.service_active.get(&service_id).copied()
        };
        node_id.and_then(|id| a.rt.ports.get(&id).copied())
    };
    let Some(port) = port else {
        return;
    };
    let Ok(up) = TcpStream::connect(("127.0.0.1", port)) else {
        return;
    };
    let _ = down.set_nodelay(true);
    let _ = up.set_nodelay(true);
    let (Ok(mut d_r), Ok(mut d_w), Ok(mut u_r), Ok(mut u_w)) = (
        down.try_clone(),
        down.try_clone(),
        up.try_clone(),
        up.try_clone(),
    ) else {
        return;
    };
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut d_r, &mut u_w);
        let _ = u_w.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut u_r, &mut d_w);
    let _ = d_w.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

struct RelayEntry {
    stop: Arc<AtomicBool>,
    service_id: u64,
}

fn spawn_relay(app: Arc<Mutex<App>>, addr: String, service_id: u64) -> RelayEntry {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let addr2 = addr.clone();
    std::thread::spawn(move || loop {
        if stop2.load(Ordering::SeqCst) {
            break;
        }
        let listener = match TcpListener::bind(&addr2) {
            Ok(l) => {
                app.lock().unwrap().rt.relay_errors.remove(&addr2);
                l
            }
            Err(e) => {
                app.lock()
                    .unwrap()
                    .rt
                    .relay_errors
                    .insert(addr2.clone(), format!("bind {} failed: {}", addr2, e));
                for _ in 0..20 {
                    if stop2.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                continue;
            }
        };
        let _ = listener.set_nonblocking(true);
        loop {
            if stop2.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let app2 = app.clone();
                    std::thread::spawn(move || handle_conn(stream, app2, service_id));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        app.lock().unwrap().rt.relay_errors.remove(&addr2);
    });
    RelayEntry { stop, service_id }
}

fn run_relay(app: Arc<Mutex<App>>) {
    let mut running: BTreeMap<String, RelayEntry> = BTreeMap::new();
    loop {
        let (main_listen, services): (String, Vec<(u64, u16, bool)>) = {
            let a = app.lock().unwrap();
            (
                a.state.settings.listen.clone(),
                a.state
                    .services
                    .iter()
                    .map(|s| (s.id, s.port, s.enabled))
                    .collect(),
            )
        };
        let mut desired: BTreeMap<String, u64> = BTreeMap::new();
        desired.insert(main_listen, 0);
        for (id, port, enabled) in services {
            if enabled {
                desired.insert(format!("127.0.0.1:{}", port), id);
            }
        }
        let to_remove: Vec<String> = running
            .iter()
            .filter(|(addr, e)| desired.get(*addr) != Some(&e.service_id))
            .map(|(addr, _)| addr.clone())
            .collect();
        for addr in to_remove {
            if let Some(e) = running.remove(&addr) {
                e.stop.store(true, Ordering::SeqCst);
            }
            app.lock().unwrap().rt.relay_errors.remove(&addr);
        }
        for (addr, sid) in desired {
            if !running.contains_key(&addr) {
                let entry = spawn_relay(app.clone(), addr.clone(), sid);
                running.insert(addr, entry);
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn main() {
    let dir = data_dir();
    let _ = fs::create_dir_all(&dir);
    let state = load_state(&dir);
    let panel = state.settings.panel_listen.clone();
    let listen = state.settings.listen.clone();
    let app = Arc::new(Mutex::new(App {
        state,
        rt: Runtime::default(),
        tokens: Default::default(),
        dir: dir.clone(),
    }));
    {
        let a = app.lock().unwrap();
        save_state(&a);
    }
    DIRTY.store(true, Ordering::SeqCst);
    eprintln!(
        "xray-pool: starting (panel http://{}, socks {}, dir {})",
        panel, listen, dir
    );

    let app_m = app.clone();
    let dir_m = dir.clone();
    std::thread::spawn(move || xray::run_manager(app_m, dir_m));

    let app_t = app.clone();
    std::thread::spawn(move || run_tester(app_t));

    let app_s = app.clone();
    std::thread::spawn(move || run_subs(app_s));

    let app_r = app.clone();
    std::thread::spawn(move || run_relay(app_r));

    http::run_http(app, dir);
}
