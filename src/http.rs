use crate::model::*;
use crate::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const INDEX_HTML: &str = include_str!("../web/index.html");

struct Req {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn find_hdr_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_req(stream: &mut TcpStream) -> Option<Req> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_hdr_end(&buf) {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 128 * 1024 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_uppercase();
    let path = parts.next()?.split('?').next()?.to_string();
    let mut headers = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(1024 * 1024);
    let mut body = buf[header_end..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(len);
    Some(Req {
        method,
        path,
        headers,
        body,
    })
}

fn respond(stream: &mut TcpStream, status: u16, ctype: &str, body: &[u8], extra: &[String]) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n",
        status,
        reason,
        ctype,
        body.len()
    );
    for h in extra {
        head.push_str(h);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn json_resp(stream: &mut TcpStream, status: u16, v: Value, extra: &[String]) {
    let body = serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec());
    respond(
        stream,
        status,
        "application/json; charset=utf-8",
        &body,
        extra,
    );
}

fn body_json(req: &Req) -> Value {
    serde_json::from_slice(&req.body).unwrap_or(Value::Null)
}

fn token_from_req(req: &Req) -> Option<String> {
    let cookie = req.headers.get("cookie")?;
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("xp_session=") {
            return Some(v.to_string());
        }
    }
    None
}

fn is_auth(a: &App, req: &Req) -> bool {
    if let Some(t) = token_from_req(req) {
        if let Some(exp) = a.tokens.get(&t) {
            return *exp > now_secs();
        }
    }
    false
}

fn node_brief(a: &App, id: u64) -> Option<Value> {
    a.state.nodes.iter().find(|n| n.id == id).map(|n| {
        json!({
            "id": n.id, "name": n.name, "latency_ms": n.latency_ms,
            "speed_kbps": n.speed_kbps, "protocol": n.protocol,
            "host": n.host, "port": n.port
        })
    })
}

fn state_json(a: &App) -> Value {
    let now = now_secs();
    let active = a
        .rt
        .active_id
        .and_then(|id| a.state.nodes.iter().find(|n| n.id == id))
        .map(|n| {
            json!({
                "id": n.id, "name": n.name, "latency_ms": n.latency_ms,
                "speed_kbps": n.speed_kbps, "protocol": n.protocol,
                "host": n.host, "port": n.port,
                "pinned": a.state.pinned_node == Some(n.id)
            })
        });
    let nodes: Vec<Value> = a
        .state
        .nodes
        .iter()
        .map(|n| {
            let uptime = if n.status == "ok" && n.ok_since > 0 {
                now.saturating_sub(n.ok_since)
            } else {
                0
            };
            json!({
                "id": n.id, "source_id": n.source_id, "name": n.name, "protocol": n.protocol,
                "host": n.host, "port": n.port, "enabled": n.enabled, "status": n.status,
                "latency_ms": n.latency_ms, "speed_kbps": n.speed_kbps, "ok_since": n.ok_since,
                "uptime_sec": uptime, "fail_count": n.fail_count, "last_test": n.last_test,
                "last_error": n.last_error, "in_config": a.rt.ports.contains_key(&n.id),
                "active": a.rt.active_id == Some(n.id), "pinned": a.state.pinned_node == Some(n.id)
            })
        })
        .collect();
    let sources: Vec<Value> = a
        .state
        .sources
        .iter()
        .map(|s| {
            json!({
                "id": s.id, "name": s.name, "url": s.url, "enabled": s.enabled,
                "last_fetch": s.last_fetch, "last_status": s.last_status,
                "last_error": s.last_error, "node_count": s.node_count
            })
        })
        .collect();
    let removed: Vec<Value> = a
        .state
        .removed
        .iter()
        .enumerate()
        .map(|(i, r)| {
            json!({
                "idx": i, "name": r.name, "protocol": r.protocol, "host": r.host,
                "port": r.port, "removed_at": r.removed_at, "reason": r.reason
            })
        })
        .collect();
    let services: Vec<Value> = a
        .state
        .services
        .iter()
        .map(|sv| {
            let addr = format!("127.0.0.1:{}", sv.port);
            let assigned = a
                .rt
                .service_active
                .get(&sv.id)
                .and_then(|nid| node_brief(a, *nid));
            let err = a.rt.relay_errors.get(&addr).cloned().unwrap_or_default();
            json!({
                "id": sv.id, "name": sv.name, "port": sv.port, "enabled": sv.enabled,
                "sort_mode": normalize_sort_mode(&sv.sort_mode),
                "listen": addr, "active": assigned,
                "listening": sv.enabled && err.is_empty(), "error": err
            })
        })
        .collect();
    let s = &a.state.settings;
    json!({
        "active": active,
        "pinned": a.state.pinned_node,
        "xray": {
            "running": a.rt.xray_running, "pid": a.rt.xray_pid,
            "error": a.rt.xray_error, "config_nodes": a.rt.ports.len()
        },
        "relay": {
            "listen": s.listen,
            "error": a.rt.relay_errors.get(&s.listen).cloned().unwrap_or_default()
        },
        "settings": {
            "test_url": s.test_url, "test_interval_sec": s.test_interval_sec,
            "fail_threshold": s.fail_threshold, "test_timeout_sec": s.test_timeout_sec,
            "sub_refresh_hours": s.sub_refresh_hours, "listen": s.listen,
            "panel_listen": s.panel_listen, "sort_mode": normalize_sort_mode(&s.sort_mode),
            "speed_test_url": s.speed_test_url, "speed_test_enabled": s.speed_test_enabled
        },
        "sources": sources,
        "nodes": nodes,
        "removed": removed,
        "services": services,
        "last_test_cycle": a.rt.last_test_cycle,
        "last_sub_refresh": a.rt.last_sub_refresh,
        "now": now
    })
}

fn handle(mut stream: TcpStream, app: Arc<Mutex<App>>, _dir: String) {
    let Some(req) = read_req(&mut stream) else {
        return;
    };
    let segs: Vec<String> = req
        .path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    let seg: Vec<&str> = segs.iter().map(|s| s.as_str()).collect();

    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
        return respond(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes(),
            &[],
        );
    }

    if req.method == "POST" && seg.as_slice() == ["api", "login"] {
        let v = body_json(&req);
        let pw = v.get("password").and_then(|x| x.as_str()).unwrap_or("");
        let (ok, secure) = {
            let a = app.lock().unwrap();
            let secure = req
                .headers
                .get("x-forwarded-proto")
                .map(|s| s == "https")
                .unwrap_or(false);
            (a.state.settings.password == pw, secure)
        };
        if !ok {
            std::thread::sleep(Duration::from_millis(600));
            return json_resp(
                &mut stream,
                401,
                json!({"error": "رمز اشتباه است"}),
                &[],
            );
        }
        let token = rand_hex(24);
        let exp = now_secs() + 7 * 86400;
        app.lock().unwrap().tokens.insert(token.clone(), exp);
        let mut cookie = format!(
            "xp_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800",
            token
        );
        if secure {
            cookie.push_str("; Secure");
        }
        return json_resp(
            &mut stream,
            200,
            json!({"ok": true}),
            &[format!("Set-Cookie: {}", cookie)],
        );
    }

    if req.method == "POST" && seg.as_slice() == ["api", "logout"] {
        if let Some(t) = token_from_req(&req) {
            app.lock().unwrap().tokens.remove(&t);
        }
        return json_resp(
            &mut stream,
            200,
            json!({"ok": true}),
            &[format!(
                "Set-Cookie: xp_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
            )],
        );
    }

    let authed = {
        let a = app.lock().unwrap();
        is_auth(&a, &req)
    };
    if !authed {
        return json_resp(
            &mut stream,
            401,
            json!({"error": "unauthorized"}),
            &[],
        );
    }

    match (req.method.as_str(), seg.as_slice()) {
        ("GET", ["api", "state"]) => {
            let a = app.lock().unwrap();
            json_resp(&mut stream, 200, state_json(&a), &[]);
        }
        ("POST", ["api", "links"]) => {
            let v = body_json(&req);
            let text = v.get("text").and_then(|x| x.as_str()).unwrap_or("");
            match add_manual_links(&app, text) {
                Ok((added, skipped)) => json_resp(
                    &mut stream,
                    200,
                    json!({"ok": true, "added": added, "skipped": skipped}),
                    &[],
                ),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("POST", ["api", "sources"]) => {
            let v = body_json(&req);
            let url = v
                .get("url")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return json_resp(
                    &mut stream,
                    400,
                    json!({"error": "آدرس سابسکرایب باید با http یا https شروع شود"}),
                    &[],
                );
            }
            let name = v
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let name = if name.is_empty() {
                format!("سابسکرایب {}", now_secs())
            } else {
                name
            };
            let id = {
                let mut a = app.lock().unwrap();
                let id = a.state.next_id;
                a.state.next_id += 1;
                a.state.sources.push(Source {
                    id,
                    name,
                    url,
                    enabled: true,
                    last_fetch: 0,
                    last_status: String::new(),
                    last_error: String::new(),
                    node_count: 0,
                });
                save_state(&a);
                id
            };
            spawn_refresh(&app, id);
            json_resp(&mut stream, 200, json!({"ok": true, "id": id}), &[]);
        }
        ("POST", ["api", "sources", id, "refresh"]) => {
            if let Ok(id) = id.parse::<u64>() {
                spawn_refresh(&app, id);
                json_resp(&mut stream, 200, json!({"ok": true}), &[]);
            } else {
                json_resp(&mut stream, 400, json!({"error": "bad id"}), &[]);
            }
        }
        ("DELETE", ["api", "sources", id]) => {
            let res = id
                .parse::<u64>()
                .map_err(|_| "bad id".to_string())
                .and_then(|id| delete_source(&app, id));
            match res {
                Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("POST", ["api", "nodes", id, "enable"]) => {
            let enabled = body_json(&req)
                .get("enabled")
                .and_then(|x| x.as_bool())
                .unwrap_or(true);
            let res = id
                .parse::<u64>()
                .map_err(|_| "bad id".to_string())
                .and_then(|id| set_node_enabled(&app, id, enabled));
            match res {
                Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("DELETE", ["api", "nodes", id]) => {
            let res = id
                .parse::<u64>()
                .map_err(|_| "bad id".to_string())
                .and_then(|id| remove_node(&app, id, "حذف دستی"));
            match res {
                Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("POST", ["api", "removed", idx, "restore"]) => {
            let res = idx
                .parse::<usize>()
                .map_err(|_| "bad index".to_string())
                .and_then(|i| restore_removed(&app, i));
            match res {
                Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("DELETE", ["api", "removed", idx]) => {
            let res = idx
                .parse::<usize>()
                .map_err(|_| "bad index".to_string())
                .and_then(|i| unblock_removed(&app, Some(i)));
            match res {
                Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("DELETE", ["api", "removed"]) => match unblock_removed(&app, None) {
            Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
            Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
        },
        ("POST", ["api", "services"]) => {
            let v = body_json(&req);
            let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let port = v.get("port").and_then(|x| {
                x.as_u64()
                    .or_else(|| x.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            });
            let port = match port {
                Some(p) if p > 65535 => {
                    return json_resp(
                        &mut stream,
                        400,
                        json!({"error": "پورت داخلی نامعتبر است"}),
                        &[],
                    );
                }
                Some(p) => Some(p as u16),
                None => None,
            };
            let sort = v.get("sort_mode").and_then(|x| x.as_str()).unwrap_or("ping");
            match create_service(&app, name, port, sort) {
                Ok(id) => json_resp(&mut stream, 200, json!({"ok": true, "id": id}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("POST", ["api", "services", id]) => {
            let res = id
                .parse::<u64>()
                .map_err(|_| "bad id".to_string())
                .and_then(|id| update_service(&app, id, &body_json(&req)));
            match res {
                Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("DELETE", ["api", "services", id]) => {
            let res = id
                .parse::<u64>()
                .map_err(|_| "bad id".to_string())
                .and_then(|id| delete_service(&app, id));
            match res {
                Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("POST", ["api", "test"]) => {
            TEST_NOW.store(true, Ordering::SeqCst);
            json_resp(&mut stream, 200, json!({"ok": true}), &[]);
        }
        ("POST", ["api", "select"]) => {
            let v = body_json(&req);
            let id = v.get("id").and_then(|x| x.as_u64());
            match select_node(&app, id) {
                Ok(()) => json_resp(&mut stream, 200, json!({"ok": true}), &[]),
                Err(e) => json_resp(&mut stream, 400, json!({"error": e}), &[]),
            }
        }
        ("POST", ["api", "settings"]) => {
            let v = body_json(&req);
            let mut a = app.lock().unwrap();
            let s = &mut a.state.settings;
            if let Some(x) = v.get("test_url").and_then(|x| x.as_str()) {
                let x = x.trim();
                if x.starts_with("http://") || x.starts_with("https://") {
                    s.test_url = x.to_string();
                }
            }
            if let Some(x) = v.get("test_interval_sec").and_then(|x| x.as_u64()) {
                s.test_interval_sec = x.clamp(10, 86400);
            }
            if let Some(x) = v.get("fail_threshold").and_then(|x| x.as_u64()) {
                s.fail_threshold = x.clamp(1, 100) as u32;
            }
            if let Some(x) = v.get("test_timeout_sec").and_then(|x| x.as_u64()) {
                s.test_timeout_sec = x.clamp(2, 60);
            }
            if let Some(x) = v.get("sub_refresh_hours").and_then(|x| x.as_u64()) {
                s.sub_refresh_hours = x.clamp(1, 168);
            }
            if let Some(x) = v.get("sort_mode").and_then(|x| x.as_str()) {
                s.sort_mode = normalize_sort_mode(x).to_string();
            }
            if let Some(x) = v.get("speed_test_url").and_then(|x| x.as_str()) {
                let x = x.trim();
                if x.starts_with("http://") || x.starts_with("https://") {
                    s.speed_test_url = x.to_string();
                }
            }
            if let Some(x) = v.get("speed_test_enabled").and_then(|x| x.as_bool()) {
                s.speed_test_enabled = x;
            }
            recompute_active(&mut a);
            save_state(&a);
            json_resp(&mut stream, 200, json!({"ok": true}), &[]);
        }
        ("POST", ["api", "password"]) => {
            let v = body_json(&req);
            let old = v.get("old").and_then(|x| x.as_str()).unwrap_or("");
            let new = v.get("new").and_then(|x| x.as_str()).unwrap_or("");
            if new.len() < 6 {
                return json_resp(
                    &mut stream,
                    400,
                    json!({"error": "رمز جدید باید حداقل ۶ کاراکتر باشد"}),
                    &[],
                );
            }
            let mut a = app.lock().unwrap();
            if a.state.settings.password != old {
                return json_resp(
                    &mut stream,
                    400,
                    json!({"error": "رمز فعلی اشتباه است"}),
                    &[],
                );
            }
            a.state.settings.password = new.to_string();
            a.tokens.clear();
            save_state(&a);
            json_resp(&mut stream, 200, json!({"ok": true}), &[]);
        }
        _ => json_resp(&mut stream, 404, json!({"error": "not found"}), &[]),
    }
}

pub fn run_http(app: Arc<Mutex<App>>, dir: String) {
    loop {
        let addr = { app.lock().unwrap().state.settings.panel_listen.clone() };
        match TcpListener::bind(&addr) {
            Ok(listener) => {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else {
                        continue;
                    };
                    let app2 = app.clone();
                    let dir2 = dir.clone();
                    std::thread::spawn(move || handle(stream, app2, dir2));
                }
            }
            Err(e) => {
                eprintln!(
                    "xray-pool: panel bind {} failed: {} (retry in 5s)",
                    addr, e
                );
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}
