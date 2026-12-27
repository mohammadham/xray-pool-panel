use crate::model::Node;
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for c in input.chars() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '=' => break,
            c if c.is_whitespace() => continue,
            _ => return None,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        m.insert(pct_decode(k).to_lowercase(), pct_decode(v));
    }
    m
}

fn split_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.split('/').next()?;
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_string(), p.parse().ok()?));
    }
    let (h, p) = s.rsplit_once(':')?;
    if h.is_empty() {
        return None;
    }
    Some((h.to_string(), p.parse().ok()?))
}

#[derive(Clone, Debug)]
pub struct ParsedLink {
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub link: String,
}

struct HostParts {
    user: String,
    host: String,
    port: u16,
    q: HashMap<String, String>,
}

fn host_parts(link: &str) -> Option<HostParts> {
    let rest = link.split_once("://")?.1;
    let before_frag = rest.split('#').next().unwrap_or(rest);
    let (main, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, parse_query(b)),
        None => (before_frag, HashMap::new()),
    };
    let (userinfo, hostport) = main.rsplit_once('@')?;
    let (host, port) = split_host_port(hostport)?;
    Some(HostParts {
        user: pct_decode(userinfo),
        host: pct_decode(&host),
        port,
        q: query,
    })
}

fn vless_without_encryption(q: &HashMap<String, String>) -> bool {
    let sec = q.get("security").map(|s| s.to_lowercase()).unwrap_or_default();
    let encrypted = sec == "tls" || sec == "reality";
    !encrypted
}

fn parse_host_link(link: &str, scheme: &str) -> Option<ParsedLink> {
    let p = host_parts(link)?;
    if p.user.is_empty() || p.host.is_empty() || p.port == 0 {
        return None;
    }
    if scheme == "vless" {
        let sec = p.q.get("security").map(|s| s.to_lowercase()).unwrap_or_default();
        if sec == "reality" && p.q.get("pbk").map(|s| s.is_empty()).unwrap_or(true) {
            return None;
        }
        if vless_without_encryption(&p.q) {
            return None;
        }
    }
    let rest = link.split_once("://")?.1;
    let frag = rest
        .split_once('#')
        .map(|(_, f)| pct_decode(f).trim().to_string())
        .unwrap_or_default();
    let name = if frag.is_empty() {
        format!("{}:{}", p.host, p.port)
    } else {
        frag
    };
    Some(ParsedLink {
        name,
        protocol: scheme.to_string(),
        host: p.host,
        port: p.port,
        link: link.trim().to_string(),
    })
}

fn parse_vmess(link: &str) -> Option<ParsedLink> {
    let rest = link.split_once("://")?.1.trim();
    let raw = b64_decode(rest)?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    let host = v.get("add")?.as_str()?.trim().to_string();
    if host.is_empty() {
        return None;
    }
    let port = match v.get("port") {
        Some(Value::Number(n)) => n.as_u64()? as u16,
        Some(Value::String(s)) => s.trim().parse().ok()?,
        _ => return None,
    };
    if port == 0 {
        return None;
    }
    if v.get("id").and_then(|x| x.as_str()).map(|s| s.is_empty()).unwrap_or(true) {
        return None;
    }
    let name = v.get("ps").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let name = if name.is_empty() {
        format!("{}:{}", host, port)
    } else {
        name
    };
    Some(ParsedLink {
        name,
        protocol: "vmess".into(),
        host,
        port,
        link: link.trim().to_string(),
    })
}

fn parse_ss(link: &str) -> Option<ParsedLink> {
    let rest = link.split_once("://")?.1;
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, pct_decode(b)),
        None => (rest, String::new()),
    };
    let (main, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b.to_string()),
        None => (before_frag, String::new()),
    };
    if query.to_lowercase().contains("plugin=") {
        return None;
    }
    let (host, port);
    if let Some((userinfo, hostport)) = main.rsplit_once('@') {
        let userinfo = pct_decode(userinfo);
        let dec = b64_decode(&userinfo)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or(userinfo);
        let (_m, _p) = dec.split_once(':')?;
        let (h, pt) = split_host_port(hostport)?;
        host = h;
        port = pt;
    } else {
        let s = String::from_utf8(b64_decode(main)?).ok()?;
        let (cred, hostport) = s.rsplit_once('@')?;
        let (_m, _p) = cred.split_once(':')?;
        let (h, pt) = split_host_port(hostport)?;
        host = h;
        port = pt;
    }
    if port == 0 {
        return None;
    }
    let name = if frag.trim().is_empty() {
        format!("{}:{}", host, port)
    } else {
        frag.trim().to_string()
    };
    Some(ParsedLink {
        name,
        protocol: "ss".into(),
        host,
        port,
        link: link.trim().to_string(),
    })
}

fn parse_link(link: &str) -> Option<ParsedLink> {
    let link = link.trim();
    let scheme = link.split_once("://")?.0.to_lowercase();
    match scheme.as_str() {
        "vless" => parse_host_link(link, "vless"),
        "trojan" => parse_host_link(link, "trojan"),
        "vmess" => parse_vmess(link),
        "ss" => parse_ss(link),
        _ => None,
    }
}

pub fn parse_links_text(text: &str) -> Vec<ParsedLink> {
    let mut out = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return out;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        match b64_decode(&compact) {
            Some(b) => String::from_utf8_lossy(&b).to_string(),
            None => trimmed.to_string(),
        }
    };
    for line in candidate.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.contains("://") {
            if let Some(p) = parse_link(line) {
                out.push(p);
            }
        } else if line.len() > 16 {
            if let Some(b) = b64_decode(line) {
                if let Ok(s) = String::from_utf8(b) {
                    for l in s.lines() {
                        if let Some(p) = parse_link(l.trim()) {
                            out.push(p);
                        }
                    }
                }
            }
        }
    }
    out
}

fn build_stream(q: &HashMap<String, String>, host: &str, default_security: &str) -> Value {
    let qs = |k: &str| q.get(k).map(|s| s.as_str()).unwrap_or("");
    let network = match qs("type").to_lowercase().as_str() {
        "" | "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "ws",
        "grpc" | "gun" => "grpc",
        "http" | "h2" => "http",
        "xhttp" | "splithttp" => "xhttp",
        "kcp" | "mkcp" => "kcp",
        "quic" => "quic",
        _ => "tcp",
    };
    let security = {
        let s = qs("security");
        if s.is_empty() {
            default_security
        } else {
            s
        }
    };
    let mut ss = json!({"network": network});
    match network {
        "ws" => {
            let path = if qs("path").is_empty() { "/" } else { qs("path") };
            let mut w = json!({"path": path});
            let h = qs("host");
            if !h.is_empty() {
                w["headers"] = json!({"Host": h});
            }
            ss["wsSettings"] = w;
        }
        "grpc" => {
            let svc = if !qs("serviceName").is_empty() {
                qs("serviceName")
            } else {
                qs("path")
            };
            let mut g = json!({"serviceName": svc});
            if qs("mode") == "multi" {
                g["multiMode"] = json!(true);
            }
            ss["grpcSettings"] = g;
        }
        "tcp" => {
            if qs("headerType") == "http" {
                let path = if qs("path").is_empty() { "/" } else { qs("path") };
                let h = if qs("host").is_empty() { host } else { qs("host") };
                ss["tcpSettings"] =
                    json!({"header": {"type": "http", "request": {"path": [path], "headers": {"Host": [h]}}}});
            }
        }
        "http" => {
            let path = if qs("path").is_empty() { "/" } else { qs("path") };
            let mut hs = json!({"path": path});
            let h = qs("host");
            if !h.is_empty() {
                hs["host"] = json!([h]);
            }
            ss["httpSettings"] = hs;
        }
        "xhttp" => {
            let path = if qs("path").is_empty() { "/" } else { qs("path") };
            let mut xs = json!({"path": path});
            if !qs("host").is_empty() {
                xs["host"] = json!(qs("host"));
            }
            if !qs("mode").is_empty() {
                xs["mode"] = json!(qs("mode"));
            }
            ss["xhttpSettings"] = xs;
        }
        "kcp" => {
            let htype = if qs("headerType").is_empty() { "none" } else { qs("headerType") };
            ss["kcpSettings"] = json!({"header": {"type": htype}});
        }
        "quic" => {
            let htype = if qs("headerType").is_empty() { "none" } else { qs("headerType") };
            ss["quicSettings"] =
                json!({"header": {"type": htype}, "security": qs("quicSecurity"), "key": qs("key")});
        }
        _ => {}
    }
    match security.to_lowercase().as_str() {
        "tls" => {
            let sni = if !qs("sni").is_empty() {
                qs("sni")
            } else if !qs("peer").is_empty() {
                qs("peer")
            } else {
                host
            };
            let mut t = json!({"serverName": sni});
            if !qs("fp").is_empty() {
                t["fingerprint"] = json!(qs("fp"));
            }
            if !qs("alpn").is_empty() {
                let list: Vec<Value> = qs("alpn")
                    .split(',')
                    .filter(|x| !x.trim().is_empty())
                    .map(|x| json!(x.trim()))
                    .collect();
                if !list.is_empty() {
                    t["alpn"] = json!(list);
                }
            }
            if qs("allowInsecure") == "1" || qs("allowInsecure").eq_ignore_ascii_case("true") {
                t["allowInsecure"] = json!(true);
            }
            ss["security"] = json!("tls");
            ss["tlsSettings"] = t;
        }
        "reality" => {
            let sni = if !qs("sni").is_empty() { qs("sni") } else { host };
            let fp = if qs("fp").is_empty() { "chrome" } else { qs("fp") };
            let mut r = json!({"serverName": sni, "fingerprint": fp, "publicKey": qs("pbk")});
            if !qs("sid").is_empty() {
                r["shortId"] = json!(qs("sid"));
            }
            if !qs("spx").is_empty() {
                r["spiderX"] = json!(qs("spx"));
            }
            ss["security"] = json!("reality");
            ss["realitySettings"] = r;
        }
        _ => {}
    }
    ss
}

fn outbound_vless(link: &str, tag: &str) -> Option<Value> {
    let p = host_parts(link)?;
    if vless_without_encryption(&p.q) {
        return None;
    }
    let enc = p.q.get("encryption").cloned().unwrap_or_else(|| "none".into());
    let mut settings = json!({"address": p.host, "port": p.port, "id": p.user, "encryption": enc});
    if let Some(flow) = p.q.get("flow") {
        if !flow.is_empty() {
            settings["flow"] = json!(flow);
        }
    }
    let ss = build_stream(&p.q, &p.host, "none");
    Some(json!({
        "tag": tag,
        "protocol": "vless",
        "settings": settings,
        "streamSettings": ss
    }))
}

fn outbound_trojan(link: &str, tag: &str) -> Option<Value> {
    let p = host_parts(link)?;
    let ss = build_stream(&p.q, &p.host, "tls");
    Some(json!({
        "tag": tag,
        "protocol": "trojan",
        "settings": {"address": p.host, "port": p.port, "password": p.user},
        "streamSettings": ss
    }))
}

fn outbound_vmess(link: &str, tag: &str) -> Option<Value> {
    let rest = link.split_once("://")?.1.trim();
    let v: Value = serde_json::from_slice(&b64_decode(rest)?).ok()?;
    let gs = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_default()
    };
    let gs_num = |k: &str| match v.get(k) {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    };
    let host = gs("add").trim().to_string();
    let port = gs_num("port") as u16;
    let id = gs("id");
    if host.is_empty() || port == 0 || id.is_empty() {
        return None;
    }
    let _aid = gs_num("aid") as u16;
    let scy = {
        let s = gs("scy");
        if s.is_empty() {
            "auto".to_string()
        } else {
            s
        }
    };
    let mut q: HashMap<String, String> = HashMap::new();
    let net = gs("net");
    q.insert("type".into(), if net.is_empty() { "tcp".into() } else { net });
    let typ = gs("type");
    if !typ.is_empty() {
        q.insert("headerType".into(), typ);
    }
    let path = gs("path");
    if !path.is_empty() {
        q.insert("path".into(), path);
    }
    let hosth = gs("host");
    if !hosth.is_empty() {
        q.insert("host".into(), hosth);
    }
    if gs("tls") == "tls" {
        q.insert("security".into(), "tls".into());
    }
    let sni = gs("sni");
    if !sni.is_empty() {
        q.insert("sni".into(), sni);
    }
    let alpn = gs("alpn");
    if !alpn.is_empty() {
        q.insert("alpn".into(), alpn);
    }
    let fp = gs("fp");
    if !fp.is_empty() {
        q.insert("fp".into(), fp);
    }
    let ss = build_stream(&q, &host, "none");
    Some(json!({
        "tag": tag,
        "protocol": "vmess",
        "settings": {"address": host, "port": port, "id": id, "security": scy},
        "streamSettings": ss
    }))
}

fn outbound_ss(link: &str, tag: &str) -> Option<Value> {
    let rest = link.split_once("://")?.1;
    let before_frag = rest.split('#').next().unwrap_or(rest);
    let main = before_frag.split('?').next().unwrap_or(before_frag);
    let (host, port, method, password);
    if let Some((userinfo, hostport)) = main.rsplit_once('@') {
        let userinfo = pct_decode(userinfo);
        let dec = b64_decode(&userinfo)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or(userinfo);
        let (m, p) = dec.split_once(':')?;
        let (h, pt) = split_host_port(hostport)?;
        host = h;
        port = pt;
        method = m.to_string();
        password = p.to_string();
    } else {
        let s = String::from_utf8(b64_decode(main)?).ok()?;
        let (cred, hostport) = s.rsplit_once('@')?;
        let (m, p) = cred.split_once(':')?;
        let (h, pt) = split_host_port(hostport)?;
        host = h;
        port = pt;
        method = m.to_string();
        password = p.to_string();
    }
    Some(json!({
        "tag": tag,
        "protocol": "shadowsocks",
        "settings": {"address": host, "port": port, "method": method, "password": password},
        "streamSettings": {"network": "tcp"}
    }))
}

pub fn node_outbound(node: &Node, tag: &str) -> Option<Value> {
    let link = node.link.trim();
    let scheme = link.split_once("://")?.0.to_lowercase();
    match scheme.as_str() {
        "vless" => outbound_vless(link, tag),
        "trojan" => outbound_trojan(link, tag),
        "vmess" => outbound_vmess(link, tag),
        "ss" => outbound_ss(link, tag),
        _ => None,
    }
}
