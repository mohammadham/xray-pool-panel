use crate::model::{App, State};
use crate::parse::node_outbound;
use crate::{recompute_active, TEST_NOW};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const BASE_PORT: u16 = 23000;

pub fn build_config(state: &State) -> (Value, BTreeMap<u64, u16>) {
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    let mut ports = BTreeMap::new();
    let mut idx: u16 = 0;
    for n in state.nodes.iter().filter(|n| n.enabled) {
        let Some(out) = node_outbound(n, &format!("out-{}", n.id)) else {
            continue;
        };
        if idx >= 400 {
            break;
        }
        let port = BASE_PORT + idx;
        idx += 1;
        let in_tag = format!("in-{}", n.id);
        inbounds.push(json!({
            "tag": in_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}
        }));
        outbounds.push(out);
        rules.push(json!({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": format!("out-{}", n.id)
        }));
        ports.insert(n.id, port);
    }
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules}
    });
    (cfg, ports)
}

struct Manager {
    dir: String,
    bin: String,
    child: Option<Child>,
}

impl Manager {
    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn apply(&mut self, app: &Arc<Mutex<App>>) {
        let (cfg, ports) = {
            let a = app.lock().unwrap();
            build_config(&a.state)
        };
        if ports.is_empty() {
            self.stop();
            let mut a = app.lock().unwrap();
            a.rt.xray_running = false;
            a.rt.xray_pid = 0;
            a.rt.xray_error.clear();
            a.rt.ports.clear();
            recompute_active(&mut a);
            return;
        }
        let tmp_path = format!("{}/xray-config.tmp.json", self.dir);
        let cfg_path = format!("{}/xray-config.json", self.dir);
        let text = match serde_json::to_string_pretty(&cfg) {
            Ok(t) => t,
            Err(e) => {
                app.lock().unwrap().rt.xray_error = format!("config json error: {}", e);
                return;
            }
        };
        if let Err(e) = fs::write(&tmp_path, &text) {
            app.lock().unwrap().rt.xray_error = format!("write config: {}", e);
            return;
        }
        let test = Command::new(&self.bin)
            .args(["run", "-test", "-c", &tmp_path])
            .output();
        let test = match test {
            Ok(o) => o,
            Err(e) => {
                app.lock().unwrap().rt.xray_error = format!("xray run failed: {}", e);
                let _ = fs::remove_file(&tmp_path);
                return;
            }
        };
        if !test.status.success() {
            let msg = format!(
                "{}{}",
                String::from_utf8_lossy(&test.stdout),
                String::from_utf8_lossy(&test.stderr)
            );
            let short: String = msg
                .chars()
                .rev()
                .take(400)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let mut a = app.lock().unwrap();
            a.rt.xray_error = format!("config test failed: {}", short.trim());
            a.rt.xray_running = self.child.is_some();
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        let _ = fs::rename(&tmp_path, &cfg_path);
        self.stop();
        let log_path = format!("{}/xray.log", self.dir);
        let out_log = fs::File::create(&log_path).ok();
        let err_log = fs::File::create(&log_path).ok();
        let mut cmd = Command::new(&self.bin);
        cmd.args(["run", "-c", &cfg_path]);
        match (out_log, err_log) {
            (Some(o), Some(e)) => {
                cmd.stdout(Stdio::from(o));
                cmd.stderr(Stdio::from(e));
            }
            _ => {
                cmd.stdout(Stdio::null());
                cmd.stderr(Stdio::null());
            }
        }
        match cmd.spawn() {
            Ok(child) => {
                let pid = child.id();
                self.child = Some(child);
                let mut a = app.lock().unwrap();
                a.rt.xray_running = true;
                a.rt.xray_pid = pid;
                a.rt.xray_error.clear();
                a.rt.ports = ports;
                recompute_active(&mut a);
                let need_test = a
                    .state
                    .nodes
                    .iter()
                    .any(|n| n.enabled && (n.status == "untested" || n.last_test == 0));
                drop(a);
                if need_test {
                    TEST_NOW.store(true, Ordering::SeqCst);
                }
            }
            Err(e) => {
                let mut a = app.lock().unwrap();
                a.rt.xray_running = false;
                a.rt.xray_error = format!("spawn xray: {}", e);
            }
        }
    }
}

pub fn run_manager(app: Arc<Mutex<App>>, dir: String) {
    let local = format!("{}/xray", dir);
    let bin = if std::path::Path::new(&local).exists() {
        local
    } else {
        "xray".to_string()
    };
    let mut m = Manager {
        dir,
        bin,
        child: None,
    };
    loop {
        if crate::DIRTY.swap(false, Ordering::SeqCst) {
            m.apply(&app);
        } else if let Some(c) = m.child.as_mut() {
            if let Ok(Some(status)) = c.try_wait() {
                m.child = None;
                let mut a = app.lock().unwrap();
                a.rt.xray_running = false;
                a.rt.xray_error = format!("xray exited: {}", status);
                recompute_active(&mut a);
                drop(a);
                m.apply(&app);
            }
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}
