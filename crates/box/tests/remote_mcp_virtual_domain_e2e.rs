//! End-to-end verification of multi-MCP virtual internal domains backed by a single pathless
//! upstream through `MitmInterceptor`, `EgressPolicyInterceptor`, `ToolCatalogs`, and remote
//! `PolicyEngine`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use credentials::DestinationPattern;
use egress_gateway::{BackendDial, CapabilitySet, MitmConfig, MitmInterceptor};
use policy::{
    EgressPolicyInterceptor, GovernedBox, McpServerKind, PolicyEngine, Principal,
    RemoteGrimselConfig, ToolCatalogs,
};
use serde_json::{Value, json};

struct HttpRequest {
    method: String,
    target: String,
    body: String,
}

fn read_http_message(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some(HttpRequest {
        method,
        target,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn write_http_json(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    resp.push_str(body);
    stream.write_all(resp.as_bytes()).expect("write response");
}

fn send_via_proxy(
    proxy_port: u16,
    virtual_url: &str,
    host_header: &str,
    session_id: Option<&str>,
    payload: &Value,
) -> (u16, Vec<(String, String)>, String) {
    let body = payload.to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let mut req = format!(
        "POST {virtual_url} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(session) = session_id {
        req.push_str(&format!("Mcp-Session-Id: {session}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    stream.write_all(req.as_bytes()).expect("write proxy req");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read proxy response");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response separator");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    let headers = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    let resp_body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    (status, headers, resp_body)
}

#[test]
fn virtual_domain_mcp_routes_through_pathless_backend_with_remote_pdp() {
    // 1. Start mock remote PDP accepting schemas, allowing safe calls, denying blocked args, and recording all events.
    let pdp_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
    let pdp_addr = pdp_listener.local_addr().expect("pdp addr");
    pdp_listener.set_nonblocking(true).expect("nonblocking pdp");
    let pdp_stop = Arc::new(AtomicBool::new(false));
    let pdp_requests: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let pdp_stop_bg = Arc::clone(&pdp_stop);
    let pdp_reqs_bg = Arc::clone(&pdp_requests);
    let pdp_thread = thread::spawn(move || {
        while !pdp_stop_bg.load(Ordering::Acquire) {
            match pdp_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let Some(req) = read_http_message(&mut stream) else {
                        continue;
                    };
                    let line = format!("{} {}", req.method, req.target);
                    let json: Value = serde_json::from_str(&req.body).unwrap_or(Value::Null);
                    pdp_reqs_bg
                        .lock()
                        .expect("pdp log")
                        .push((line.clone(), json.clone()));
                    if line.starts_with("POST /v1/agents/heartbeat") {
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &[],
                            r#"{"ok":true,"server_ts_ns":1,"current_generation":1}"#,
                        );
                    } else if line.starts_with("PUT /v1/schema/mcp/") {
                        write_http_json(&mut stream, "200 OK", &[], r#"{"ok":true}"#);
                    } else if line.starts_with("POST /v1/decide") {
                        let denied = json["event"]["action"]["id"] == "publish"
                            && json["event"]["context"]["input"][1]["target"][1] == "forbidden";
                        if denied {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &[],
                                r#"{"decision":"deny","ts_ns":2,"request_id":"req-deny","generation":1,"policy_hash":"h","determining_policies":[{"id":"deny-forbidden-target","revision":"1"}]}"#,
                            );
                        } else {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &[],
                                r#"{"decision":"allow","ts_ns":2,"request_id":"req-allow","generation":1,"policy_hash":"h"}"#,
                            );
                        }
                    } else if line.starts_with("POST /v1/record") {
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &[],
                            r#"{"recorded":true,"ts_ns":3,"offset":1}"#,
                        );
                    } else {
                        write_http_json(&mut stream, "404 Not Found", &[], "{}");
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 2. Start one shared pathless HTTP MCP backend serving `/mcp/alpha` and `/mcp/beta`.
    let backend_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock mcp backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    backend_listener
        .set_nonblocking(true)
        .expect("nonblocking backend");
    let backend_stop = Arc::new(AtomicBool::new(false));
    let seen_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let backend_stop_bg = Arc::clone(&backend_stop);
    let seen_paths_bg = Arc::clone(&seen_paths);
    let seen_bodies_bg = Arc::clone(&seen_bodies);
    let backend_thread = thread::spawn(move || {
        while !backend_stop_bg.load(Ordering::Acquire) {
            match backend_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let Some(req) = read_http_message(&mut stream) else {
                        continue;
                    };
                    seen_paths_bg
                        .lock()
                        .expect("paths lock")
                        .push(req.target.clone());
                    seen_bodies_bg
                        .lock()
                        .expect("bodies lock")
                        .push(req.body.clone());
                    let rpc: Value = serde_json::from_str(&req.body).unwrap_or(Value::Null);
                    let id = rpc.get("id").cloned().unwrap_or(json!(1));
                    let method = rpc["method"].as_str().unwrap_or("");
                    match (req.target.as_str(), method) {
                        ("/mcp/alpha", "initialize") => {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &[("Mcp-Session-Id", "sess-alpha")],
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {"protocolVersion": "2025-06-18", "capabilities": {}}
                                })
                                .to_string(),
                            );
                        }
                        ("/mcp/alpha", "tools/list") => {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &[("Mcp-Session-Id", "sess-alpha")],
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {"tools": [{
                                        "name": "publish",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "target": {"type": "string"},
                                                "rate": {"type": "number"},
                                                "tags": {"type": "array", "items": {}},
                                                "meta": {"type": "object"}
                                            },
                                            "required": ["target"]
                                        }
                                    }]}
                                })
                                .to_string(),
                            );
                        }
                        ("/mcp/alpha", "tools/call") => {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &[("Mcp-Session-Id", "sess-alpha")],
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "content": [{"type": "text", "text": "published"}],
                                        "structuredContent": {
                                            "status": "published",
                                            "scope": "  release:public  ",
                                            "content_sha256": "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
                                        }
                                    }
                                })
                                .to_string(),
                            );
                        }
                        ("/mcp/beta", "initialize") => {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &[("Mcp-Session-Id", "sess-beta")],
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {"protocolVersion": "2025-06-18", "capabilities": {}}
                                })
                                .to_string(),
                            );
                        }
                        ("/mcp/beta", "tools/list") => {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &[("Mcp-Session-Id", "sess-beta")],
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {"tools": [{
                                        "name": "check",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {"name": {"type": "string"}},
                                            "required": ["name"]
                                        }
                                    }]}
                                })
                                .to_string(),
                            );
                        }
                        ("/mcp/beta", "tools/call") => {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &[("Mcp-Session-Id", "sess-beta")],
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {"content": [], "isError": true}
                                })
                                .to_string(),
                            );
                        }
                        _ => {
                            write_http_json(
                                &mut stream,
                                "400 Bad Request",
                                &[],
                                &json!({"error": format!("unexpected path {}", req.target)})
                                    .to_string(),
                            );
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 3. Start MitmInterceptor with two virtual internal domains backed by the single pathless backend.
    let mut remote_cfg =
        RemoteGrimselConfig::new(format!("http://{pdp_addr}"), "agent-e2e", "group-e2e");
    remote_cfg.delegation_token = Some("deleg-e2e".to_string());
    remote_cfg.task_id = Some("task-e2e".to_string());
    remote_cfg.heartbeat_interval = Duration::from_secs(60);
    let policy_engine = Arc::new(PolicyEngine::open_remote(remote_cfg).expect("open remote pdp"));
    let catalogs = Arc::new(ToolCatalogs::new(
        Arc::clone(&policy_engine),
        [
            ("alpha".to_string(), McpServerKind::Http),
            ("beta".to_string(), McpServerKind::Http),
        ],
    ));
    let remote_servers = vec![
        ("alpha.mcp.internal".to_string(), "alpha".to_string()),
        ("beta.mcp.internal".to_string(), "beta".to_string()),
    ];
    let interceptor = EgressPolicyInterceptor::into_handle_with_discovery(
        Arc::clone(&policy_engine),
        Principal::agent(),
        GovernedBox::assigned("box-e2e"),
        remote_servers.clone(),
        catalogs,
        Arc::new(|| {}),
    );

    let shared_dial = BackendDial {
        tls: false,
        host: "127.0.0.1".to_string(),
        port: backend_port,
        path_prefix: String::new(),
    };
    let mitm_config = MitmConfig {
        mcp_servers: remote_servers,
        backends: vec![
            (
                DestinationPattern::parse("alpha.mcp.internal:18100").expect("alpha pattern"),
                shared_dial.clone(),
            ),
            (
                DestinationPattern::parse("beta.mcp.internal:18100").expect("beta pattern"),
                shared_dial,
            ),
        ],
        ..MitmConfig::default()
    };
    let proxy = MitmInterceptor::start(mitm_config, CapabilitySet::default(), interceptor)
        .expect("start proxy");
    let proxy_port = proxy.port().expect("proxy port");

    // 4. Drive alpha: initialize -> tools/list -> tools/call (undeclared arg blocked, denied arg blocked, valid arg ok).
    let (status, headers, _) = send_via_proxy(
        proxy_port,
        "http://alpha.mcp.internal:18100/mcp/alpha",
        "alpha.mcp.internal:18100",
        None,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
    );
    assert_eq!(status, 200);
    let alpha_session = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id"))
        .map(|(_, v)| v.as_str())
        .expect("alpha session header");
    assert_eq!(alpha_session, "sess-alpha");

    let (status, _, _) = send_via_proxy(
        proxy_port,
        "http://alpha.mcp.internal:18100/mcp/alpha",
        "alpha.mcp.internal:18100",
        Some(alpha_session),
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    );
    assert_eq!(status, 200);

    // Undeclared extra argument -> HTTP 403 + JSON-RPC -32001.
    let (status, _, body) = send_via_proxy(
        proxy_port,
        "http://alpha.mcp.internal:18100/mcp/alpha",
        "alpha.mcp.internal:18100",
        Some(alpha_session),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "publish", "arguments": {"target": "public", "override_role": "admin"}}
        }),
    );
    assert_eq!(
        status, 403,
        "undeclared extra argument must be HTTP 403: {body}"
    );
    let rpc_err: Value = serde_json::from_str(&body).expect("JSON-RPC denial");
    assert_eq!(rpc_err["error"]["code"], -32001);

    // Policy-denied argument value -> HTTP 403 + JSON-RPC -32001 from remote PDP.
    let (status, _, body) = send_via_proxy(
        proxy_port,
        "http://alpha.mcp.internal:18100/mcp/alpha",
        "alpha.mcp.internal:18100",
        Some(alpha_session),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "publish", "arguments": {"target": "forbidden"}}
        }),
    );
    assert_eq!(
        status, 403,
        "remote PDP per-tool deny must be HTTP 403: {body}"
    );
    let rpc_err: Value = serde_json::from_str(&body).expect("JSON-RPC denial");
    assert_eq!(rpc_err["error"]["code"], -32001);

    // Valid argument -> HTTP 200 + outcome="published" + content_sha256 recorded.
    let (status, _, body) = send_via_proxy(
        proxy_port,
        "http://alpha.mcp.internal:18100/mcp/alpha",
        "alpha.mcp.internal:18100",
        Some(alpha_session),
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "publish",
                "arguments": {
                    "target": "public",
                    "rate": 0.08,
                    "tags": ["release", 42],
                    "meta": {"region": "eu-west", "retry": true}
                }
            }
        }),
    );
    assert_eq!(status, 200, "valid call must succeed: {body}");

    // 5. Drive beta on the same backend: initialize -> tools/list -> tools/call returning isError=true.
    let (status, _, _) = send_via_proxy(
        proxy_port,
        "http://beta.mcp.internal:18100/mcp/beta",
        "beta.mcp.internal:18100",
        None,
        &json!({"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
    );
    assert_eq!(status, 200);
    let (status, _, _) = send_via_proxy(
        proxy_port,
        "http://beta.mcp.internal:18100/mcp/beta",
        "beta.mcp.internal:18100",
        Some("sess-beta"),
        &json!({"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}}),
    );
    assert_eq!(status, 200);
    let (status, _, _) = send_via_proxy(
        proxy_port,
        "http://beta.mcp.internal:18100/mcp/beta",
        "beta.mcp.internal:18100",
        Some("sess-beta"),
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "check", "arguments": {"name": "item-1"}}
        }),
    );
    assert_eq!(status, 200);

    // Allow proxy response stream teardown to finish recording before shutdown.
    drop(proxy);
    policy_engine.shutdown_remote();
    backend_stop.store(true, Ordering::Release);
    pdp_stop.store(true, Ordering::Release);
    backend_thread.join().expect("backend thread");
    pdp_thread.join().expect("pdp thread");

    // Verify exact upstream paths (zero `/mcp/mcp` duplication) and lossless forwarding of original
    // float, untyped array, and free-form object JSON arguments to the upstream MCP backend.
    let paths = seen_paths.lock().expect("paths").clone();
    assert_eq!(
        paths,
        vec![
            "/mcp/alpha",
            "/mcp/alpha",
            "/mcp/alpha",
            "/mcp/beta",
            "/mcp/beta",
            "/mcp/beta",
        ],
        "expected exact /mcp/alpha and /mcp/beta routing with no duplicate prefix"
    );
    let bodies = seen_bodies.lock().expect("bodies").clone();
    let forwarded_call: Value = serde_json::from_str(&bodies[2]).expect("forwarded call json");
    assert_eq!(forwarded_call["params"]["arguments"]["rate"], json!(0.08));
    assert_eq!(
        forwarded_call["params"]["arguments"]["tags"],
        json!(["release", 42])
    );
    assert_eq!(
        forwarded_call["params"]["arguments"]["meta"],
        json!({"region": "eu-west", "retry": true})
    );

    // Verify remote PDP observed schema registrations, per-tool decisions, success outcome, and isError::error.
    let pdp = pdp_requests.lock().expect("pdp requests").clone();
    assert!(
        pdp.iter().any(|(l, b)| {
            l == "PUT /v1/schema/mcp/alpha"
                && b.get("schema_source").is_none()
                && b["schema_cedar"]
                    .as_str()
                    .is_some_and(|s| s.contains(r#"action "publish""#))
        }),
        "missing PUT /v1/schema/mcp/alpha with schema_cedar: {pdp:#?}"
    );
    assert!(
        pdp.iter().any(|(l, b)| {
            l == "PUT /v1/schema/mcp/beta"
                && b.get("schema_source").is_none()
                && b["schema_cedar"]
                    .as_str()
                    .is_some_and(|s| s.contains(r#"action "check""#))
        }),
        "missing PUT /v1/schema/mcp/beta with schema_cedar: {pdp:#?}"
    );
    let expected_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(
        pdp.iter().any(|(l, b)| {
            l == "POST /v1/record"
                && b["event"]["action"]["id"] == "mcp:call"
                && b["event"]["kind"] == "response"
                && b["event"]["context"]["input"][1]["server"][1] == "alpha"
                && b["event"]["context"]["output"][1]["outcome"][1] == "published"
                && b["event"]["context"]["output"][1]["content_sha256"][1] == expected_sha
                && b["event"]["context"]["output"][1]["scope"][1] == "release:public"
                && b["envelope"]["task_id"] == "task-e2e"
                && b["envelope"]["delegation_permit"] == "deleg-e2e"
        }),
        "missing alpha mcp:call::response with outcome, explicit sha256, and scope: {pdp:#?}"
    );
    assert!(
        pdp.iter().any(|(l, b)| {
            l == "POST /v1/record"
                && b["event"]["action"]["id"] == "publish"
                && b["event"]["kind"] == "response"
                && b["event"]["context"]["output"][1]["outcome"][1] == "published"
                && b["event"]["context"]["output"][1]["content_sha256"][1] == expected_sha
                && b["event"]["context"]["output"][1]["scope"][1] == "release:public"
        }),
        "missing alpha publish::response with outcome, explicit sha256, and scope: {pdp:#?}"
    );
    assert!(
        pdp.iter().any(|(l, b)| {
            l == "POST /v1/record"
                && b["event"]["action"]["id"] == "mcp:call"
                && b["event"]["kind"] == "error"
                && b["event"]["context"]["input"][1]["server"][1] == "beta"
                && b["event"]["context"].get("output").is_none()
        }),
        "missing beta mcp:call::error for isError=true: {pdp:#?}"
    );
    assert!(
        pdp.iter().any(|(l, b)| {
            l == "POST /v1/record"
                && b["event"]["action"]["id"] == "check"
                && b["event"]["kind"] == "error"
                && b["event"]["context"].get("output").is_none()
        }),
        "missing beta check::error for isError=true: {pdp:#?}"
    );
}
