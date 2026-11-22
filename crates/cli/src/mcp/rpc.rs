//! MCP itself: JSON-RPC 2.0 messages, and the two ways they arrive.
//! - Lines (the stdio transport): one JSON object per line.
//! - HTTP (Streamable HTTP, answers as plain JSON): `POST /mcp`.
//!
//! A connection on the socket speaks the one its first byte says.

use std::io::{BufRead, BufReader, Read, Write};

use serde_json::{json, Value};

use super::play::Playground;
use super::tools;

/// Protocol revisions we answer as asked; anything else gets the first.
const VERSIONS: [&str; 4] = ["2025-06-18", "2025-11-25", "2025-03-26", "2024-11-05"];
/// Longest message (a file in `guest_write_file`, base64, and room).
const MAX_MESSAGE: u64 = 16 << 20;
const MAX_HEADERS: usize = 32 << 10;

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// One message in; its answer, if it wants one (notifications don't).
pub fn handle(pg: &Playground, msg: &Value) -> Option<Value> {
    let id = msg.get("id").filter(|i| !i.is_null());
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        // A response to something we never asked, or not a message.
        return msg.get("result").or(msg.get("error")).is_none().then(|| error(&Value::Null, -32600, "not a JSON-RPC request"));
    };
    let id = id?;
    let params = msg.get("params").unwrap_or(&Value::Null);
    let result = match method {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
            json!({
                "protocolVersion": VERSIONS.iter().find(|v| **v == asked).unwrap_or(&VERSIONS[0]),
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "vroom", "version": env!("CARGO_PKG_VERSION") },
                "instructions": tools::instructions(pg.limits.debugger),
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tools::list(pg.limits.debugger) }),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(error(id, -32602, "tools/call: name missing"));
            };
            let none = json!({});
            let args = params.get("arguments").filter(|a| a.is_object()).unwrap_or(&none);
            log::info!("mcp: {name}");
            match tools::call(pg, name, args) {
                Ok(content) => json!({ "content": content, "isError": false }),
                // The tool's error, for the model to read and act on.
                Err(e) => json!({ "content": [{ "type": "text", "text": pg.scrub(&e) }], "isError": true }),
            }
        }
        _ => return Some(error(id, -32601, &format!("no method {method:?}"))),
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn parse(pg: &Playground, text: &[u8]) -> Option<Value> {
    match serde_json::from_slice::<Value>(text) {
        Ok(v) if v.is_object() => handle(pg, &v),
        Ok(_) => Some(error(&Value::Null, -32600, "one JSON-RPC object per message")),
        Err(e) => Some(error(&Value::Null, -32700, &format!("not JSON: {e}"))),
    }
}

/// A line of at most `max` bytes, without its end; `None`: the end.
fn line(r: &mut impl BufRead, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut b = Vec::new();
    r.take(max + 1).read_until(b'\n', &mut b)?;
    if b.is_empty() {
        return Ok(None);
    }
    if b.len() as u64 > max {
        return Err(std::io::Error::other("a line too long"));
    }
    while b.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
        b.pop();
    }
    Ok(Some(b))
}

/// The stdio transport: a message per line, both ways.
pub fn lines(pg: &Playground, mut r: impl BufRead, mut w: impl Write) -> std::io::Result<()> {
    while let Some(l) = line(&mut r, MAX_MESSAGE)? {
        if l.is_empty() {
            continue;
        }
        if let Some(answer) = parse(pg, &l) {
            writeln!(w, "{answer}")?;
            w.flush()?;
        }
    }
    Ok(())
}

fn respond(w: &mut impl Write, status: &str, extra: &str, body: &[u8]) -> std::io::Result<()> {
    write!(w, "HTTP/1.1 {status}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len())?;
    w.write_all(body)?;
    w.flush()
}

/// Is this `Host` the loopback name a client in the guest would use?
fn local_host(h: &str) -> bool {
    let name = h.strip_prefix('[').and_then(|r| r.split_once(']')).map_or_else(|| h.rsplit_once(':').map_or(h, |(n, _)| n), |(n, _)| n);
    matches!(name, "127.0.0.1" | "localhost" | "::1")
}

/// MCP over HTTP, requests one after another on the connection. A web
/// page in the client's browser must not get to speak it: it can't send
/// `application/json` without a preflight (unanswered here), always sends
/// `Origin` (refused), and a rebound DNS name isn't a loopback `Host`.
pub fn http(pg: &Playground, mut r: impl BufRead, mut w: impl Write) -> std::io::Result<()> {
    loop {
        let Some(request) = line(&mut r, 8 << 10)? else { return Ok(()) };
        let request = String::from_utf8_lossy(&request).into_owned();
        let mut parts = request.split(' ');
        let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let (mut length, mut json_body, mut origin, mut host_ok, mut close, mut total) = (0u64, false, false, false, false, 0);
        loop {
            let h = line(&mut r, 8 << 10)?.ok_or_else(|| std::io::Error::other("headers cut"))?;
            total += h.len();
            if total > MAX_HEADERS {
                return Err(std::io::Error::other("too many headers"));
            }
            if h.is_empty() {
                break;
            }
            let h = String::from_utf8_lossy(&h).into_owned();
            let Some((k, v)) = h.split_once(':') else { continue };
            let v = v.trim();
            match k.to_ascii_lowercase().as_str() {
                "content-length" => length = v.parse().map_err(|_| std::io::Error::other("content-length"))?,
                "content-type" => json_body = v.to_ascii_lowercase().starts_with("application/json"),
                "origin" => origin = true,
                "host" => host_ok = local_host(v),
                "connection" => close = v.eq_ignore_ascii_case("close"),
                "transfer-encoding" => return respond(&mut w, "501 Not Implemented", "Connection: close\r\n", b"{}"),
                _ => {}
            }
        }
        if length > MAX_MESSAGE {
            return respond(&mut w, "413 Payload Too Large", "Connection: close\r\n", b"{}");
        }
        let mut body = vec![0u8; length as usize];
        r.read_exact(&mut body)?;
        let path = path.split('?').next().unwrap_or("");
        if origin || !host_ok {
            respond(&mut w, "403 Forbidden", "", br#"{"error":"browsers and other hosts' names are refused"}"#)?;
        } else if path != "/mcp" && path != "/" {
            respond(&mut w, "404 Not Found", "", b"{}")?;
        } else if method != "POST" {
            // No stream of our own to GET, no session to DELETE.
            respond(&mut w, "405 Method Not Allowed", "Allow: POST\r\n", b"{}")?;
        } else if !json_body {
            respond(&mut w, "415 Unsupported Media Type", "", b"{}")?;
        } else {
            match parse(pg, &body) {
                Some(answer) => respond(&mut w, "200 OK", "", answer.to_string().as_bytes())?,
                None => respond(&mut w, "202 Accepted", "", b"")?,
            }
        }
        if close {
            return Ok(());
        }
    }
}

/// One connection on the socket: HTTP if it starts like a request, lines
/// if it starts like JSON, nothing else.
pub fn connection(pg: &Playground, r: impl Read, w: impl Write) -> std::io::Result<()> {
    let mut r = BufReader::new(r);
    match r.fill_buf()?.first() {
        Some(b'{') => lines(pg, r, w),
        Some(c) if c.is_ascii_uppercase() => http(pg, r, w),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::play::Limits;
    use super::*;

    fn playground(tag: &str) -> (Playground, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("vroom-mcp-rpc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let limits = Limits { max_vms: 2, max_running: 1, max_cpus: 4, max_memory_mib: 4096, max_disk_gib: 64, allow_lan: false, debugger: true };
        (Playground::open(&d, limits, None).unwrap(), d)
    }

    fn post(pg: &Playground, headers: &str, body: &str) -> String {
        let req = format!("POST /mcp HTTP/1.1\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let mut out = Vec::new();
        http(pg, req.as_bytes(), &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_session_over_lines() {
        let (pg, d) = playground("lines");
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"vm_list","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vm_info","arguments":{"name":"../../etc"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"resources/list"}"#,
            "\nnot json\n",
        );
        let mut out = Vec::new();
        lines(&pg, input.as_bytes(), &mut out).unwrap();
        let answers: Vec<Value> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(answers.len(), 6);
        assert_eq!(answers[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(answers[0]["result"]["serverInfo"]["name"], "vroom");
        let tools = answers[1]["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "guest_exec") && tools.iter().all(|t| t["inputSchema"]["type"] == "object"));
        assert_eq!(answers[2]["id"], "a");
        assert!(answers[2]["result"]["content"][0]["text"].as_str().unwrap().contains("\"vms\": []"));
        assert_eq!(answers[3]["result"]["isError"], true);
        assert_eq!(answers[4]["error"]["code"], -32601);
        assert_eq!(answers[5]["error"]["code"], -32700);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn http_answers_a_local_client_and_no_browser() {
        let (pg, d) = playground("http");
        let json = "Content-Type: application/json\r\nHost: 127.0.0.1:7777\r\n";
        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let ok = post(&pg, json, call);
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n") && ok.contains("vm_create"), "{ok}");
        assert!(post(&pg, json, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).starts_with("HTTP/1.1 202 "));
        // A page's fetch(): an Origin; a form or text/plain post; a rebound name.
        assert!(post(&pg, &format!("{json}Origin: https://evil.example\r\n"), call).starts_with("HTTP/1.1 403 "));
        assert!(post(&pg, "Content-Type: text/plain\r\nHost: localhost:7777\r\n", call).starts_with("HTTP/1.1 415 "));
        assert!(post(&pg, "Content-Type: application/json\r\nHost: evil.example:7777\r\n", call).starts_with("HTTP/1.1 403 "));
        assert!(post(&pg, "Content-Type: application/json\r\n", call).starts_with("HTTP/1.1 403 "));
        let mut out = Vec::new();
        http(&pg, &b"GET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\nOPTIONS /mcp HTTP/1.1\r\nHost: [::1]:7777\r\n\r\n"[..], &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(out.matches("HTTP/1.1 405 ").count(), 2, "{out}");
        // Two requests on one connection, then whatever isn't HTTP or JSON.
        let two = format!("POST / HTTP/1.1\r\n{json}Content-Length: {}\r\n\r\n{call}", call.len()).repeat(2);
        let mut out = Vec::new();
        connection(&pg, two.as_bytes(), &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap().matches("HTTP/1.1 200 OK").count(), 2);
        let mut out = Vec::new();
        connection(&pg, &b"\x16\x03\x01 tls"[..], &mut out).unwrap();
        assert!(out.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn loopback_names() {
        for h in ["127.0.0.1", "127.0.0.1:7777", "localhost:1", "[::1]:7777", "[::1]"] {
            assert!(local_host(h), "{h}");
        }
        for h in ["", "evil.example", "127.0.0.1.evil.example:80", "[::2]:7777", "10.0.2.2:7777"] {
            assert!(!local_host(h), "{h}");
        }
    }
}
