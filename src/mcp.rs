//! A stdio MCP server: newline-delimited JSON-RPC 2.0.
//!
//! Hostile input never crashes it. Invalid UTF-8, malformed or deeply nested
//! JSON, oversized lines, and batches each get a JSON-RPC error and the loop
//! carries on. Unknown methods are errors. A failed tool call sets `isError`.

use crate::groups;
use crate::json::{self, Value};
use crate::tool::Tool;
use std::io::{BufRead, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

/// Longest accepted input line, in bytes.
pub const MAX_LINE: usize = 4 * 1024 * 1024;

/// Maximum prefix bytes kept from an oversized line solely to extract a
/// top-level primitive JSON-RPC `"id"` for the `-32600` error reply (`C2-CB-1`).
const OVERSIZED_PREFIX_BYTES: usize = 64 * 1024;

const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub struct Server {
    pub name: &'static str,
    pub version: &'static str,
    pub instructions: &'static str,
    pub tools: &'static [Tool],
    pub groups: &'static [&'static str],
    /// The project folder, used to find AGENTS.md. `None` turns groups off.
    pub project: fn() -> Option<PathBuf>,
}

enum Next {
    Eof,
    Data(Vec<u8>),
    TooLong(Vec<u8>),
}

fn read_line(r: &mut impl BufRead) -> std::io::Result<Next> {
    let mut buf: Vec<u8> = Vec::new();
    let mut too_long = false;
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if buf.is_empty() && !too_long {
                Next::Eof
            } else if too_long {
                Next::TooLong(buf)
            } else {
                Next::Data(buf)
            });
        }
        let (take, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            if buf.len() + take > MAX_LINE + 1 {
                if buf.len() < OVERSIZED_PREFIX_BYTES {
                    let need = (OVERSIZED_PREFIX_BYTES - buf.len()).min(take);
                    buf.extend_from_slice(&chunk[..need]);
                } else {
                    buf.truncate(OVERSIZED_PREFIX_BYTES);
                    buf.shrink_to_fit();
                }
                too_long = true;
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        r.consume(take);
        if done {
            if too_long {
                return Ok(Next::TooLong(buf));
            }
            while matches!(buf.last(), Some(b'\n' | b'\r')) {
                buf.pop();
            }
            return Ok(Next::Data(buf));
        }
    }
}

pub fn serve(server: &Server) -> i32 {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    loop {
        let reply = match read_line(&mut input) {
            Ok(Next::Eof) => return 0,
            Ok(Next::TooLong(prefix)) => {
                let id = extract_prefix_id(&prefix);
                Some(rpc_error(
                    &id,
                    -32600,
                    &format!("line longer than {MAX_LINE} bytes"),
                ))
            }
            Ok(Next::Data(bytes)) if bytes.iter().all(u8::is_ascii_whitespace) => None,
            Ok(Next::Data(bytes)) => handle(server, &bytes),
            Err(e) => {
                eprintln!("{}: stdin error: {e}", server.name);
                return 1;
            }
        };
        if let Some(r) = reply {
            if writeln!(out, "{r}").and_then(|_| out.flush()).is_err() {
                return 0;
            }
        }
    }
}

/// Handle one raw line. `None` means no reply (a notification).
pub fn handle(server: &Server, bytes: &[u8]) -> Option<String> {
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => {
            return Some(rpc_error(
                &Value::Null,
                -32700,
                "parse error: input is not valid UTF-8",
            ))
        }
    };
    let msg = match json::parse(text) {
        Ok(v) => v,
        Err(e) => {
            return Some(rpc_error(
                &Value::Null,
                -32700,
                &format!("parse error: {e}"),
            ))
        }
    };
    if !matches!(msg, Value::Object(_)) {
        let why = if matches!(msg, Value::Array(_)) {
            "batches are not supported"
        } else {
            "request must be an object"
        };
        return Some(rpc_error(&Value::Null, -32600, why));
    }
    let id = msg.get("id");
    let id_ok = matches!(
        id,
        None | Some(Value::Null | Value::String(_) | Value::Number(_))
    );
    if !id_ok {
        return Some(rpc_error(
            &Value::Null,
            -32600,
            "id must be a string, number or null",
        ));
    }
    let reply_id = id.cloned().unwrap_or(Value::Null);
    match msg.get("jsonrpc").and_then(Value::as_str) {
        Some("2.0") => {}
        _ => return Some(rpc_error(&reply_id, -32600, "jsonrpc must be \"2.0\"")),
    }
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        // A response or garbage from the client; there is nothing to answer.
        return if id.is_some() {
            Some(rpc_error(&reply_id, -32600, "missing method"))
        } else {
            None
        };
    };
    let params = msg.get("params");
    let is_notification = id.is_none();
    let result = match method {
        "initialize" => Ok(initialize(server, params)),
        "ping" => Ok(Value::obj(vec![])),
        "tools/list" => Ok(list(server)),
        "tools/call" => call(server, params),
        m if m.starts_with("notifications/") => return None,
        m => Err((-32601, format!("method not found: {m}"))),
    };
    if is_notification {
        return None;
    }
    Some(match result {
        Ok(v) => rpc_ok(&reply_id, v),
        Err((code, m)) => rpc_error(&reply_id, code, &m),
    })
}

fn initialize(server: &Server, params: Option<&Value>) -> Value {
    let asked = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    let version = match asked {
        Some(v) if PROTOCOLS.contains(&v) => v,
        _ => PROTOCOLS[1],
    };
    let enabled = enabled(server);
    let mut text = server.instructions.to_string();
    if let Some(n) = &enabled.notice {
        text.push_str("\n\nNOTICE: ");
        text.push_str(n);
    }
    Value::obj(vec![
        ("protocolVersion", Value::str(version)),
        (
            "capabilities",
            Value::obj(vec![(
                "tools",
                Value::obj(vec![("listChanged", Value::Bool(false))]),
            )]),
        ),
        (
            "serverInfo",
            Value::obj(vec![
                ("name", Value::str(server.name)),
                ("version", Value::str(server.version)),
            ]),
        ),
        ("instructions", Value::String(text)),
    ])
}

fn enabled(server: &Server) -> groups::Enabled {
    let project = (server.project)();
    groups::enabled(server.tools, server.name, server.groups, project.as_deref())
}

fn list(server: &Server) -> Value {
    let enabled = enabled(server);
    let tools: Vec<Value> = enabled
        .tools
        .iter()
        .map(|t| {
            let mut d = t.description.to_string();
            if let Some(n) = &enabled.notice {
                d.push_str(" NOTICE: ");
                d.push_str(n);
            }
            let mut fields = vec![
                ("name", Value::str(t.name)),
                ("description", Value::String(d)),
                ("inputSchema", t.schema()),
            ];
            if t.read_only {
                fields.push((
                    "annotations",
                    Value::obj(vec![("readOnlyHint", Value::Bool(true))]),
                ));
            }
            Value::obj(fields)
        })
        .collect();
    Value::obj(vec![("tools", Value::Array(tools))])
}

fn call(server: &Server, params: Option<&Value>) -> Result<Value, (i64, String)> {
    let Some(params) = params.filter(|p| matches!(p, Value::Object(_))) else {
        return Err((-32602, "params must be an object with a tool name".into()));
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err((-32602, "params.name must be a string".into()));
    };
    let Some(tool) = server.tools.iter().find(|t| t.name == name) else {
        return Err((-32602, format!("unknown tool: {name}")));
    };
    let enabled = enabled(server);
    if !enabled.tools.iter().any(|t| t.name == name) {
        return Ok(tool_result(Err(format!(
            "tool {name} is switched off by the agent-tools block in AGENTS.md; change that line to use it"
        ))));
    }
    let args = params.get("arguments").unwrap_or(&Value::Null);
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let outcome =
        tool.validate(args).and_then(
            |a| match catch_unwind(AssertUnwindSafe(|| (tool.run)(&a))) {
                Ok(Ok(val)) => {
                    let safe = crate::fence::sanitize_json_value(val);
                    Ok(crate::defer::shape_compact(safe, verbose))
                }
                Ok(Err(e)) => Err(crate::fence::sanitize_text(&e)),
                Err(_) => {
                    Err("internal error: the tool panicked; nothing was reported as done".into())
                }
            },
        );
    Ok(tool_result(outcome))
}

fn tool_result(outcome: Result<Value, String>) -> Value {
    let (text, is_error) = match outcome {
        Ok(v) => (v.to_json(), false),
        Err(e) => (crate::fence::sanitize_text(&e), true),
    };
    Value::obj(vec![
        (
            "content",
            Value::Array(vec![Value::obj(vec![
                ("type", Value::str("text")),
                ("text", Value::String(text)),
            ])]),
        ),
        ("isError", Value::Bool(is_error)),
    ])
}

fn rpc_ok(id: &Value, result: Value) -> String {
    Value::obj(vec![
        ("jsonrpc", Value::str("2.0")),
        ("id", id.clone()),
        ("result", result),
    ])
    .to_json()
}

fn rpc_error(id: &Value, code: i64, message: &str) -> String {
    Value::obj(vec![
        ("jsonrpc", Value::str("2.0")),
        ("id", id.clone()),
        (
            "error",
            Value::obj(vec![
                ("code", Value::int(code)),
                ("message", Value::str(message)),
            ]),
        ),
    ])
    .to_json()
}

/// Extract any complete top-level primitive JSON-RPC `"id"` (string or number)
/// from the buffered prefix of an oversized request line (`C2-CB-1`). Returns
/// `Value::Null` when absent, nested, non-primitive, or truncated.
pub(crate) fn extract_prefix_id(prefix: &[u8]) -> Value {
    let mut i = skip_ws(prefix, 0);
    if prefix.get(i) != Some(&b'{') {
        return Value::Null;
    }
    i += 1;
    let mut found = Value::Null;
    loop {
        i = skip_ws(prefix, i);
        if prefix.get(i) != Some(&b'"') {
            break;
        }
        let Some((key, next)) = parse_prefix_string(prefix, i) else {
            break;
        };
        i = skip_ws(prefix, next);
        if prefix.get(i) != Some(&b':') {
            break;
        }
        i = skip_ws(prefix, i + 1);
        if key == "id" {
            match prefix.get(i) {
                Some(b'"') => match parse_prefix_string(prefix, i) {
                    Some((val, next)) => {
                        found = Value::String(val);
                        i = next;
                    }
                    None => break,
                },
                Some(b'-' | b'0'..=b'9') => match parse_prefix_number(prefix, i) {
                    Some((num, next)) => {
                        found = Value::Number(num);
                        i = next;
                    }
                    None => break,
                },
                _ => {
                    found = Value::Null;
                    let Some(next) = skip_prefix_value(prefix, i) else {
                        break;
                    };
                    i = next;
                }
            }
        } else {
            let Some(next) = skip_prefix_value(prefix, i) else {
                break;
            };
            i = next;
        }
        i = skip_ws(prefix, i);
        if prefix.get(i) == Some(&b',') {
            i += 1;
        } else {
            break;
        }
    }
    found
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn parse_prefix_string(b: &[u8], start: usize) -> Option<(String, usize)> {
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i = i.checked_add(2)?,
            b'"' => {
                let raw = std::str::from_utf8(&b[start..=i]).ok()?;
                let Value::String(s) = json::parse(raw).ok()? else {
                    return None;
                };
                return Some((s, i + 1));
            }
            c if c < 0x20 => return None,
            _ => i += 1,
        }
    }
    None
}

fn parse_prefix_number(b: &[u8], start: usize) -> Option<(String, usize)> {
    let mut i = start;
    while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']') {
        i += 1;
    }
    if i == start || i >= b.len() {
        return None;
    }
    let raw = std::str::from_utf8(&b[start..i]).ok()?;
    let Value::Number(n) = json::parse(raw).ok()? else {
        return None;
    };
    Some((n, i))
}

fn skip_prefix_value(b: &[u8], start: usize) -> Option<usize> {
    let first = *b.get(start)?;
    match first {
        b'"' => {
            let mut i = start + 1;
            while i < b.len() {
                match b[i] {
                    b'\\' => i = i.checked_add(2)?,
                    b'"' => return Some(i + 1),
                    _ => i += 1,
                }
            }
            None
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut in_str = false;
            let mut i = start;
            while i < b.len() {
                let c = b[i];
                if in_str {
                    if c == b'\\' {
                        i = i.checked_add(2)?;
                        continue;
                    }
                    if c == b'"' {
                        in_str = false;
                    }
                } else {
                    match c {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.checked_sub(1)?;
                            if depth == 0 {
                                return Some(i + 1);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
            {
                i += 1;
            }
            (i > start && i < b.len()).then_some(i)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn long_lines_are_skipped_not_buffered() {
        let mut data = vec![b'x'; MAX_LINE + 10];
        data.extend_from_slice(b"\n{}\n");
        let mut r = Cursor::new(data);
        assert!(matches!(read_line(&mut r).unwrap(), Next::TooLong(_)));
        assert!(matches!(read_line(&mut r).unwrap(), Next::Data(b) if b == b"{}"));
        assert!(matches!(read_line(&mut r).unwrap(), Next::Eof));
    }

    #[test]
    fn crlf_is_trimmed() {
        let mut r = Cursor::new(b"{}\r\n".to_vec());
        assert!(matches!(read_line(&mut r).unwrap(), Next::Data(b) if b == b"{}"));
    }
}
