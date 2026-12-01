//! End-to-end contract for the MCP stdio transport.
//!
//! The MCP transport is newline-delimited JSON-RPC. This test proves that the
//! real binary keeps stdout protocol-clean, ignores notifications, and exposes
//! the documented tool surface.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn start_server() -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch relift MCP server")
}

#[test]
fn mcp_stdio_is_newline_delimited_json_rpc() {
    let mut child = start_server();
    {
        let stdin = child.stdin.as_mut().expect("MCP stdin");
        for request in [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "relift-contract", "version": "1" }
                }
            }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "relift_formats", "arguments": {} }
            }),
        ] {
            writeln!(stdin, "{}", serde_json::to_string(&request).unwrap())
                .expect("write MCP request");
        }
        stdin.flush().expect("flush MCP requests");
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("wait for MCP server");
    assert!(
        output.status.success(),
        "MCP server failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("UTF-8 MCP stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "notifications must not produce responses; stdout was:\n{stdout}"
    );

    let mut responses = Vec::new();
    for line in lines {
        responses.push(serde_json::from_str::<Value>(line).expect("each stdout line is JSON"));
    }

    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "relift");

    assert_eq!(responses[1]["id"], 2);
    assert_eq!(
        responses[1]["result"]["tools"]
            .as_array()
            .expect("tools array")
            .len(),
        15
    );

    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"]["isError"], false);
    let count = responses[2]["result"]["structuredContent"]["count"]
        .as_u64()
        .expect("format count");
    assert!(count >= 154, "expected at least 154 formats, got {count}");
}

#[test]
fn mcp_rejects_unsupported_transports() {
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(["mcp", "--transport", "tcp"])
        .output()
        .expect("run relift mcp --transport tcp");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("only \"stdio\" is implemented"),
        "unexpected stderr:\n{stderr}"
    );
}

#[test]
fn mcp_stdout_stays_clean_when_a_tool_fails() {
    let mut child = start_server();
    {
        let stdin = child.stdin.as_mut().expect("MCP stdin");
        writeln!(
            stdin,
            "{}",
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "relift_recover",
                    "arguments": {
                        "session": "missing-session",
                        "dest": "missing-destination",
                        "dry_run": false
                    }
                }
            }))
            .unwrap()
        )
        .expect("write MCP request");
        stdin.flush().expect("flush MCP request");
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("wait for MCP server");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 MCP stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "unexpected stdout:\n{stdout}");
    let response: Value = serde_json::from_str(lines[0]).expect("valid JSON response");
    assert_eq!(response["result"]["isError"], true);
    assert_eq!(
        response["result"]["structuredContent"]["kind"],
        "invalid_request"
    );
}
