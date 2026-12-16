//! End-to-end contract for the MCP stdio transport.
//!
//! The MCP transport is newline-delimited JSON-RPC. This test proves that the
//! real binary keeps stdout protocol-clean, ignores notifications, and exposes
//! the documented tool surface.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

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

fn run_requests(requests: &[Value]) -> std::process::Output {
    let mut child = start_server();
    {
        let stdin = child.stdin.as_mut().expect("MCP stdin");
        for request in requests {
            writeln!(stdin, "{}", serde_json::to_string(request).unwrap())
                .expect("write MCP request");
        }
        stdin.flush().expect("flush MCP requests");
    }

    // Keep stdin open until every expected response arrives. Closing it sooner
    // deliberately requests cancellation of work which has not completed.
    let mut stdout = BufReader::new(child.stdout.take().expect("MCP stdout"));
    let mut responses = Vec::new();
    for _ in requests {
        let mut line = String::new();
        let read = stdout.read_line(&mut line).expect("read MCP response");
        assert_ne!(read, 0, "MCP server closed stdout before all responses");
        responses.extend_from_slice(line.as_bytes());
    }
    drop(child.stdin.take());
    let mut output = child.wait_with_output().expect("wait for MCP server");
    output.stdout = responses;
    output
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let path =
        std::env::temp_dir().join(format!("relift-mcp-{label}-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&path).expect("create MCP test directory");
    path
}

fn documented_tool_arguments(markdown: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut tools = BTreeMap::new();
    for line in markdown.lines() {
        if !line.starts_with("| `relift_") {
            continue;
        }
        let columns = line.split('|').collect::<Vec<_>>();
        assert!(columns.len() >= 4, "malformed MCP tool row: {line}");
        let name = columns[1].trim().trim_matches('`').to_string();
        let arguments = columns[2]
            .split('`')
            .enumerate()
            .filter(|(index, _)| index % 2 == 1)
            .map(|(_, argument)| argument.to_string())
            .collect();
        tools.insert(name, arguments);
    }
    tools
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
    let mut stdout = BufReader::new(child.stdout.take().expect("MCP stdout"));
    let mut responses = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        let read = stdout.read_line(&mut line).expect("read MCP response");
        assert_ne!(read, 0, "notifications must not produce responses");
        responses.push(serde_json::from_str::<Value>(&line).expect("each stdout line is JSON"));
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait for MCP server");
    assert!(
        output.status.success(),
        "MCP server failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(responses.len(), 3);

    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "relift");

    assert_eq!(responses[1]["id"], 2);
    assert_eq!(
        responses[1]["result"]["tools"]
            .as_array()
            .expect("tools array")
            .len(),
        22
    );

    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"]["isError"], false);
    let count = responses[2]["result"]["structuredContent"]["count"]
        .as_u64()
        .expect("format count");
    assert!(count >= 154, "expected at least 154 formats, got {count}");
}

#[test]
fn mcp_documentation_arguments_match_the_runtime_schema() {
    let output = run_requests(&[json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/list",
        "params": {}
    })]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 MCP stdout");
    let response: Value = serde_json::from_str(stdout.trim()).expect("tools/list JSON response");
    let schemas = response["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| {
            (
                tool["name"].as_str().unwrap().to_string(),
                tool["inputSchema"]["properties"]
                    .as_object()
                    .expect("schema properties")
                    .keys()
                    .filter(|key| !matches!(key.as_str(), "cursor" | "page_size"))
                    .cloned()
                    .collect::<BTreeSet<_>>(),
            )
        })
        .collect::<BTreeMap<_, _>>();

    let docs_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/src/mcp.md");
    let markdown = std::fs::read_to_string(&docs_path)
        .unwrap_or_else(|error| panic!("could not read {}: {error}", docs_path.display()));
    let mut documented = documented_tool_arguments(&markdown);
    // These are common transport/result-pagination arguments, not operation-
    // specific CLI arguments. Their presence and validation are tested
    // separately; every tool-specific argument must still match the docs.
    for arguments in documented.values_mut() {
        arguments.retain(|argument| !matches!(argument.as_str(), "cursor" | "page_size"));
    }
    assert_eq!(
        schemas.keys().collect::<BTreeSet<_>>(),
        documented.keys().collect::<BTreeSet<_>>(),
        "MCP tool table and advertised tool list differ"
    );

    let mut drift_report = Vec::new();
    for (tool, schema_arguments) in &schemas {
        let documented_arguments = &documented[tool];
        let missing = schema_arguments
            .difference(documented_arguments)
            .cloned()
            .collect::<Vec<_>>();
        let stale = documented_arguments
            .difference(schema_arguments)
            .cloned()
            .collect::<Vec<_>>();
        if missing.is_empty() && stale.is_empty() {
            continue;
        }
        let report = json!({
            "tool": tool,
            "missing_from_docs": missing,
            "documented_but_not_in_schema": stale,
        });
        drift_report.push(report);
    }
    assert!(
        drift_report.is_empty(),
        "MCP documentation/schema drift:\n{}",
        serde_json::to_string_pretty(&drift_report).unwrap()
    );
}

#[test]
fn mcp_invalid_arguments_never_dispatch_or_create_output() {
    let temp = unique_temp_dir("invalid-params");
    let source = temp.join("source.img");
    std::fs::write(&source, vec![0u8; 512]).expect("write source fixture");
    let unknown_key_dest = temp.join("unknown-key-output.img");
    let wrong_type_dest = temp.join("wrong-type-output.img");

    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "relift_image",
                "arguments": {
                    "source": source.to_string_lossy(),
                    "dest": unknown_key_dest.to_string_lossy(),
                    "confirmed": true
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "relift_image",
                "arguments": {
                    "source": source.to_string_lossy(),
                    "dest": wrong_type_dest.to_string_lossy(),
                    "verify": "false"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "relift_formats", "arguments": {} }
        }),
    ];
    let output = run_requests(&requests);
    assert!(
        output.status.success(),
        "MCP server failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 MCP stdout");
    let responses = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("JSON response"))
        .collect::<Vec<_>>();
    assert_eq!(responses.len(), 3, "unexpected stdout:\n{stdout}");

    for (response, id, argument) in [
        (&responses[0], 10, "confirmed"),
        (&responses[1], 11, "verify"),
    ] {
        assert_eq!(response["id"], id);
        assert_eq!(response["error"]["code"], -32602, "{response}");
        assert!(response.get("result").is_none(), "{response}");
        let message = response["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("relift_image") && message.contains(argument),
            "unclear invalid-params error: {message}"
        );
    }
    assert!(
        !unknown_key_dest.exists(),
        "unknown key reached imaging and created output"
    );
    assert!(
        !wrong_type_dest.exists(),
        "wrong boolean type reached imaging and created output"
    );
    assert_eq!(responses[2]["result"]["isError"], false);

    std::fs::remove_dir_all(temp).expect("remove MCP test directory");
}

#[test]
fn mcp_invalid_cursors_fail_before_tool_dispatch() {
    let output = run_requests(&[
        json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "relift_timeline",
                "arguments": { "session": "session-that-must-not-be-read", "cursor": "bad" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "relift_triage",
                "arguments": { "dir": "directory-that-must-not-be-read", "cursor": 9 }
            }
        }),
    ]);
    assert!(output.status.success());
    let responses = String::from_utf8(output.stdout)
        .expect("UTF-8 MCP stdout")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("JSON response"))
        .collect::<Vec<_>>();
    assert_eq!(responses.len(), 2);
    for (response, id) in responses.iter().zip([30, 31]) {
        assert_eq!(response["id"], id);
        assert_eq!(response["error"]["code"], -32602, "{response}");
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cursor"));
        // A dispatched tool would instead return its missing session/directory
        // as a tool-level isError result.
        assert!(response.get("result").is_none(), "{response}");
    }
}

#[test]
fn mcp_artifact_results_are_capped_and_continue() {
    let temp = unique_temp_dir("artifact-pages");
    let source = temp.join("artifacts.txt");
    let mut contents = String::new();
    for index in 0..150 {
        contents.push_str(&format!("user{index}@example.com\n"));
    }
    std::fs::write(&source, contents).expect("write artifact fixture");
    let arguments = json!({
        "source": source.to_string_lossy(),
        "types": ["email"],
        "limit": 500,
        "page_size": 25
    });
    let first_output = run_requests(&[json!({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "tools/call",
        "params": { "name": "relift_artifacts", "arguments": arguments.clone() }
    })]);
    assert!(first_output.status.success());
    assert!(first_output.stdout.len() <= 256 * 1024 + 1);
    let first: Value = serde_json::from_slice(&first_output.stdout).expect("first page JSON");
    assert_eq!(first["result"]["isError"], false, "{first}");
    let first_page = &first["result"]["structuredContent"]["page"];
    assert_eq!(first_page["shown"], 25);
    assert_eq!(first_page["offset"], 0);
    assert_eq!(first_page["total_records"], 150);
    let cursor = first_page["next_cursor"]
        .as_str()
        .expect("first page continuation")
        .to_string();

    let mut next_arguments = arguments;
    next_arguments["cursor"] = json!(cursor);
    let second_output = run_requests(&[json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": { "name": "relift_artifacts", "arguments": next_arguments }
    })]);
    assert!(second_output.status.success());
    assert!(second_output.stdout.len() <= 256 * 1024 + 1);
    let second: Value = serde_json::from_slice(&second_output.stdout).expect("second page JSON");
    assert_eq!(second["result"]["isError"], false, "{second}");
    assert_eq!(second["result"]["structuredContent"]["page"]["offset"], 25);
    assert_eq!(second["result"]["structuredContent"]["page"]["shown"], 25);
    assert_ne!(
        first["result"]["structuredContent"]["artifacts"][0]["value"],
        second["result"]["structuredContent"]["artifacts"][0]["value"]
    );

    std::fs::remove_dir_all(temp).expect("remove artifact test directory");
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
    let output = run_requests(&[json!({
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
    })]);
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
