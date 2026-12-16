//! Read-only Model Context Protocol (MCP) server over stdio.
//!
//! The server speaks newline-delimited JSON-RPC 2.0, as required by the MCP
//! stdio transport. Nothing is ever printed to stdout except protocol
//! messages; diagnostics go to stderr.
//!
//! Safety is enforced here as well as in the core:
//! * sources are always opened read-only;
//! * a raw device requires `allow_raw_device: true`, which an agent should only
//!   set after the human confirms the device path;
//! * recovery is a dry run unless `dry_run: false` and `confirm: true`;
//! * imaging a raw device requires `confirm: true`;
//! * destination separation is still enforced by `relift-core`.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use anyhow::{bail, Context};
use relift_core::carve::{registered_format_count, registered_formats};
use relift_core::devices::{
    doctor, doctor_with_options, list_devices, probe_raw_device, DoctorOptions,
};
use relift_core::entropy::{self, EntropyOptions};
use relift_core::exif;
use relift_core::filter::CandidateFilter;
use relift_core::fuzzy::{self, FuzzyAlgorithm};
use relift_core::hash::{hash_file_with, HashAlgorithm};
use relift_core::hashdb::HashDb;
use relift_core::imaging::{create_image, ImageOptions};
use relift_core::partitions::read_partition_table;
use relift_core::recover::{confidence_rank, run_recovery, RecoverOptions};
use relift_core::salvage::{self, SalvageOptions};
use relift_core::scan::{run_scan, ScanRequest};
use relift_core::session::{load_header, CandidateReader, ManualVolume};
use relift_core::source::{
    looks_like_device, open_source, BufferSource, ReadOnlySource, SourceKind, WindowReader,
};
use relift_core::sqlite::{self, SqliteOptions};
use relift_core::timeline::{build_timeline, TimelineOptions};
use relift_core::triage::{
    histogram_from, scan_artifacts, scan_strings, scan_wordlist, ArtifactKind, ArtifactOptions,
    StringsOptions, WordlistOptions,
};
use relift_core::util::parse_size;
use relift_core::winart::{self, WinArtifactOptions};
use relift_core::{SCHEMA_VERSION, VERSION};
use serde_json::{json, Value};

use crate::parse_confidence;

const SUPPORTED_PROTOCOLS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
const LATEST_PROTOCOL: &str = "2025-06-18";
/// Identification buffers at most 16 MiB per input, rather than allocating the
/// full size of an arbitrary image or device. Larger inputs must be carved with
/// a bounded source window through the dedicated carving tools instead.
const MCP_IDENTIFY_MAX_BYTES: u64 = 16 * 1024 * 1024;

const MCP_MAX_IN_FLIGHT: usize = 4;
const MCP_DEFAULT_PAGE_RECORDS: usize = 100;
const MCP_MAX_PAGE_RECORDS: usize = 1000;
/// Includes the JSON-RPC envelope, textual content and structuredContent.
/// Responses which cannot be paged below this limit fail rather than writing an
/// unbounded line to the stdio transport.
const MCP_MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Leave room for a normal request ID and JSON-RPC envelope while a worker
/// chooses a page size. `write_response` still enforces the exact final limit.
const MCP_RESPONSE_ENVELOPE_RESERVE: usize = 4096;
const MCP_CURSOR_VERSION: &str = "r1";

/// Serve MCP requests until stdin closes.
pub(crate) fn serve(transport: &str, listen: &str) -> anyhow::Result<u8> {
    if transport != "stdio" {
        bail!(
            "unsupported MCP transport {transport:?}; only \"stdio\" is implemented. \
             Point the client at the relift process and let it use stdin/stdout. \
             (--listen {listen} is reserved for a future TCP transport.)"
        );
    }
    eprintln!("relift MCP server {VERSION} (stdio) ready");
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let dispatcher = |name: &str, args: &Value, cancelled: Arc<AtomicBool>| {
        dispatch_tool_with_cancellation(name, args, cancelled)
    };
    run_server(std::io::BufReader::new(stdin), &mut out, &dispatcher)?;
    out.flush().context("flush MCP responses")?;
    Ok(0)
}

type ToolDispatcher = dyn Fn(&str, &Value, Arc<AtomicBool>) -> anyhow::Result<Value> + Send + Sync;

#[derive(Debug)]
struct PreparedToolCall {
    name: String,
    arguments: Value,
    fingerprint: u64,
    cursor_offset: usize,
    page_size: usize,
}

struct ToolJob {
    id: Value,
    key: String,
    call: PreparedToolCall,
    cancelled: Arc<AtomicBool>,
}

struct ActiveRequest {
    cancelled: Arc<AtomicBool>,
    exclusive: bool,
}

enum ServerEvent {
    Line(std::io::Result<String>),
    Eof,
    Complete { key: String, response: Value },
}

enum RequestAction {
    Respond(Option<Value>),
    Tool { id: Value, params: Value },
    Cancel(Value),
}

/// Run a bounded worker pool while a separate reader keeps cancellation and EOF
/// responsive. Only the coordinator writes stdout, so JSON lines cannot race or
/// interleave. The dispatcher is injectable for deterministic transport tests.
fn run_server<R, W>(reader: R, out: &mut W, dispatcher: &ToolDispatcher) -> anyhow::Result<()>
where
    R: BufRead + Send,
    W: Write,
{
    std::thread::scope(|scope| {
        let (event_tx, event_rx) = mpsc::channel::<ServerEvent>();
        let reader_tx = event_tx.clone();
        let reader_handle = scope.spawn(move || {
            for line in reader.lines() {
                if reader_tx.send(ServerEvent::Line(line)).is_err() {
                    return;
                }
            }
            let _ = reader_tx.send(ServerEvent::Eof);
        });

        // The queue is bounded as well as the active-request registry. The
        // registry is the authoritative cap because workers and queued jobs
        // together must never exceed MCP_MAX_IN_FLIGHT.
        let (job_tx, job_rx) = mpsc::sync_channel::<ToolJob>(MCP_MAX_IN_FLIGHT);
        let mut job_tx = Some(job_tx);
        let job_rx = Arc::new(Mutex::new(job_rx));
        let mut workers = Vec::with_capacity(MCP_MAX_IN_FLIGHT);
        for _ in 0..MCP_MAX_IN_FLIGHT {
            let jobs = Arc::clone(&job_rx);
            let completions = event_tx.clone();
            workers.push(scope.spawn(move || loop {
                let job = {
                    let received = match jobs.lock() {
                        Ok(receiver) => receiver.recv(),
                        Err(_) => break,
                    };
                    match received {
                        Ok(job) => job,
                        Err(_) => break,
                    }
                };
                let key = job.key.clone();
                let id = job.id.clone();
                let cancelled = Arc::clone(&job.cancelled);
                let response = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_prepared_tool(&job.call, &cancelled, dispatcher)
                })) {
                    Ok(Ok(result)) => success_response(id, result),
                    Ok(Err(error)) => error_response(id, error.code, &error.message),
                    Err(_) => error_response(id, -32603, "internal error: tool worker panicked"),
                };
                if completions
                    .send(ServerEvent::Complete { key, response })
                    .is_err()
                {
                    break;
                }
            }));
        }
        drop(event_tx);

        let mut active = HashMap::<String, ActiveRequest>::new();
        let mut shutting_down = false;
        let mut result = anyhow::Result::Ok(());

        while !shutting_down || !active.is_empty() {
            let event = match event_rx.recv() {
                Ok(event) => event,
                Err(_) => {
                    if result.is_ok() {
                        result = Err(anyhow::anyhow!("MCP event channel closed unexpectedly"));
                    }
                    break;
                }
            };
            match event {
                ServerEvent::Line(Ok(line)) => {
                    if shutting_down || line.trim().is_empty() {
                        continue;
                    }
                    let immediate = match request_action(line.trim()) {
                        RequestAction::Respond(response) => response,
                        RequestAction::Cancel(request_id) => {
                            if let Some(request) = active.get(&request_id_key(&request_id)) {
                                request.cancelled.store(true, Ordering::Relaxed);
                            }
                            None
                        }
                        RequestAction::Tool { id, params } => {
                            let key = request_id_key(&id);
                            let mut response = None;
                            if active.contains_key(&key) {
                                response = Some(error_response(
                                    id.clone(),
                                    -32600,
                                    "invalid request: a tools/call with this ID is already active",
                                ));
                            } else {
                                match prepare_tool_call(&params) {
                                    Err(error) => {
                                        response = Some(error_response(
                                            id.clone(),
                                            error.code,
                                            &error.message,
                                        ));
                                    }
                                    Ok(call) => {
                                        let exclusive = is_exclusive_operation(&call);
                                        if active.len() >= MCP_MAX_IN_FLIGHT {
                                            response = Some(error_response(
                                                id.clone(),
                                                -32000,
                                                "MCP tool worker limit reached; retry after an active request completes",
                                            ));
                                        } else if exclusive
                                            && active.values().any(|request| request.exclusive)
                                        {
                                            response = Some(error_response(
                                                id.clone(),
                                                -32000,
                                                "another scan, image, or writing recovery is active; retry after it completes",
                                            ));
                                        } else {
                                            let cancelled = Arc::new(AtomicBool::new(false));
                                            let job = ToolJob {
                                                id: id.clone(),
                                                key: key.clone(),
                                                call,
                                                cancelled: Arc::clone(&cancelled),
                                            };
                                            let send_result = job_tx.as_ref().ok_or_else(|| {
                                                anyhow::anyhow!("MCP worker queue is closed")
                                            });
                                            match send_result {
                                                Err(error) => {
                                                    if result.is_ok() {
                                                        result = Err(error);
                                                    }
                                                    response = Some(error_response(
                                                        id.clone(),
                                                        -32603,
                                                        "internal error: MCP worker queue is closed",
                                                    ));
                                                }
                                                Ok(sender) => match sender.try_send(job) {
                                                    Ok(()) => {
                                                        active.insert(
                                                            key,
                                                            ActiveRequest {
                                                                cancelled,
                                                                exclusive,
                                                            },
                                                        );
                                                    }
                                                    Err(mpsc::TrySendError::Full(_)) => {
                                                        response = Some(error_response(
                                                            id.clone(),
                                                            -32000,
                                                            "MCP tool worker queue is full; retry after an active request completes",
                                                        ));
                                                    }
                                                    Err(mpsc::TrySendError::Disconnected(_)) => {
                                                        response = Some(error_response(
                                                            id.clone(),
                                                            -32603,
                                                            "internal error: MCP workers are unavailable",
                                                        ));
                                                    }
                                                },
                                            }
                                        }
                                    }
                                }
                            }
                            response
                        }
                    };
                    if let Some(response) = immediate {
                        if let Err(error) = write_response(out, response) {
                            if result.is_ok() {
                                result = Err(error);
                            }
                            cancel_all_workers(&active);
                            job_tx.take();
                            shutting_down = true;
                        }
                    }
                }
                ServerEvent::Line(Err(error)) => {
                    if result.is_ok() {
                        result = Err(error).context("read MCP request");
                    }
                    cancel_all_workers(&active);
                    job_tx.take();
                    shutting_down = true;
                }
                ServerEvent::Eof => {
                    if !active.is_empty() {
                        eprintln!(
                            "MCP stdin closed; requesting cancellation of {} active tool(s)",
                            active.len()
                        );
                    }
                    cancel_all_workers(&active);
                    job_tx.take();
                    shutting_down = true;
                }
                ServerEvent::Complete { key, response } => {
                    if active.remove(&key).is_none() {
                        continue;
                    }
                    // The worker observes cancellation before dispatch and
                    // before returning its result. Do not retroactively cancel
                    // work that had already completed when EOF was processed.
                    if let Err(error) = write_response(out, response) {
                        if result.is_ok() {
                            result = Err(error);
                        }
                        cancel_all_workers(&active);
                        job_tx.take();
                        shutting_down = true;
                    }
                }
            }
        }

        job_tx.take();
        cancel_all_workers(&active);
        for worker in workers {
            if worker.join().is_err() && result.is_ok() {
                result = Err(anyhow::anyhow!("MCP tool worker terminated unexpectedly"));
            }
        }
        if reader_handle.join().is_err() && result.is_ok() {
            result = Err(anyhow::anyhow!("MCP input reader terminated unexpectedly"));
        }
        result
    })
}

fn cancel_all_workers(active: &HashMap<String, ActiveRequest>) {
    for request in active.values() {
        request.cancelled.store(true, Ordering::Relaxed);
    }
}

fn request_id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_else(|_| "null".to_string())
}

fn success_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn response_for_outcome(id: Value, outcome: Result<Value, McpError>) -> Value {
    match outcome {
        Ok(result) => success_response(id, result),
        Err(error) => error_response(id, error.code, &error.message),
    }
}

/// Enforce the transport's hard byte cap even for control responses and errors.
fn write_response(out: &mut dyn Write, response: Value) -> anyhow::Result<()> {
    let id = response.get("id").cloned().unwrap_or(Value::Null);
    let mut bytes = serde_json::to_vec(&response).context("serialize MCP response")?;
    if bytes.len() > MCP_MAX_RESPONSE_BYTES {
        bytes = serde_json::to_vec(&error_response(
            id.clone(),
            -32603,
            "response exceeded the MCP response-size cap; retry with a smaller page_size or a narrower query",
        ))
        .context("serialize bounded MCP error")?;
    }
    if bytes.len() > MCP_MAX_RESPONSE_BYTES {
        bytes = serde_json::to_vec(&error_response(
            Value::Null,
            -32603,
            "response exceeded the MCP response-size cap",
        ))
        .context("serialize bounded MCP error")?;
    }
    out.write_all(&bytes).context("write MCP response")?;
    out.write_all(b"\n").context("terminate MCP response")?;
    out.flush().context("flush MCP response")
}

fn request_action(line: &str) -> RequestAction {
    let request: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => {
            return RequestAction::Respond(Some(error_response(
                Value::Null,
                -32700,
                &format!("parse error: {error}"),
            )))
        }
    };
    let id = request.get("id").cloned();
    let method = match request.get("method").and_then(Value::as_str) {
        Some(method) => method,
        None => {
            return RequestAction::Respond(
                id.map(|id| error_response(id, -32600, "invalid request: missing method")),
            )
        }
    };
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    // Notifications, including notifications/cancelled, never receive their
    // own response. Cancellation targets the original request ID instead.
    let Some(id) = id else {
        if method == "notifications/cancelled" {
            if let Some(request_id) = params.get("requestId") {
                return RequestAction::Cancel(request_id.clone());
            }
        }
        return RequestAction::Respond(None);
    };
    if method == "tools/call" {
        return RequestAction::Tool { id, params };
    }
    let outcome = match method {
        "initialize" => Ok(initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "resources/list" => Ok(json!({ "resources": resource_definitions() })),
        "resources/read" => read_resource(&params),
        other => Err(McpError::method_not_found(other)),
    };
    RequestAction::Respond(Some(response_for_outcome(id, outcome)))
}

/// Handle one JSON-RPC line synchronously for focused unit tests. The stdio
/// server uses `request_action` and its worker pool instead.
#[cfg(test)]
fn handle_line(line: &str) -> Option<Value> {
    match request_action(line) {
        RequestAction::Respond(response) => response,
        RequestAction::Cancel(_) => None,
        RequestAction::Tool { id, params } => Some(response_for_outcome(id, call_tool(&params))),
    }
}

#[derive(Debug)]
struct McpError {
    code: i64,
    message: String,
}

impl McpError {
    fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: message.into(),
        }
    }

    fn method_not_found(method: &str) -> Self {
        Self {
            code: -32601,
            message: format!("method not found: {method}"),
        }
    }

    fn cancelled() -> Self {
        Self {
            code: -32800,
            message: "request cancelled".to_string(),
        }
    }
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn initialize(params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(LATEST_PROTOCOL);
    let protocol = if SUPPORTED_PROTOCOLS.contains(&requested) {
        requested
    } else {
        LATEST_PROTOCOL
    };
    json!({
        "protocolVersion": protocol,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "listChanged": false }
        },
        "serverInfo": {
            "name": "relift",
            "title": "Relift read-only recovery engine",
            "version": VERSION
        },
        "instructions": "Relift recovers deleted files from disk images and raw devices. \
            Scanning is read-only. Start with relift_scan, inspect results with relift_list, \
            then run relift_recover with dry_run=true (the default) and show the plan to the \
            human. Only call relift_recover with dry_run=false and confirm=true after the \
            human approves the destination and selection. Never recover onto the source \
            device."
    })
}

#[cfg(test)]
fn call_tool(params: &Value) -> Result<Value, McpError> {
    let call = prepare_tool_call(params)?;
    let dispatcher = |name: &str, args: &Value, cancelled: Arc<AtomicBool>| {
        dispatch_tool_with_cancellation(name, args, cancelled)
    };
    run_prepared_tool(&call, &Arc::new(AtomicBool::new(false)), &dispatcher)
}

fn run_prepared_tool(
    call: &PreparedToolCall,
    cancelled: &Arc<AtomicBool>,
    dispatcher: &ToolDispatcher,
) -> Result<Value, McpError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(McpError::cancelled());
    }
    let value = match dispatcher(&call.name, &call.arguments, Arc::clone(cancelled)) {
        Ok(value) => value,
        Err(error) => {
            if cancelled.load(Ordering::Relaxed) {
                return Err(McpError::cancelled());
            }
            return Ok(tool_failure(&error));
        }
    };
    if cancelled.load(Ordering::Relaxed) {
        return Err(McpError::cancelled());
    }
    bounded_tool_success(call, value)
}

fn is_exclusive_operation(call: &PreparedToolCall) -> bool {
    match call.name.as_str() {
        // Scans persist a session, imaging creates an image, and non-dry-run
        // recovery writes files. Never let a second such operation slip past
        // the worker queue or the per-tool consent/destination gates.
        "relift_scan" | "relift_image" => true,
        "relift_recover" => optional_bool(&call.arguments, "dry_run") == Some(false),
        _ => false,
    }
}

fn tool_success(value: Value) -> Value {
    let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
    let mut result = json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    });
    if value.is_object() {
        result["structuredContent"] = value;
    }
    result
}

fn tool_failure(error: &anyhow::Error) -> Value {
    let message = format!("{error:#}");
    json!({
        "content": [{ "type": "text", "text": format!("relift error: {message}") }],
        "structuredContent": {
            "error": message,
            "kind": error_kind(error)
        },
        "isError": true
    })
}

fn error_kind(error: &anyhow::Error) -> &'static str {
    match error.downcast_ref::<relift_core::error::Error>() {
        Some(relift_core::error::Error::UnsafeDestination(_)) => "unsafe_destination",
        Some(relift_core::error::Error::SourceMismatch(_)) => "source_mismatch",
        Some(relift_core::error::Error::Cancelled) => "cancelled",
        Some(_) => "runtime",
        None => "invalid_request",
    }
}

/// Validate the JSON types advertised by `tools/list` before a tool can open a
/// source or create output. This intentionally covers only the schema features
/// used by the tool definitions: required properties, closed objects, scalar
/// types, and typed array items. Semantic checks (ranges, enums, paths, and
/// safety gates) remain in the individual tools.
fn validate_tool_arguments(name: &str, args: &Value) -> Result<(), McpError> {
    let tools = tool_definitions();
    let Some(tool) = tools.iter().find(|tool| tool["name"] == name) else {
        // Preserve the existing tool-level error for unknown tool names.
        return Ok(());
    };
    validate_against_input_schema(args, &tool["inputSchema"]).map_err(|message| {
        McpError::invalid_params(format!("invalid arguments for {name}: {message}"))
    })
}

fn validate_against_input_schema(args: &Value, schema: &Value) -> Result<(), String> {
    let args = args
        .as_object()
        .ok_or_else(|| "arguments must be a JSON object".to_string())?;
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| "tool input schema has no properties object".to_string())?;

    if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
        for key in args.keys() {
            if !properties.contains_key(key) {
                return Err(format!("unknown argument {key:?}"));
            }
        }
    }

    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for key in required.iter().filter_map(Value::as_str) {
            if !args.contains_key(key) {
                return Err(format!("missing required argument {key:?}"));
            }
        }
    }

    for (key, value) in args {
        let Some(property) = properties.get(key) else {
            continue;
        };
        validate_argument_type(key, value, property)?;
    }
    Ok(())
}

fn validate_argument_type(key: &str, value: &Value, schema: &Value) -> Result<(), String> {
    let expected = schema
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("argument {key:?} has no advertised type"))?;
    if expected == "array" {
        let items = value.as_array().ok_or_else(|| {
            format!(
                "argument {key:?} must be an array, got {}",
                json_type_name(value)
            )
        })?;
        if let Some(item_schema) = schema.get("items") {
            let item_type = item_schema.get("type").and_then(Value::as_str);
            for (index, item) in items.iter().enumerate() {
                if let Some(item_type) = item_type {
                    if !value_matches_type(item, item_type) {
                        return Err(format!(
                            "argument {key:?} item {index} must be {}, got {}",
                            json_type_description(item_type),
                            json_type_name(item)
                        ));
                    }
                }
            }
        }
        return Ok(());
    }

    if value_matches_type(value, expected) {
        Ok(())
    } else {
        Err(format!(
            "argument {key:?} must be {}, got {}",
            json_type_description(expected),
            json_type_name(value)
        ))
    }
}

fn value_matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        // Every MCP integer argument is read through Value::as_u64.
        "integer" => value.as_u64().is_some(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    }
}

fn json_type_description(expected: &str) -> &'static str {
    match expected {
        "string" => "a string",
        "boolean" => "a boolean",
        "integer" => "a non-negative integer",
        "array" => "an array",
        "object" => "an object",
        "number" => "a number",
        "null" => "null",
        _ => "the advertised JSON type",
    }
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn result_pagination_supported(name: &str) -> bool {
    matches!(
        name,
        "relift_capabilities"
            | "relift_devices"
            | "relift_doctor"
            | "relift_formats"
            | "relift_list"
            | "relift_session_info"
            | "relift_partitions"
            | "relift_strings"
            | "relift_artifacts"
            | "relift_exif"
            | "relift_timeline"
            | "relift_hash"
            | "relift_identify"
            | "relift_triage"
            | "relift_fuzzy"
            | "relift_sqlite"
            | "relift_salvage"
            | "relift_entropy"
            | "relift_winartifacts"
    )
}

fn prepare_tool_call(params: &Value) -> Result<PreparedToolCall, McpError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| McpError::invalid_params("tools/call requires a tool name"))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !arguments.is_object() {
        return Err(McpError::invalid_params(
            "tools/call arguments must be a JSON object",
        ));
    }
    validate_tool_arguments(name, &arguments)?;

    let mut dispatch_arguments = arguments.clone();
    if let Some(object) = dispatch_arguments.as_object_mut() {
        object.remove("cursor");
        object.remove("page_size");
    }
    let fingerprint = tool_argument_fingerprint(name, &dispatch_arguments);
    let page_size = match optional_u64(&arguments, "page_size") {
        Some(value) if value == 0 || value > MCP_MAX_PAGE_RECORDS as u64 => {
            return Err(McpError::invalid_params(format!(
                "invalid arguments for {name}: \"page_size\" must be between 1 and {MCP_MAX_PAGE_RECORDS}"
            )))
        }
        Some(value) => value as usize,
        None => MCP_DEFAULT_PAGE_RECORDS,
    };
    let cursor_offset = match optional_str(&arguments, "cursor") {
        Some(cursor) => parse_page_cursor(cursor, name, fingerprint)?,
        None => 0,
    };
    Ok(PreparedToolCall {
        name: name.to_string(),
        arguments: dispatch_arguments,
        fingerprint,
        cursor_offset,
        page_size,
    })
}

fn tool_argument_fingerprint(name: &str, arguments: &Value) -> u64 {
    let canonical = serde_json::to_string(arguments).unwrap_or_else(|_| "null".to_string());
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut hasher);
    canonical.hash(&mut hasher);
    hasher.finish()
}

fn parse_page_cursor(cursor: &str, name: &str, fingerprint: u64) -> Result<usize, McpError> {
    let invalid = || {
        McpError::invalid_params(format!(
            "invalid arguments for {name}: \"cursor\" is malformed or does not match this tool and its arguments"
        ))
    };
    let mut parts = cursor.split('.');
    let version = parts.next().ok_or_else(invalid)?;
    let fingerprint_text = parts.next().ok_or_else(invalid)?;
    let offset_text = parts.next().ok_or_else(invalid)?;
    if parts.next().is_some()
        || version != MCP_CURSOR_VERSION
        || fingerprint_text.len() != 16
        || offset_text.len() != 16
    {
        return Err(invalid());
    }
    let cursor_fingerprint = u64::from_str_radix(fingerprint_text, 16).map_err(|_| invalid())?;
    let offset = u64::from_str_radix(offset_text, 16).map_err(|_| invalid())?;
    if cursor_fingerprint != fingerprint {
        return Err(invalid());
    }
    usize::try_from(offset).map_err(|_| invalid())
}

fn encode_page_cursor(fingerprint: u64, offset: usize) -> String {
    format!("{MCP_CURSOR_VERSION}.{fingerprint:016x}.{offset:016x}")
}

fn result_array_paths(value: &Value) -> Vec<(Vec<String>, usize)> {
    fn collect(value: &Value, prefix: &mut Vec<String>, arrays: &mut Vec<(Vec<String>, usize)>) {
        let Some(object) = value.as_object() else {
            return;
        };
        for (key, child) in object {
            prefix.push(key.clone());
            if let Some(array) = child.as_array() {
                arrays.push((prefix.clone(), array.len()));
            } else if child.is_object() {
                collect(child, prefix, arrays);
            }
            prefix.pop();
        }
    }

    let mut arrays = Vec::new();
    collect(value, &mut Vec::new(), &mut arrays);
    arrays
}

fn value_at_path<'a>(mut value: &'a Value, path: &[String]) -> Option<&'a Value> {
    for key in path {
        value = value.as_object()?.get(key)?;
    }
    Some(value)
}

fn value_at_path_mut<'a>(mut value: &'a mut Value, path: &[String]) -> Option<&'a mut Value> {
    for key in path {
        value = value.as_object_mut()?.get_mut(key)?;
    }
    Some(value)
}

/// Apply one record window across the collection arrays in a tool result. A
/// global offset makes the page cap apply to the whole response rather than
/// allowing every array (artifacts, histogram and wordlist, for example) to
/// independently exceed it. Continuations rerun only read-only tools; write
/// operations never advertise cursor arguments.
fn page_tool_value(
    call: &PreparedToolCall,
    value: &Value,
    limit: usize,
) -> Result<(Value, usize, bool), McpError> {
    if !result_pagination_supported(&call.name) {
        return Ok((value.clone(), 0, false));
    }

    if value.is_array() {
        let total = value.as_array().map_or(0, Vec::len);
        if call.cursor_offset > total {
            return Err(McpError::invalid_params(format!(
                "invalid arguments for {}: \"cursor\" is beyond the current result set",
                call.name
            )));
        }
        let end = call.cursor_offset.saturating_add(limit).min(total);
        let shown = end.saturating_sub(call.cursor_offset);
        let next_offset = call.cursor_offset.saturating_add(shown);
        let next_cursor =
            (next_offset < total).then(|| encode_page_cursor(call.fingerprint, next_offset));
        let paged = json!({
            "items": value.as_array().unwrap()[call.cursor_offset..end].to_vec(),
            "page": {
                "offset": call.cursor_offset,
                "limit": limit,
                "shown": shown,
                "total_records": total,
                "next_cursor": next_cursor,
            }
        });
        return Ok((paged, total, true));
    }

    if !value.is_object() {
        return Ok((value.clone(), 0, false));
    }
    // Walk objects, but deliberately do not descend into arrays: columns or
    // values inside one timeline/SQLite/artifact record are part of that record,
    // not independent result collections. Nested histogram and wordlist arrays
    // are therefore paged without splitting a record's own structure.
    let arrays = result_array_paths(value);
    if arrays.is_empty() {
        return Ok((value.clone(), 0, false));
    }
    let total = arrays
        .iter()
        .fold(0usize, |total, (_, length)| total.saturating_add(*length));
    if call.cursor_offset > total {
        return Err(McpError::invalid_params(format!(
            "invalid arguments for {}: \"cursor\" is beyond the current result set",
            call.name
        )));
    }

    let mut paged = value.clone();
    let window_end = call.cursor_offset.saturating_add(limit);
    let mut base = 0usize;
    let mut shown = 0usize;
    for (path, length) in arrays {
        let end = base.saturating_add(length);
        let start_in_window = call.cursor_offset.max(base);
        let end_in_window = window_end.min(end);
        let replacement = if start_in_window < end_in_window {
            let local_start = start_in_window - base;
            let local_end = end_in_window - base;
            shown = shown.saturating_add(local_end - local_start);
            let array = value_at_path(value, &path)
                .and_then(Value::as_array)
                .expect("result array path must remain valid");
            array[local_start..local_end].to_vec()
        } else {
            Vec::new()
        };
        *value_at_path_mut(&mut paged, &path).expect("mutable result array path") =
            Value::Array(replacement);
        base = end;
    }
    let next_offset = call.cursor_offset.saturating_add(shown);
    let next_cursor =
        (next_offset < total).then(|| encode_page_cursor(call.fingerprint, next_offset));
    paged["page"] = json!({
        "offset": call.cursor_offset,
        "limit": limit,
        "shown": shown,
        "total_records": total,
        "next_cursor": next_cursor,
    });
    Ok((paged, total, true))
}

fn response_has_room(result: &Value) -> bool {
    serde_json::to_vec(&success_response(Value::Null, result.clone()))
        .map(|bytes| {
            bytes.len().saturating_add(MCP_RESPONSE_ENVELOPE_RESERVE) <= MCP_MAX_RESPONSE_BYTES
        })
        .unwrap_or(false)
}

fn bounded_tool_success(call: &PreparedToolCall, value: Value) -> Result<Value, McpError> {
    let mut limit = call.page_size.max(1);
    loop {
        let (paged, total, pageable) = page_tool_value(call, &value, limit)?;
        let result = tool_success(paged);
        if response_has_room(&result) {
            return Ok(result);
        }
        if !pageable || limit == 1 || total == 0 {
            return Err(McpError {
                code: -32603,
                message: format!(
                    "{} result exceeds the {}-byte MCP response cap; narrow the query or use a smaller existing record limit",
                    call.name, MCP_MAX_RESPONSE_BYTES
                ),
            });
        }
        limit = (limit / 2).max(1);
    }
}

#[cfg(test)]
fn dispatch_tool(name: &str, args: &Value) -> anyhow::Result<Value> {
    dispatch_tool_with_cancellation(name, args, Arc::new(AtomicBool::new(false)))
}

fn dispatch_tool_with_cancellation(
    name: &str,
    args: &Value,
    cancelled: Arc<AtomicBool>,
) -> anyhow::Result<Value> {
    match name {
        "relift_capabilities" => Ok(capabilities()),
        "relift_devices" => tool_devices(args),
        "relift_doctor" => tool_doctor(args),
        "relift_formats" => Ok(json!({
            "count": registered_format_count(),
            "formats": registered_formats(),
            "note": "A registered format is not a guarantee. Candidates are emitted only when the \
                     format-specific structural validator accepts them."
        })),
        "relift_scan" => tool_scan(args, cancelled),
        "relift_list" => tool_list(args),
        "relift_session_info" => tool_session_info(args),
        "relift_recover" => tool_recover(args, cancelled),
        "relift_image" => tool_image(args, cancelled),
        "relift_partitions" => tool_partitions(args),
        "relift_strings" => tool_strings(args),
        "relift_artifacts" => tool_artifacts(args),
        "relift_exif" => tool_exif(args),
        "relift_timeline" => tool_timeline(args),
        "relift_hash" => tool_hash(args),
        "relift_identify" => tool_identify(args),
        "relift_triage" => tool_triage(args),
        "relift_fuzzy" => tool_fuzzy(args),
        "relift_sqlite" => tool_sqlite(args),
        "relift_salvage" => tool_salvage(args),
        "relift_entropy" => tool_entropy(args),
        "relift_winartifacts" => tool_winartifacts(args),
        other => bail!("unknown tool {other:?}; call tools/list to discover available tools"),
    }
}

fn tool_devices(args: &Value) -> anyhow::Result<Value> {
    match optional_str(args, "source") {
        Some(source) => {
            let allow = optional_bool(args, "allow_raw_device").unwrap_or(false);
            if !allow {
                bail!("probing a raw device requires source and allow_raw_device=true after human confirmation");
            }
            let device = probe_raw_device(Path::new(source), allow)?;
            Ok(serde_json::to_value(device)?)
        }
        None => {
            if optional_bool(args, "allow_raw_device").unwrap_or(false) {
                bail!("allow_raw_device requires an exact source path");
            }
            Ok(serde_json::to_value(list_devices())?)
        }
    }
}

fn tool_doctor(args: &Value) -> anyhow::Result<Value> {
    let report = match optional_str(args, "raw_device") {
        Some(path) => doctor_with_options(DoctorOptions {
            raw_device: Some(PathBuf::from(path)),
            allow_raw_device: optional_bool(args, "allow_raw_device").unwrap_or(false),
        })?,
        None => {
            if optional_bool(args, "allow_raw_device").unwrap_or(false) {
                bail!("allow_raw_device requires an exact raw_device path");
            }
            doctor()
        }
    };
    Ok(serde_json::to_value(report)?)
}

fn capabilities() -> Value {
    json!({
        "tool": "relift",
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "mcp_protocols": SUPPORTED_PROTOCOLS,
        "filesystems": ["ntfs", "fat12/16/32", "exfat", "ext2/3/4"],
        "quarantined_filesystems": ["hfs+", "apfs", "btrfs", "xfs", "refs", "f2fs", "zfs", "reiserfs", "iso9660", "udf"],
        "carve_formats": registered_format_count(),
        "safety": {
            "source_access": "read-only",
            "destination_rule": "recovery output must be on a different physical volume; enforced by relift-core",
            "recover_default": "dry_run",
            "recover_write_gate": "dry_run=false requires confirm=true",
            "raw_device_gate": "enumeration is metadata-only; scan, recover, image and raw probes/doctor require allow_raw_device=true for an exact raw device",
            "raw_image_gate": "imaging a raw device additionally requires confirm=true"
        },
        "mcp": {
            "max_in_flight_tools": MCP_MAX_IN_FLIGHT,
            "max_response_bytes": MCP_MAX_RESPONSE_BYTES,
            "default_page_records": MCP_DEFAULT_PAGE_RECORDS,
            "max_page_records": MCP_MAX_PAGE_RECORDS,
            "cooperative_cancellation": ["relift_scan", "relift_recover", "relift_image"],
            "other_tools": "Cancellation is observed before and after dispatch; the active core operation is not interruptible.",
            "exclusive_operations": "scan, image, and writing recovery do not run concurrently with another exclusive operation"
        },
        "limitations": [
            "SSD TRIM normally makes deleted content unrecoverable",
            "full-format or overwritten sectors cannot be recovered",
            "BitLocker/LUKS headers are detected only; credential-based unlock/decryption is unimplemented and Relift does not crack or bypass encryption",
            "fragmented files may be partial; confidence reflects the evidence",
            "validation evidence includes deterministic fixtures, a 12-case OS-created loopback run, and one user-authorized physical USB SSD run; these are not statistical recovery rates"
        ]
    })
}

fn tool_scan(args: &Value, cancelled: Arc<AtomicBool>) -> anyhow::Result<Value> {
    ensure_tool_not_cancelled(&cancelled)?;
    let source = required_str(args, "source")?;
    let session = required_str(args, "session")?;
    let src = open_mcp_source(source, args, "scan")?;

    let mode = optional_str(args, "mode").unwrap_or("quick");
    if !mode.eq_ignore_ascii_case("quick") && !mode.eq_ignore_ascii_case("deep") {
        bail!("mode must be \"quick\" or \"deep\"");
    }
    let mut request = ScanRequest::new(session);
    request.cancelled = cancelled;
    request.include_live = optional_bool(args, "include_live").unwrap_or(false);
    request.carve =
        optional_bool(args, "carve").unwrap_or(false) || mode.eq_ignore_ascii_case("deep");
    request.max_candidates = optional_u64(args, "max_candidates")
        .unwrap_or(1_000_000)
        .clamp(1, usize::MAX as u64) as usize;
    request.carve_formats =
        relift_core::carve::parse_format_selection(&optional_str_array(args, "carve_formats")?)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    request.resume = optional_bool(args, "resume").unwrap_or(false);
    request.jobs = optional_u64(args, "jobs")
        .map(|v| v.clamp(1, 64) as usize)
        .unwrap_or(1);
    request.recursive_depth = optional_u64(args, "recursive_depth")
        .map(|v| v.clamp(0, 10) as u32)
        .unwrap_or(0);
    request.manual_volume = match (optional_str(args, "offset"), optional_str(args, "length")) {
        (Some(offset), Some(length)) => Some(ManualVolume {
            offset: parse_bytes(offset, "offset")?,
            length: parse_bytes(length, "length")?,
        }),
        (None, None) => None,
        _ => bail!("offset and length must be supplied together"),
    };

    let mut progress = |_progress: relift_core::scan::ScanProgress| {};
    let header = run_scan(src.as_ref(), &request, &mut progress)?;
    Ok(json!({
        "session": session,
        "status": header.status,
        "source": header.source,
        "filesystems": header.filesystems,
        "summary": header.summary,
        "warnings": header.warnings,
        "schema": header.schema
    }))
}

fn tool_list(args: &Value) -> anyhow::Result<Value> {
    let session = required_str(args, "session")?;
    let limit = optional_u64(args, "limit").unwrap_or(100).clamp(1, 1000) as usize;
    let offset = optional_u64(args, "offset").unwrap_or(0);
    let min_confidence = optional_str(args, "min_confidence")
        .map(parse_confidence)
        .transpose()?;
    let filter = CandidateFilter::parse_all(&optional_str_array(args, "filter")?)?;

    let mut reader = CandidateReader::open(session)?;
    let mut total = 0u64;
    let mut shown = Vec::new();
    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate?;
        if let Some(minimum) = min_confidence {
            if confidence_rank(candidate.confidence.label) < confidence_rank(minimum) {
                continue;
            }
        }
        if filter
            .as_ref()
            .is_some_and(|filter| !filter.matches(&candidate))
        {
            continue;
        }
        if total >= offset && shown.len() < limit {
            shown.push(serde_json::to_value(&candidate)?);
        }
        total = total.saturating_add(1);
    }
    Ok(json!({
        "session": session,
        "total_matching": total,
        "offset": offset,
        "shown": shown.len(),
        "has_more": total > offset.saturating_add(shown.len() as u64),
        "candidates": shown
    }))
}

fn tool_session_info(args: &Value) -> anyhow::Result<Value> {
    let session = required_str(args, "session")?;
    let header = load_header(session)?;
    let mut reader = CandidateReader::open(session)?;
    let mut candidate_count = 0u64;
    while let Some(candidate) = reader.next_candidate() {
        candidate?;
        candidate_count = candidate_count.saturating_add(1);
    }
    Ok(json!({
        "header": header,
        "candidate_count": candidate_count
    }))
}

fn tool_recover(args: &Value, cancelled: Arc<AtomicBool>) -> anyhow::Result<Value> {
    ensure_tool_not_cancelled(&cancelled)?;
    let dry_run = optional_bool(args, "dry_run").unwrap_or(true);
    if !dry_run && !optional_bool(args, "confirm").unwrap_or(false) {
        bail!(
            "recover with dry_run=false writes files; pass confirm=true only after the human \
             approves the destination and selection"
        );
    }
    let session = required_str(args, "session")?;
    let destination = required_str(args, "dest")?;
    let header = load_header(session)?;
    let source_path = optional_str(args, "source")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(&header.source.path));
    ensure_mcp_raw_path_confirmed(&source_path, args, "recover")?;
    let recovery_map = optional_str(args, "mapfile")
        .map(|path| relift_core::map_recovery::RecoveryMap::load(path, header.source.size))
        .transpose()?;
    let src = match &recovery_map {
        Some(map) => relift_core::map_recovery::open_source_with_recovery_map(&source_path, map)?,
        None => open_source(&source_path)?,
    };
    gate_raw_device(src.as_ref(), args, "recover")?;
    let allow_map_partial = optional_bool(args, "allow_map_partial").unwrap_or(false);
    if allow_map_partial && recovery_map.is_none() {
        bail!("allow_map_partial requires a mapfile for the exact opened source");
    }

    let mut options = RecoverOptions::new(destination);
    options.cancelled = cancelled;
    options.dry_run = dry_run;
    options.verify = optional_bool(args, "verify").unwrap_or(true);
    options.min_confidence = optional_str(args, "min_confidence")
        .map(parse_confidence)
        .transpose()?;
    options.ids = optional_u64_array(args, "ids")?.map(|ids| ids.into_iter().collect());
    options.filter = CandidateFilter::parse_all(&optional_str_array(args, "filter")?)?;
    options.recovery_map = recovery_map;
    options.allow_map_partial = allow_map_partial;

    let mut progress = |_progress: relift_core::recover::RecoveryProgress| {};
    let summary = run_recovery(Path::new(session), src.as_ref(), &options, &mut progress)?;
    Ok(serde_json::to_value(summary)?)
}

fn tool_image(args: &Value, cancelled: Arc<AtomicBool>) -> anyhow::Result<Value> {
    ensure_tool_not_cancelled(&cancelled)?;
    let source = required_str(args, "source")?;
    let destination = required_str(args, "dest")?;
    let src = open_mcp_source(source, args, "image")?;
    let is_raw = src.identity().kind == SourceKind::RawDevice;
    if is_raw && !optional_bool(args, "confirm").unwrap_or(false) {
        bail!(
            "imaging a raw device requires confirm=true only after the human confirms the \
             device path and the destination volume"
        );
    }
    let options = ImageOptions {
        verify: optional_bool(args, "verify").unwrap_or(true),
        retries: optional_u64(args, "retries").unwrap_or(3).min(100) as u32,
        retry_passes: optional_u64(args, "retry_passes").unwrap_or(2).min(100) as u32,
        mapfile: optional_str(args, "mapfile").map(PathBuf::from),
        cancelled,
        ..ImageOptions::default()
    };
    let mut progress = |_done: u64, _total: u64| {};
    let result = create_image(
        src.as_ref(),
        Path::new(destination),
        &options,
        &mut progress,
    )?;
    Ok(serde_json::to_value(result)?)
}

fn tool_partitions(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "partitions")?;
    let table = read_partition_table(src.as_ref())?;
    Ok(serde_json::to_value(table)?)
}

fn tool_strings(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "strings")?;
    let limit = optional_u64(args, "limit").unwrap_or(1000).min(10_000) as usize;
    let options = StringsOptions {
        offset: optional_str(args, "offset")
            .map(|value| parse_bytes(value, "offset"))
            .transpose()?
            .unwrap_or(0),
        length: optional_str(args, "length")
            .map(|value| parse_bytes(value, "length"))
            .transpose()?,
        min_length: optional_u64(args, "min_length").unwrap_or(4).clamp(1, 4096) as usize,
        max_length: optional_u64(args, "max_length")
            .unwrap_or(4096)
            .clamp(4, 65536) as usize,
        ascii: !optional_bool(args, "utf16_only").unwrap_or(false),
        utf16le: !optional_bool(args, "ascii_only").unwrap_or(false),
    };
    let mut hits = Vec::new();
    let summary = scan_strings(&*src, &options, &mut |hit| {
        if hits.len() < limit {
            hits.push(hit);
        }
    })?;
    Ok(json!({
        "source": source,
        "summary": summary,
        "shown": hits.len(),
        "truncated": summary.hits > hits.len() as u64,
        "strings": hits
    }))
}

fn tool_artifacts(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "artifacts")?;
    let kinds = ArtifactKind::parse_list(&optional_str_array(args, "types")?)?;
    let histogram = optional_bool(args, "histogram").unwrap_or(false);
    let strings_options = StringsOptions {
        offset: optional_str(args, "offset")
            .map(|value| parse_bytes(value, "offset"))
            .transpose()?
            .unwrap_or(0),
        length: optional_str(args, "length")
            .map(|value| parse_bytes(value, "length"))
            .transpose()?,
        min_length: optional_u64(args, "min_length").unwrap_or(4).clamp(4, 4096) as usize,
        ..StringsOptions::default()
    };
    let options = ArtifactOptions {
        strings: strings_options.clone(),
        kinds,
        limit: optional_u64(args, "limit")
            .map(|limit| limit.min(250_000) as usize)
            .unwrap_or(if histogram { 250_000 } else { 10_000 }),
    };
    let summary = scan_artifacts(&*src, &options)?;
    let histogram = histogram.then(|| {
        histogram_from(
            &summary.artifacts,
            optional_u64(args, "top").unwrap_or(100) as usize,
        )
    });
    let wordlist = if optional_bool(args, "wordlist").unwrap_or(false) {
        Some(scan_wordlist(
            &*src,
            &WordlistOptions {
                strings: strings_options,
                min_length: optional_u64(args, "word_min").unwrap_or(4).clamp(1, 256) as usize,
                max_length: optional_u64(args, "word_max").unwrap_or(64).clamp(1, 4096) as usize,
                limit: optional_u64(args, "word_limit")
                    .unwrap_or(10_000)
                    .min(100_000) as usize,
                lowercase: optional_bool(args, "word_lowercase").unwrap_or(false),
            },
        )?)
    } else {
        None
    };
    Ok(serde_json::json!({
        "artifacts": summary.artifacts,
        "strings_scanned": summary.strings_scanned,
        "bytes_scanned": summary.bytes_scanned,
        "truncated": summary.truncated,
        "histogram": histogram,
        "wordlist": wordlist,
    }))
}

fn tool_exif(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "exif")?;
    let offset = optional_str(args, "offset")
        .map(|value| parse_bytes(value, "offset"))
        .transpose()?
        .unwrap_or(0);
    let length = optional_str(args, "length")
        .map(|value| parse_bytes(value, "length"))
        .transpose()?
        .unwrap_or(4 << 20);
    let metadata = exif::read(&*src, offset, length)?;
    Ok(json!({
        "source": source,
        "offset": offset,
        "found": metadata.is_some(),
        "metadata": metadata
    }))
}

fn tool_timeline(args: &Value) -> anyhow::Result<Value> {
    let session = required_str(args, "session")?;
    let options = TimelineOptions {
        include_undated: optional_bool(args, "include_undated").unwrap_or(false),
    };
    let (summary, rows) = build_timeline(session, options)?;
    Ok(json!({ "session": session, "summary": summary, "rows": rows }))
}

fn tool_hash(args: &Value) -> anyhow::Result<Value> {
    let paths = optional_str_array(args, "paths")?;
    if paths.is_empty() {
        bail!("hash requires a non-empty paths array");
    }
    let mut algorithms = Vec::new();
    for item in optional_str(args, "algorithm")
        .unwrap_or("sha256")
        .split(',')
    {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let algorithm = HashAlgorithm::parse(item)
            .ok_or_else(|| anyhow::anyhow!("unknown hash algorithm {item:?}"))?;
        if !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    }
    if algorithms.is_empty() {
        algorithms.push(HashAlgorithm::Sha256);
    }
    let hash_set = match optional_str(args, "nsrl") {
        Some(path) => {
            let (db, stats) = HashDb::load(path)?;
            if db.is_empty() {
                bail!("hash set {path} contains no usable digests");
            }
            for algorithm in [HashAlgorithm::Sha1, HashAlgorithm::Md5] {
                if !algorithms.contains(&algorithm) {
                    algorithms.push(algorithm);
                }
            }
            Some((db, stats))
        }
        None => None,
    };

    let mut files = Vec::new();
    let pathbufs: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    crate::collect_files(
        &pathbufs,
        optional_bool(args, "recursive").unwrap_or(false),
        &mut files,
    )?;
    let mut records = Vec::new();
    for path in files {
        let size = std::fs::metadata(&path)
            .with_context(|| format!("could not stat {}", path.display()))?
            .len();
        let mut record = json!({
            "path": path.display().to_string(),
            "size": size,
            "known_good": Value::Null,
        });
        let mut known_good = None;
        for algorithm in &algorithms {
            let digest = hash_file_with(*algorithm, &path)?;
            if hash_set
                .as_ref()
                .is_some_and(|(db, _)| db.contains(&digest))
            {
                known_good = Some(true);
            }
            record[algorithm.as_str()] = Value::String(digest);
        }
        if hash_set.is_some() {
            record["known_good"] = Value::Bool(known_good.unwrap_or(false));
        }
        records.push(record);
    }
    Ok(json!({
        "algorithms": algorithms.iter().map(|algorithm| algorithm.as_str()).collect::<Vec<_>>(),
        "hash_set": hash_set.as_ref().map(|(_, stats)| stats),
        "files": records
    }))
}

fn mcp_window(src: &dyn ReadOnlySource, args: &Value) -> anyhow::Result<(u64, u64)> {
    let offset = optional_str(args, "offset")
        .map(|value| parse_bytes(value, "offset"))
        .transpose()?
        .unwrap_or(0);
    if offset > src.len() {
        bail!(
            "offset {offset} is beyond the end of the source ({} bytes)",
            src.len()
        );
    }
    let length = optional_str(args, "length")
        .map(|value| parse_bytes(value, "length"))
        .transpose()?
        .unwrap_or(src.len() - offset)
        .min(src.len() - offset);
    Ok((offset, length))
}

fn tool_fuzzy(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "fuzzy")?;
    let name = optional_str(args, "algorithm").unwrap_or("ssdeep");
    let algorithm = FuzzyAlgorithm::parse(name)
        .ok_or_else(|| anyhow::anyhow!("unknown fuzzy algorithm {name:?}"))?;
    let (offset, length) = mcp_window(&*src, args)?;
    let mut reader = WindowReader::new(&*src, offset, length);
    let digest = fuzzy::hash_reader(algorithm, &mut reader)?;
    let score =
        optional_str(args, "compare").map(|expected| fuzzy::compare(algorithm, &digest, expected));
    Ok(json!({
        "source": source,
        "algorithm": algorithm.as_str(),
        "offset": offset,
        "length": length,
        "digest": digest,
        "score": score,
    }))
}

fn tool_sqlite(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "sqlite")?;
    let (offset, length) = mcp_window(&*src, args)?;
    let options = SqliteOptions {
        include_live: optional_bool(args, "include_live").unwrap_or(false),
        include_schema: optional_bool(args, "include_schema").unwrap_or(false),
        max_records: optional_u64(args, "max_records")
            .unwrap_or(10_000)
            .clamp(1, 1_000_000) as usize,
        ..SqliteOptions::default()
    };
    let include_wal = optional_bool(args, "include_wal").unwrap_or(false);
    let include_journal = optional_bool(args, "include_journal").unwrap_or(false);
    let mut scan = sqlite::carve(&*src, offset, length, &options)?;
    if include_wal || include_journal {
        if Path::new(source).is_file() {
            if let Some(database) = scan.databases.first().cloned() {
                for (kind, enabled) in [
                    (sqlite::CompanionKind::Wal, include_wal),
                    (sqlite::CompanionKind::Journal, include_journal),
                ] {
                    if !enabled {
                        continue;
                    }
                    match sqlite::carve_companion_file(Path::new(source), kind, &database, &options)
                    {
                        Ok(Some(mut companion)) => {
                            let room = options.max_records.saturating_sub(scan.records.len());
                            if companion.records.len() > room {
                                companion.records.truncate(room);
                                companion
                                    .warnings
                                    .push(format!("record limit {} reached", options.max_records));
                            }
                            scan.records.append(&mut companion.records);
                            scan.companions.push(companion);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            scan.warnings
                                .push(format!("{}-{}: {err}", source, kind.as_str()))
                        }
                    }
                }
            } else {
                scan.warnings
                    .push("no SQLite database found; companion files were not scanned".into());
            }
        } else {
            scan.warnings
                .push("companion scanning requires a database file path, not a raw device".into());
        }
    }
    let tables = optional_str_array(args, "tables")?;
    if !tables.is_empty() {
        scan.records.retain(|record| {
            record
                .table
                .as_ref()
                .is_some_and(|table| tables.iter().any(|want| want.eq_ignore_ascii_case(table)))
        });
    }
    let mut value = scan.to_json(&options);
    value["source"] = json!(source);
    Ok(value)
}

fn tool_salvage(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "salvage")?;
    let (offset, length) = mcp_window(&*src, args)?;
    let options = SalvageOptions {
        max_entry_bytes: optional_str(args, "max_entry_bytes")
            .map(|value| parse_bytes(value, "max_entry_bytes"))
            .transpose()?
            .unwrap_or(32 * 1024 * 1024) as usize,
        require_crc: optional_bool(args, "require_crc").unwrap_or(true),
        max_entries: optional_u64(args, "max_entries")
            .unwrap_or(1000)
            .clamp(1, 10_000) as usize,
    };
    let report = salvage::salvage_zip(&*src, offset, length, &options)?;
    let mut value = report.to_json();
    value["source"] = json!(source);
    value["note"] = json!(
        "Listing only. Use the CLI `relift salvage --dest DIR` to write recovered entries after \
         destination validation."
    );
    Ok(value)
}

fn tool_entropy(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "entropy")?;
    let (offset, length) = mcp_window(&*src, args)?;
    let options = EntropyOptions {
        block_size: optional_u64(args, "block_size")
            .unwrap_or(4096)
            .clamp(512, 1024 * 1024) as usize,
        max_blocks: optional_u64(args, "max_blocks")
            .unwrap_or(65_536)
            .clamp(1, 1_000_000) as usize,
        ..EntropyOptions::default()
    };
    let map = entropy::analyze(&*src, offset, length, &options)?;
    let mut value = map.to_json();
    if !optional_bool(args, "include_blocks").unwrap_or(false) {
        value["blocks"] = json!([]);
        value["blocks_omitted"] = json!(map.blocks.len());
    }
    value["source"] = json!(source);
    Ok(value)
}

fn tool_winartifacts(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "winartifacts")?;
    let (offset, length) = mcp_window(&*src, args)?;
    let options = WinArtifactOptions {
        max_records: optional_u64(args, "max_records")
            .unwrap_or(10_000)
            .clamp(1, 1_000_000) as usize,
        min_year: optional_u64(args, "min_year").unwrap_or(1980) as i64,
        max_year: optional_u64(args, "max_year").unwrap_or(2200) as i64,
    };
    let scan = winart::scan(&*src, offset, length, &options)?;
    let mut value = scan.to_json();
    value["source"] = json!(source);
    Ok(value)
}

fn tool_identify(args: &Value) -> anyhow::Result<Value> {
    let paths = optional_str_array(args, "paths")?;
    if paths.is_empty() {
        bail!("identify requires a non-empty paths array");
    }
    let mut results = Vec::new();
    for path in paths {
        let src = open_mcp_source(&path, args, "identify")?;
        let inspected = src.len().min(MCP_IDENTIFY_MAX_BYTES);
        let mut buf = vec![0u8; inspected as usize];
        src.read_exact_at(0, &mut buf)
            .with_context(|| format!("could not read {path}"))?;
        let identified = identify_mcp_bytes(&buf)?;
        results.push(serde_json::json!({
            "path": path,
            "size": src.len(),
            "inspected_bytes": buf.len(),
            "truncated": src.len() > inspected,
            "format": identified.format,
            "category": identified.category,
            "confidence": identified.confidence,
        }));
    }
    Ok(json!({ "results": results }))
}

fn tool_triage(args: &Value) -> anyhow::Result<Value> {
    let dir = required_str(args, "dir")?;
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => bail!("could not read directory {dir}: {err}"),
    };
    let mut per_type: HashMap<String, usize> = HashMap::new();
    let mut total = 0u64;
    let mut total_bytes: u64 = 0;
    let mut mismatches = Vec::new();
    let mut duplicates: HashMap<String, Vec<String>> = HashMap::new();

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let size = metadata.len();
        total_bytes += size;
        total += 1;
        let buf = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let identified = identify_mcp_bytes(&buf)?;
        *per_type.entry(identified.format.clone()).or_insert(0) += 1;

        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_lower = ext.to_ascii_lowercase();
            if ext_lower != identified.format
                && !identified.format.is_empty()
                && identified.format != "unknown"
            {
                let aliases = [("jpeg", "jpg"), ("mov", "mp4"), ("htm", "html")];
                let is_alias = aliases.iter().any(|(a, b)| {
                    (ext_lower == *a && identified.format == *b)
                        || (ext_lower == *b && identified.format == *a)
                });
                if !is_alias {
                    mismatches.push(serde_json::json!({
                        "path": path.display().to_string(),
                        "extension": ext_lower,
                        "identified": identified.format,
                    }));
                }
            }
        }

        let digest = sha256_bytes(&buf);
        duplicates
            .entry(digest)
            .or_default()
            .push(path.display().to_string());
    }

    let duplicate_groups: Vec<Vec<String>> = duplicates
        .into_values()
        .filter(|paths| paths.len() > 1)
        .collect();

    Ok(json!({
        "dir": dir,
        "total_files": total,
        "total_bytes": total_bytes,
        "per_type": per_type,
        "mismatches": mismatches,
        "duplicate_groups": duplicate_groups,
    }))
}

/// Identify a bounded in-memory buffer using the carve validators. No probe
/// files are created and scanner failures are never converted into a false
/// "unknown" result.
fn identify_mcp_bytes(buf: &[u8]) -> anyhow::Result<IdentifiedMcp> {
    use relift_core::carve::{scan_volume, CarveOptions};
    use relift_core::fs::VolumeRef;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let src = BufferSource::new(buf);
    let volume = VolumeRef::new(0, src.len());
    let options = CarveOptions {
        min_size: 1,
        max_candidates: 10,
        cancelled: Arc::new(AtomicBool::new(false)),
        formats: None,
        custom_carvers: None,
        allocation_map: None,
        block_size: 512,
        block_offset: 0,
        dedup: false,
        jobs: 1,
        recursive_depth: 0,
        embed_max_bytes: 32 * 1024 * 1024,
        extract_dir: None,
    };
    let mut sink = relift_core::fs::VecSink::default();
    let mut progress = |_a: u64, _b: u64| {};
    scan_volume(&src, &volume, &options, &mut sink, &mut progress)?;

    Ok(if let Some(best) = sink.items.first() {
        IdentifiedMcp {
            format: best.format.clone(),
            category: category_from_format(&best.format),
            confidence: best.confidence.score,
        }
    } else {
        IdentifiedMcp::unknown()
    })
}

fn sha256_bytes(buf: &[u8]) -> String {
    use relift_core::hash::Hasher;
    let mut hasher = Hasher::new();
    hasher.update(buf);
    hasher.finish_hex()
}

#[derive(Debug, Clone)]
struct IdentifiedMcp {
    format: String,
    category: String,
    confidence: u8,
}

impl IdentifiedMcp {
    fn unknown() -> Self {
        Self {
            format: "unknown".to_string(),
            category: "unknown".to_string(),
            confidence: 0,
        }
    }
}

fn category_from_format(format: &str) -> String {
    let lower = format.to_ascii_lowercase();
    match lower.as_str() {
        "jpg" | "png" | "gif" | "bmp" | "tiff" | "webp" | "heic" | "avif" | "tga" | "pcx"
        | "pbm" | "pgm" | "ppm" | "ico" | "icns" | "cur" | "emf" | "wmf" | "cdr" | "ai" | "eps"
        | "ps" | "indd" | "xcf" | "psd" | "kra" | "afd" | "mng" | "jng" | "ras" | "jp2" | "j2k"
        | "glb" | "usdc" | "ani" | "ktx" | "qoi" | "ff" | "ktx2" | "astc" | "pvr" | "blp"
        | "tif" | "cr2" | "nef" | "arw" | "dng" | "rwl" | "pef" | "3fr" | "bay" | "cap" | "cs1"
        | "dcr" | "dcs" | "k25" | "kdc" | "mdc" | "mos" | "nrw" | "ptx" | "pxn" | "r3d" | "raw"
        | "sr2" | "srw" | "dds" | "exr" => "image".to_string(),
        "pdf" | "djvu" | "rtf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pub"
        | "wpd" | "wps" | "xlr" | "mdb" | "accdb" | "one" | "pages" | "numbers" | "key" | "fb2"
        | "tex" | "lyx" => "document".to_string(),
        "zip" | "7z" | "rar" | "rar5" | "gz" | "bz2" | "xz" | "zst" | "tar" | "cab" | "ace"
        | "arj" | "lzh" | "lzo" | "par2" | "rpm" | "xar" | "deb" | "bkf" | "arc" | "zoo"
        | "wim" | "lz4" | "ar" | "cpio" | "avro" | "pak" | "zim" | "unity3d" | "vpk" | "pck"
        | "gguf" => "archive".to_string(),
        "mp4" | "mov" | "m4v" | "3gp" | "mkv" | "flv" | "swf" | "mxf" | "dpx" | "hdr" | "asf"
        | "vob" | "avi" | "ts" | "webm" | "fli" | "cin" | "ivf" | "y4m" => "video".to_string(),
        "mp3" | "wav" | "ogg" | "flac" | "amr" | "aac" | "m4a" | "wma" | "aiff" | "au" | "mid"
        | "it" | "xm" | "s3m" | "mod" | "ape" | "voc" | "shn" | "spx" | "wv" | "tta" | "rf64"
        | "sf2" | "qoa" => "audio".to_string(),
        "exe" | "dll" | "sys" | "com" | "macho" | "class" | "dex" | "pdb" | "psexe" => {
            "executable".to_string()
        }
        "ttf" | "otf" | "woff" | "woff2" | "pfb" | "pcf" => "font".to_string(),
        "sqlite" | "mdf" | "ldf" | "ibd" | "dbf" | "cdx" | "fpt" | "par" => "database".to_string(),
        "ost" | "dbx" | "msg" | "nsf" | "mbx" | "eml" | "pst" => "email".to_string(),
        "e01" | "gho" | "dar" | "vhd" | "vhdx" | "vmdk" | "qcow" | "qcow2" | "vdi" | "dmg"
        | "iso" | "squashfs" | "erofs" | "romfs" | "cramfs" | "jfs" | "befs" | "ufs"
        | "hfsplus" | "reiserfs" | "uimage" | "dtb" | "trx" | "simg" | "npy" | "h5" | "hdf5"
        | "md2" => "system".to_string(),
        _ => "unknown".to_string(),
    }
}

fn parse_bytes(value: &str, field: &str) -> anyhow::Result<u64> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| anyhow::anyhow!("invalid {field} hexadecimal byte size {value:?}"));
    }
    parse_size(value).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid {field} byte size {value:?}; use decimal, 0x hex, or K/KiB/M/MiB/G/GiB suffixes"
        )
    })
}

fn ensure_tool_not_cancelled(cancelled: &AtomicBool) -> anyhow::Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(relift_core::error::Error::Cancelled.into());
    }
    Ok(())
}

fn ensure_mcp_raw_path_confirmed(path: &Path, args: &Value, operation: &str) -> anyhow::Result<()> {
    // RawDeviceSource::open fingerprints the device immediately. Consent must
    // therefore be checked from the path before any device content is read.
    if looks_like_device(path) && !optional_bool(args, "allow_raw_device").unwrap_or(false) {
        bail!(
            "{operation} source {} is a raw device; pass allow_raw_device=true only after the human confirms this exact path and that the device is not mounted",
            path.display()
        );
    }
    Ok(())
}

fn open_mcp_source(
    path: impl AsRef<Path>,
    args: &Value,
    operation: &str,
) -> anyhow::Result<Box<dyn ReadOnlySource>> {
    let path = path.as_ref();
    ensure_mcp_raw_path_confirmed(path, args, operation)?;
    let src = open_source(path)?;
    gate_raw_device(src.as_ref(), args, operation)?;
    Ok(src)
}

fn gate_raw_device(src: &dyn ReadOnlySource, args: &Value, operation: &str) -> anyhow::Result<()> {
    if src.identity().kind == SourceKind::RawDevice
        && !optional_bool(args, "allow_raw_device").unwrap_or(false)
    {
        bail!(
            "{operation} source is a raw device. Relift opens it read-only, but pass \
             allow_raw_device=true only after the human confirms the exact device path, that \
             it is the intended evidence device, and that it is not mounted."
        );
    }
    Ok(())
}

fn resource_definitions() -> Value {
    json!([
        {
            "uri": "relift://capabilities",
            "name": "Relift capabilities",
            "description": "Version, supported filesystems, carve-format count and safety policy.",
            "mimeType": "application/json"
        },
        {
            "uri": "relift://formats",
            "name": "Relift carve formats",
            "description": "Every registered signature-carving format.",
            "mimeType": "application/json"
        }
    ])
}

fn read_resource(params: &Value) -> Result<Value, McpError> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| McpError::invalid_params("resources/read requires a uri"))?;
    let value = match uri {
        "relift://capabilities" => capabilities(),
        "relift://formats" => json!({
            "count": registered_format_count(),
            "formats": registered_formats()
        }),
        other => {
            return Err(McpError::invalid_params(format!(
                "unknown resource {other:?}; call resources/list to discover available resources"
            )))
        }
    };
    let text = serde_json::to_string_pretty(&value)
        .map_err(|error| McpError::invalid_params(format!("serialize resource: {error}")))?;
    Ok(json!({
        "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
    }))
}

fn optional_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn optional_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

fn optional_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

fn required_str<'a>(args: &'a Value, key: &str) -> anyhow::Result<&'a str> {
    optional_str(args, key)
        .ok_or_else(|| anyhow::anyhow!("missing required string argument {key:?}"))
}

fn optional_str_array(args: &Value, key: &str) -> anyhow::Result<Vec<String>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("{key} must contain only strings"))
            })
            .collect(),
        Some(_) => bail!("{key} must be an array of strings"),
    }
}

fn optional_u64_array(args: &Value, key: &str) -> anyhow::Result<Option<Vec<u64>>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut ids = Vec::with_capacity(items.len());
            for item in items {
                ids.push(
                    item.as_u64()
                        .ok_or_else(|| anyhow::anyhow!("{key} must contain only integers"))?,
                );
            }
            Ok(Some(ids))
        }
        Some(_) => bail!("{key} must be an array of integers"),
    }
}

fn tool_definitions() -> Vec<Value> {
    vec![
        tool(
            "relift_capabilities",
            "Report Relift version, supported filesystems, carve-format count, safety policy and known limitations.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            "relift_devices",
            "List device metadata without opening raw disks. An exact source plus allow_raw_device=true opts into a read-only probe.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Exact raw device to probe; omit for metadata-only enumeration." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_doctor",
            "Run local self-tests without raw access, or opt into an exact-path raw-device read.",
            json!({
                "type": "object",
                "properties": {
                    "raw_device": { "type": "string", "description": "Exact raw device to open and read; omit for no physical access." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_formats",
            "List every registered signature-carving format and its count.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            "relift_scan",
            "Scan a disk image or raw device read-only and persist deleted-file candidates in a session directory.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Disk image or raw device path." },
                    "session": { "type": "string", "description": "New or empty session directory." },
                    "mode": { "type": "string", "enum": ["quick", "deep"], "default": "quick" },
                    "carve": { "type": "boolean", "default": false, "description": "Enable signature carving. deep implies true." },
                    "carve_formats": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Restrict carving to these registered formats (see relift_formats). Omit for all formats."
                    },
                    "include_live": { "type": "boolean", "default": false, "description": "Include files that are not marked deleted." },
                    "max_candidates": { "type": "integer", "minimum": 1, "default": 1000000 },
                    "offset": { "type": "string", "description": "Manual volume offset, for example 1MiB. Requires length." },
                    "length": { "type": "string", "description": "Manual volume length, for example 512MiB. Requires offset." },
                    "resume": { "type": "boolean", "default": false },
                    "jobs": { "type": "integer", "minimum": 1, "maximum": 64, "default": 1, "description": "Worker threads for the signature scan." },
                    "recursive_depth": { "type": "integer", "minimum": 0, "maximum": 10, "default": 0, "description": "Container nesting levels descended during carving." },
                    "allow_raw_device": { "type": "boolean", "default": false, "description": "Required for a raw device, after human confirmation." }
                },
                "required": ["source", "session"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_list",
            "Page through candidates in a session with confidence and path/extension filters.",
            json!({
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "min_confidence": { "type": "string", "enum": ["verified", "likely", "partial", "unverified"] },
                    "filter": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Filter expressions such as ext:jpg,png, format:pdf, name:IMG_, path:DCIM."
                    }
                },
                "required": ["session"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_session_info",
            "Read a session header and count its candidates.",
            json!({
                "type": "object",
                "properties": { "session": { "type": "string" } },
                "required": ["session"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_recover",
            "Recover selected candidates. Dry run by default; writing requires dry_run=false and confirm=true.",
            json!({
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "dest": { "type": "string", "description": "Recovery directory on a different physical volume." },
                    "source": { "type": "string", "description": "Override the source recorded in the session." },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm": { "type": "boolean", "default": false, "description": "Required when dry_run is false." },
                    "verify": { "type": "boolean", "default": true },
                    "ids": { "type": "array", "items": { "type": "integer" } },
                    "min_confidence": { "type": "string", "enum": ["verified", "likely", "partial", "unverified"] },
                    "filter": { "type": "array", "items": { "type": "string" } },
                    "mapfile": { "type": "string", "description": "ddrescue map for this exact source; bad/untried ranges are never read." },
                    "allow_map_partial": { "type": "boolean", "default": false, "description": "Allow zero-filled partial output when map coverage is incomplete; never marked verified." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["session", "dest"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_image",
            "Copy a source to a new image file with SHA-256 manifest and optional ddrescue-compatible mapfile.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "dest": { "type": "string" },
                    "verify": { "type": "boolean", "default": true },
                    "retries": { "type": "integer", "minimum": 0, "maximum": 100, "default": 3 },
                    "retry_passes": { "type": "integer", "minimum": 0, "maximum": 100, "default": 2, "description": "Extra passes over still-unreadable ranges." },
                    "mapfile": { "type": "string", "description": "Write a ddrescue-compatible mapfile here." },
                    "allow_raw_device": { "type": "boolean", "default": false },
                    "confirm": { "type": "boolean", "default": false, "description": "Required for a raw-device source." }
                },
                "required": ["source", "dest"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_partitions",
            "Read the MBR/GPT/APM partition table and probe filesystems. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_strings",
            "Stream printable ASCII and UTF-16LE strings from an image or device with absolute byte offsets. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "description": "Start offset, for example 1MiB." },
                    "length": { "type": "string", "description": "Bytes to scan; default is to end of source." },
                    "min_length": { "type": "integer", "minimum": 1, "default": 4 },
                    "max_length": { "type": "integer", "minimum": 4, "default": 4096 },
                    "ascii_only": { "type": "boolean", "default": false },
                    "utf16_only": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 10000, "default": 1000 },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_artifacts",
            "Extract unique indicators (email, URL, domain, IPv4, MAC, phone, SSN, IBAN, payment card, Bitcoin, AWS/Google keys, private keys, JWT, cookies, USB VID:PID, base64, CVE) with offsets. Optionally add a bulk_extractor-style histogram and wordlist. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string" },
                    "length": { "type": "string" },
                    "types": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Artifact kinds; omit for all. Example: [\"email\", \"url\", \"credit_card\", \"ssn\", \"iban\"]."
                    },
                    "min_length": { "type": "integer", "minimum": 4, "default": 4 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 250000, "default": 10000 },
                    "histogram": { "type": "boolean", "default": false, "description": "Include per-kind totals and the most frequent values." },
                    "top": { "type": "integer", "minimum": 1, "default": 100, "description": "How many top values the histogram keeps." },
                    "wordlist": { "type": "boolean", "default": false, "description": "Also build a word frequency list over the same strings." },
                    "word_min": { "type": "integer", "minimum": 1, "default": 4 },
                    "word_max": { "type": "integer", "minimum": 1, "default": 64 },
                    "word_limit": { "type": "integer", "minimum": 1, "maximum": 100000, "default": 10000 },
                    "word_lowercase": { "type": "boolean", "default": false },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_exif",
            "Read EXIF (capture time, camera, GPS) from a JPEG/TIFF file or a byte offset inside an image. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "default": "0" },
                    "length": { "type": "string", "default": "4M" },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_timeline",
            "Build a chronological timeline (created/modified/accessed/deleted) from a saved session. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "include_undated": { "type": "boolean", "default": false }
                },
                "required": ["session"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_hash",
            "Hash files with MD5/SHA-1/SHA-256 and optionally mark known-good matches against an NSRL RDS export or plain hash list.",
            json!({
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "algorithm": { "type": "string", "default": "sha256", "description": "Comma-separated: md5, sha1, sha256." },
                    "recursive": { "type": "boolean", "default": false },
                    "nsrl": { "type": "string", "description": "NSRL CSV export or plain hash list." }
                },
                "required": ["paths"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_identify",
            "Identify a file's type from its contents using structural validation.",
            json!({
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["paths"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_triage",
            "Summarize a directory of recovered files: counts per type, content/extension mismatches, duplicate content groups.",
            json!({
                "type": "object",
                "properties": {
                    "dir": { "type": "string" },
                },
                "required": ["dir"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_fuzzy",
            "Compute an ssdeep or sdhash-style fuzzy hash of a source window, or compare it with a known digest. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "description": "Byte offset, for example 1MiB." },
                    "length": { "type": "string", "description": "Byte length; omit for the rest of the source." },
                    "algorithm": { "type": "string", "enum": ["ssdeep", "sdhash"], "default": "ssdeep" },
                    "compare": { "type": "string", "description": "Digest to compare against; returns a 0-100 score." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_sqlite",
            "Carve deleted rows from SQLite databases in a source window (freeblocks, page gaps, freelist pages). Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string" },
                    "length": { "type": "string" },
                    "include_live": { "type": "boolean", "default": false },
                    "include_schema": { "type": "boolean", "default": false },
                    "include_wal": { "type": "boolean", "default": false, "description": "Also carve committed frames from <source>-wal." },
                    "include_journal": { "type": "boolean", "default": false, "description": "Also carve checksum-valid pages from <source>-journal." },
                    "tables": { "type": "array", "items": { "type": "string" } },
                    "max_records": { "type": "integer", "minimum": 1, "default": 10000 },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_salvage",
            "List recoverable entries from a damaged ZIP by scanning local file headers and verifying CRC-32. Read-only; writing requires the CLI --dest flow.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string" },
                    "length": { "type": "string" },
                    "max_entry_bytes": { "type": "string", "default": "32M" },
                    "require_crc": { "type": "boolean", "default": true },
                    "max_entries": { "type": "integer", "minimum": 1, "default": 1000 },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_entropy",
            "Map block-level Shannon entropy to find compressed/encrypted, text-like and zero-filled regions. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string" },
                    "length": { "type": "string" },
                    "block_size": { "type": "integer", "minimum": 512, "default": 4096 },
                    "max_blocks": { "type": "integer", "minimum": 1, "default": 65536 },
                    "include_blocks": { "type": "boolean", "default": false },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_winartifacts",
            "Carve Windows deletion artifacts: $Recycle.Bin $I records and $UsnJrnl:$J USN records. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string" },
                    "length": { "type": "string" },
                    "min_year": { "type": "integer", "default": 1980 },
                    "max_year": { "type": "integer", "default": 2200 },
                    "max_records": { "type": "integer", "minimum": 1, "default": 10000 },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
    ]
}

fn tool(name: &str, description: &str, mut input_schema: Value) -> Value {
    if result_pagination_supported(name) {
        input_schema["properties"]["cursor"] = json!({
            "type": "string",
            "description": "Opaque continuation returned as page.next_cursor. It is valid only for the same read-only tool and non-pagination arguments."
        });
        input_schema["properties"]["page_size"] = json!({
            "type": "integer",
            "minimum": 1,
            "maximum": MCP_MAX_PAGE_RECORDS,
            "default": MCP_DEFAULT_PAGE_RECORDS,
            "description": "Maximum total records across result collections; responses are further reduced to the hard byte cap."
        });
    }
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: u64, method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
    }

    struct ChannelInput {
        lines: mpsc::Receiver<Option<String>>,
        current: Vec<u8>,
        position: usize,
        done: bool,
    }

    impl ChannelInput {
        fn new(lines: mpsc::Receiver<Option<String>>) -> Self {
            Self {
                lines,
                current: Vec::new(),
                position: 0,
                done: false,
            }
        }

        fn refill(&mut self) -> std::io::Result<()> {
            if self.position < self.current.len() {
                return Ok(());
            }
            self.current.clear();
            self.position = 0;
            if self.done {
                return Ok(());
            }
            match self.lines.recv() {
                Ok(Some(line)) => {
                    self.current.extend_from_slice(line.as_bytes());
                    self.current.push(b'\n');
                }
                Ok(None) | Err(_) => self.done = true,
            }
            Ok(())
        }
    }

    impl std::io::Read for ChannelInput {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.refill()?;
            let available = &self.current[self.position..];
            let count = available.len().min(buffer.len());
            buffer[..count].copy_from_slice(&available[..count]);
            self.position += count;
            Ok(count)
        }
    }

    impl BufRead for ChannelInput {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            self.refill()?;
            Ok(&self.current[self.position..])
        }

        fn consume(&mut self, amount: usize) {
            self.position = (self.position + amount).min(self.current.len());
        }
    }

    struct ChannelOutput {
        current: Vec<u8>,
        lines: mpsc::Sender<String>,
    }

    impl Write for ChannelOutput {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            for byte in buffer {
                if *byte == b'\n' {
                    let line =
                        String::from_utf8(std::mem::take(&mut self.current)).map_err(|error| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                        })?;
                    self.lines.send(line).map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "test output closed")
                    })?;
                } else {
                    self.current.push(*byte);
                }
            }
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn spawn_test_server<D>(
        dispatcher: D,
    ) -> (
        mpsc::Sender<Option<String>>,
        mpsc::Receiver<String>,
        std::thread::JoinHandle<anyhow::Result<()>>,
    )
    where
        D: Fn(&str, &Value, Arc<AtomicBool>) -> anyhow::Result<Value> + Send + Sync + 'static,
    {
        let (input_tx, input_rx) = mpsc::channel();
        let (output_tx, output_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let input = ChannelInput::new(input_rx);
            let mut output = ChannelOutput {
                current: Vec::new(),
                lines: output_tx,
            };
            run_server(input, &mut output, &dispatcher)
        });
        (input_tx, output_rx, handle)
    }

    fn send_test_message(input: &mpsc::Sender<Option<String>>, message: Value) {
        input
            .send(Some(message.to_string()))
            .expect("send test MCP message");
    }

    fn receive_test_response(output: &mpsc::Receiver<String>) -> Value {
        let line = output
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("timed out waiting for MCP response");
        serde_json::from_str(&line).expect("test MCP response is JSON")
    }

    fn test_tool_request(id: u64, name: &str, arguments: Value) -> Value {
        request(
            id,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
    }

    fn tool_call_response(name: &str, arguments: Value) -> Value {
        handle_line(
            &request(
                99,
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
            )
            .to_string(),
        )
        .expect("tool call must respond")
    }

    fn assert_invalid_params(response: &Value, tool: &str, argument: &str) {
        assert_eq!(
            response["error"]["code"], -32602,
            "{tool} argument {argument:?} was not rejected as invalid params: {response}"
        );
        assert!(response.get("result").is_none(), "{response}");
        let message = response["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(tool) && message.contains(&format!("{argument:?}")),
            "unclear error for {tool} argument {argument:?}: {message}"
        );
    }

    fn valid_schema_value(schema: &Value) -> Value {
        if let Some(value) = schema
            .get("enum")
            .and_then(Value::as_array)
            .and_then(|values| values.first())
        {
            return value.clone();
        }
        match schema["type"].as_str().unwrap() {
            "string" => json!("placeholder"),
            "boolean" => json!(false),
            "integer" => json!(schema.get("minimum").and_then(Value::as_u64).unwrap_or(0)),
            "array" => json!([valid_schema_value(&schema["items"])]),
            other => panic!("unsupported test schema type {other}"),
        }
    }

    fn valid_schema_arguments(schema: &Value, include_optional: bool) -> Value {
        let mut arguments = serde_json::Map::new();
        let properties = schema["properties"].as_object().unwrap();
        for (key, property) in properties {
            let required = schema["required"]
                .as_array()
                .is_some_and(|required| required.iter().any(|value| value == key));
            if include_optional || required {
                arguments.insert(key.clone(), valid_schema_value(property));
            }
        }
        Value::Object(arguments)
    }

    #[test]
    fn initialize_negotiates_a_supported_protocol() {
        let response = handle_line(
            &request(
                1,
                "initialize",
                json!({ "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }),
            )
            .to_string(),
        )
        .expect("initialize must respond");
        assert_eq!(response["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(response["result"]["serverInfo"]["name"], "relift");
        assert!(response["result"]["capabilities"]["tools"].is_object());
    }

    #[test]
    fn unknown_protocol_falls_back_to_latest() {
        let response = handle_line(
            &request(1, "initialize", json!({ "protocolVersion": "1999-01-01" })).to_string(),
        )
        .unwrap();
        assert_eq!(response["result"]["protocolVersion"], LATEST_PROTOCOL);
    }

    #[test]
    fn notifications_get_no_response() {
        let notification = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        assert!(handle_line(&notification.to_string()).is_none());
    }

    #[test]
    fn unknown_method_is_a_protocol_error() {
        let response = handle_line(&request(7, "does/not/exist", json!({})).to_string()).unwrap();
        assert_eq!(response["error"]["code"], -32601);
    }

    #[test]
    fn tools_list_exposes_all_schemas() {
        let response = handle_line(&request(2, "tools/list", json!({})).to_string()).unwrap();
        let tools = response["result"]["tools"].as_array().unwrap();
        assert!(tools.len() >= 15);
        let names: Vec<String> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_string())
            .collect();
        for expected in [
            "relift_capabilities",
            "relift_devices",
            "relift_doctor",
            "relift_formats",
            "relift_scan",
            "relift_list",
            "relift_session_info",
            "relift_recover",
            "relift_image",
            "relift_partitions",
            "relift_strings",
            "relift_artifacts",
            "relift_exif",
            "relift_timeline",
            "relift_hash",
            "relift_identify",
            "relift_triage",
            "relift_fuzzy",
            "relift_sqlite",
            "relift_salvage",
            "relift_entropy",
            "relift_winartifacts",
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "missing tool {expected}; have {names:?}"
            );
        }
        for tool in tools {
            assert!(tool["name"].is_string());
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn every_tool_rejects_unknown_arguments_before_dispatch() {
        for tool in tool_definitions() {
            let name = tool["name"].as_str().unwrap();
            let response = tool_call_response(name, json!({ "not_a_real_argument": true }));
            assert_invalid_params(&response, name, "not_a_real_argument");
            assert!(response["error"]["message"]
                .as_str()
                .unwrap()
                .contains("unknown argument"));
        }
    }

    #[test]
    fn every_tool_rejects_wrong_scalar_and_array_types_before_dispatch() {
        let mut checked_scalars = 0usize;
        let mut checked_arrays = 0usize;
        for tool in tool_definitions() {
            let name = tool["name"].as_str().unwrap();
            let schema = &tool["inputSchema"];
            let required = valid_schema_arguments(schema, false);
            for (key, property) in schema["properties"].as_object().unwrap() {
                let wrong = match property["type"].as_str().unwrap() {
                    "string" => json!(true),
                    "boolean" => json!("true"),
                    "integer" => json!("1"),
                    "array" => json!("not an array"),
                    other => panic!("unsupported test schema type {other}"),
                };
                let mut arguments = required.as_object().unwrap().clone();
                arguments.insert(key.clone(), wrong);
                let response = tool_call_response(name, Value::Object(arguments));
                assert_invalid_params(&response, name, key);
                checked_scalars += 1;

                if property["type"] == "array" {
                    let wrong_item = match property["items"]["type"].as_str().unwrap() {
                        "string" => json!(1),
                        "integer" => json!("1"),
                        other => panic!("unsupported test array item type {other}"),
                    };
                    let mut arguments = required.as_object().unwrap().clone();
                    arguments.insert(
                        key.clone(),
                        json!([valid_schema_value(&property["items"]), wrong_item]),
                    );
                    let response = tool_call_response(name, Value::Object(arguments));
                    assert_invalid_params(&response, name, key);
                    assert!(response["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("item 1"));
                    checked_arrays += 1;
                }
            }
        }
        assert!(checked_scalars >= 100, "schema coverage regressed");
        assert!(checked_arrays >= 6, "array coverage regressed");
    }

    #[test]
    fn schema_conformant_arguments_pass_runtime_validation() {
        for tool in tool_definitions() {
            let name = tool["name"].as_str().unwrap();
            let arguments = valid_schema_arguments(&tool["inputSchema"], true);
            validate_tool_arguments(name, &arguments).unwrap_or_else(|error| {
                panic!(
                    "valid {name} arguments rejected: {arguments} ({error})",
                    error = error.message
                )
            });
        }
    }

    #[test]
    fn missing_required_arguments_are_invalid_params() {
        for tool in tool_definitions() {
            let name = tool["name"].as_str().unwrap();
            let schema = &tool["inputSchema"];
            let Some(required) = schema.get("required").and_then(Value::as_array) else {
                continue;
            };
            for key in required.iter().filter_map(Value::as_str) {
                let mut arguments = valid_schema_arguments(schema, true);
                assert!(arguments.as_object_mut().unwrap().remove(key).is_some());
                let response = tool_call_response(name, arguments);
                assert_invalid_params(&response, name, key);
                assert!(response["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("missing required argument"));
            }
        }
    }

    #[test]
    fn capabilities_describe_current_decryption_and_validation_limits() {
        let response = tool_call_response("relift_capabilities", json!({}));
        assert_eq!(response["result"]["isError"], false);
        let limitations = response["result"]["structuredContent"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            limitations.contains("decryption is unimplemented"),
            "{limitations}"
        );
        assert!(limitations.contains("OS-created"), "{limitations}");
        assert!(
            limitations.contains("one user-authorized physical"),
            "{limitations}"
        );
        assert!(!limitations.contains("not real media"), "{limitations}");
    }

    #[test]
    fn formats_tool_matches_the_core_registry() {
        let response = handle_line(
            &request(
                3,
                "tools/call",
                json!({ "name": "relift_formats", "arguments": {} }),
            )
            .to_string(),
        )
        .unwrap();
        assert_eq!(response["result"]["isError"], false);
        let structured = &response["result"]["structuredContent"];
        assert_eq!(
            structured["count"].as_u64().unwrap() as usize,
            registered_format_count()
        );
        assert!(registered_format_count() >= 154);
    }

    #[test]
    fn recover_refuses_to_write_without_confirmation() {
        let response = handle_line(
            &request(
                4,
                "tools/call",
                json!({
                    "name": "relift_recover",
                    "arguments": {
                        "session": "does-not-exist",
                        "dest": "also-does-not-exist",
                        "dry_run": false
                    }
                }),
            )
            .to_string(),
        )
        .unwrap();
        assert_eq!(response["result"]["isError"], true);
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("confirm=true"), "unexpected error: {text}");
    }

    #[test]
    fn recover_dry_run_is_the_default() {
        let response = handle_line(
            &request(
                5,
                "tools/call",
                json!({
                    "name": "relift_recover",
                    "arguments": { "session": "does-not-exist", "dest": "also-does-not-exist" }
                }),
            )
            .to_string(),
        )
        .unwrap();
        // The failure is about the missing session, not about a write gate.
        assert_eq!(response["result"]["isError"], true);
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!text.contains("confirm=true"), "unexpected gate: {text}");
    }

    #[test]
    fn resources_are_listed_and_readable() {
        let list = handle_line(&request(6, "resources/list", json!({})).to_string()).unwrap();
        let resources = list["result"]["resources"].as_array().unwrap();
        assert_eq!(resources.len(), 2);
        let read = handle_line(
            &request(
                7,
                "resources/read",
                json!({ "uri": "relift://capabilities" }),
            )
            .to_string(),
        )
        .unwrap();
        let text = read["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(text.contains("read-only"));
    }

    #[test]
    fn advertised_size_suffixes_and_in_memory_identification_work() {
        assert_eq!(parse_bytes("1MiB", "length").unwrap(), 1024 * 1024);
        assert_eq!(parse_bytes("512MiB", "length").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_bytes("0x200", "offset").unwrap(), 512);
        assert!(parse_bytes("not-a-size", "length").is_err());

        let mut empty_zip = Vec::new();
        empty_zip.extend_from_slice(b"PK\x03\x04");
        empty_zip.extend_from_slice(&20u16.to_le_bytes());
        empty_zip.extend_from_slice(&[0u8; 20]); // flags through sizes
        empty_zip.extend_from_slice(&1u16.to_le_bytes());
        empty_zip.extend_from_slice(&0u16.to_le_bytes()); // extra length
        empty_zip.push(b'a');
        let central_start = empty_zip.len() as u32;
        empty_zip.extend_from_slice(b"PK\x01\x02");
        empty_zip.extend_from_slice(&20u16.to_le_bytes()); // version made by
        empty_zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
        empty_zip.extend_from_slice(&[0u8; 20]); // flags through sizes
        empty_zip.extend_from_slice(&1u16.to_le_bytes());
        empty_zip.extend_from_slice(&[0u8; 4]); // extra/comment lengths
        empty_zip.extend_from_slice(&[0u8; 12]); // disk/attributes/local offset
        empty_zip.push(b'a');
        let central_size = empty_zip.len() as u32 - central_start;
        empty_zip.extend_from_slice(b"PK\x05\x06");
        empty_zip.extend_from_slice(&0u16.to_le_bytes());
        empty_zip.extend_from_slice(&0u16.to_le_bytes());
        empty_zip.extend_from_slice(&1u16.to_le_bytes());
        empty_zip.extend_from_slice(&1u16.to_le_bytes());
        empty_zip.extend_from_slice(&central_size.to_le_bytes());
        empty_zip.extend_from_slice(&central_start.to_le_bytes());
        empty_zip.extend_from_slice(&0u16.to_le_bytes());
        let identified = identify_mcp_bytes(&empty_zip).unwrap();
        assert_eq!(identified.format, "zip");
    }

    #[test]
    fn raw_path_is_rejected_before_an_os_open_is_attempted() {
        #[cfg(windows)]
        let path = r"\\.\PhysicalDriveDefinitelyNotPresent";
        #[cfg(not(windows))]
        let path = "/dev/relift-definitely-not-present";
        let error = match open_mcp_source(path, &json!({}), "identify") {
            Ok(_) => panic!("unconfirmed raw path unexpectedly opened"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("raw device"), "{error}");
        assert!(
            error.to_string().contains("allow_raw_device=true"),
            "{error}"
        );
    }

    #[test]
    fn raw_probe_and_doctor_tools_require_consent_before_opening() {
        #[cfg(windows)]
        let path = r"\\.\PhysicalDriveDefinitelyNotPresent";
        #[cfg(not(windows))]
        let path = "/dev/relift-definitely-not-present";

        let probe = dispatch_tool(
            "relift_devices",
            &json!({ "source": path, "allow_raw_device": false }),
        )
        .unwrap_err();
        assert!(probe.to_string().contains("allow_raw_device"));
        let doctor = dispatch_tool(
            "relift_doctor",
            &json!({ "raw_device": path, "allow_raw_device": false }),
        )
        .unwrap_err();
        assert!(doctor.to_string().contains("allow_raw_device"));

        let default_doctor = dispatch_tool("relift_doctor", &json!({})).unwrap();
        let raw_check = default_doctor["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "raw device access")
            .unwrap();
        assert!(raw_check["detail"]
            .as_str()
            .unwrap()
            .contains("no physical device was opened"));
    }

    #[test]
    fn cancellation_notification_stops_worker_without_a_notification_response() {
        let (started_tx, started_rx) = mpsc::channel();
        let dispatcher = move |_name: &str, _args: &Value, cancelled: Arc<AtomicBool>| {
            started_tx.send(()).expect("report worker start");
            while !cancelled.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            Ok(json!({ "rows": [] }))
        };
        let (input, output, server) = spawn_test_server(dispatcher);
        send_test_message(
            &input,
            test_tool_request(
                41,
                "relift_scan",
                json!({ "source": "unused", "session": "unused" }),
            ),
        );
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("worker did not start");
        send_test_message(
            &input,
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": 41, "reason": "deterministic test" }
            }),
        );
        send_test_message(&input, request(42, "ping", json!({})));
        let mut responses = [
            receive_test_response(&output),
            receive_test_response(&output),
        ];
        responses.sort_by_key(|response| response["id"].as_u64().unwrap());
        assert_eq!(responses[0]["id"], 41);
        assert_eq!(responses[0]["error"]["code"], -32800);
        assert_eq!(responses[1]["id"], 42);
        assert!(responses[1]["result"].is_object());
        drop(input);
        server.join().expect("server thread").unwrap();
    }

    #[test]
    fn stdin_eof_cancels_and_joins_active_workers() {
        let (started_tx, started_rx) = mpsc::channel();
        let dispatcher = move |_name: &str, _args: &Value, cancelled: Arc<AtomicBool>| {
            started_tx.send(()).expect("report worker start");
            while !cancelled.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            Ok(json!({ "rows": [] }))
        };
        let (input, output, server) = spawn_test_server(dispatcher);
        send_test_message(
            &input,
            test_tool_request(
                7,
                "relift_scan",
                json!({ "source": "unused", "session": "unused" }),
            ),
        );
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("worker did not start");
        drop(input);
        let response = receive_test_response(&output);
        assert_eq!(response["id"], 7);
        assert_eq!(response["error"]["code"], -32800);
        server.join().expect("server thread").unwrap();
    }

    #[test]
    fn workers_can_complete_out_of_order() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let dispatcher = move |name: &str, _args: &Value, _cancelled: Arc<AtomicBool>| {
            if name == "relift_capabilities" {
                started_tx.send(()).expect("report slow worker start");
                release_rx
                    .lock()
                    .unwrap()
                    .recv()
                    .expect("release slow worker");
                Ok(json!({ "slow": true }))
            } else {
                Ok(json!({ "fast": true }))
            }
        };
        let (input, output, server) = spawn_test_server(dispatcher);
        send_test_message(
            &input,
            test_tool_request(1, "relift_capabilities", json!({})),
        );
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("slow worker did not start");
        send_test_message(&input, test_tool_request(2, "relift_formats", json!({})));
        let first = receive_test_response(&output);
        assert_eq!(first["id"], 2, "fast response was head-of-line blocked");
        release_tx.send(()).expect("release slow response");
        let second = receive_test_response(&output);
        assert_eq!(second["id"], 1);
        assert_eq!(second["result"]["structuredContent"]["slow"], true);
        drop(input);
        server.join().expect("server thread").unwrap();
    }

    #[test]
    fn in_flight_tools_are_capped_with_backpressure() {
        let (started_tx, started_rx) = mpsc::channel();
        let release = Arc::new(AtomicBool::new(false));
        let worker_release = Arc::clone(&release);
        let dispatcher = move |_name: &str, _args: &Value, _cancelled: Arc<AtomicBool>| {
            started_tx.send(()).expect("report worker start");
            while !worker_release.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            Ok(json!({ "done": true }))
        };
        let (input, output, server) = spawn_test_server(dispatcher);
        for id in 0..MCP_MAX_IN_FLIGHT {
            send_test_message(
                &input,
                test_tool_request(id as u64, "relift_capabilities", json!({})),
            );
        }
        for _ in 0..MCP_MAX_IN_FLIGHT {
            started_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("worker did not start");
        }
        send_test_message(&input, test_tool_request(99, "relift_formats", json!({})));
        let busy = receive_test_response(&output);
        assert_eq!(busy["id"], 99);
        assert_eq!(busy["error"]["code"], -32000);
        release.store(true, Ordering::Relaxed);
        for _ in 0..MCP_MAX_IN_FLIGHT {
            receive_test_response(&output);
        }
        drop(input);
        server.join().expect("server thread").unwrap();
    }

    #[test]
    fn second_exclusive_write_is_rejected_before_dispatch() {
        let (started_tx, started_rx) = mpsc::channel();
        let release = Arc::new(AtomicBool::new(false));
        let worker_release = Arc::clone(&release);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let dispatcher = move |_name: &str, _args: &Value, _cancelled: Arc<AtomicBool>| {
            worker_calls.fetch_add(1, Ordering::Relaxed);
            started_tx.send(()).expect("report worker start");
            while !worker_release.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            Ok(json!({ "done": true }))
        };
        let (input, output, server) = spawn_test_server(dispatcher);
        send_test_message(
            &input,
            test_tool_request(
                1,
                "relift_scan",
                json!({ "source": "unused", "session": "unused" }),
            ),
        );
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("worker did not start");
        send_test_message(
            &input,
            test_tool_request(
                2,
                "relift_image",
                json!({ "source": "unused", "dest": "unused-output" }),
            ),
        );
        let busy = receive_test_response(&output);
        assert_eq!(busy["error"]["code"], -32000);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        release.store(true, Ordering::Relaxed);
        assert_eq!(receive_test_response(&output)["id"], 1);
        drop(input);
        server.join().expect("server thread").unwrap();
    }

    #[test]
    fn result_pages_have_record_and_serialized_byte_caps() {
        let call = prepare_tool_call(&json!({
            "name": "relift_timeline",
            "arguments": { "session": "in-memory", "page_size": 1000 }
        }))
        .unwrap();
        let rows = (0..300)
            .map(|id| json!({ "id": id, "path": "x".repeat(2048) }))
            .collect::<Vec<_>>();
        let value = json!({ "session": "in-memory", "rows": rows });
        let result = bounded_tool_success(&call, value).unwrap();
        let response = success_response(json!(1), result.clone());
        assert!(serde_json::to_vec(&response).unwrap().len() <= MCP_MAX_RESPONSE_BYTES);
        let page = &result["structuredContent"]["page"];
        assert!(page["shown"].as_u64().unwrap() < 300);
        assert!(page["shown"].as_u64().unwrap() <= MCP_MAX_PAGE_RECORDS as u64);
        assert_eq!(page["total_records"], 300);
        let cursor = page["next_cursor"].as_str().expect("continuation cursor");

        let next = prepare_tool_call(&json!({
            "name": "relift_timeline",
            "arguments": { "session": "in-memory", "page_size": 1000, "cursor": cursor }
        }))
        .unwrap();
        assert_eq!(
            next.cursor_offset,
            page["offset"].as_u64().unwrap() as usize + page["shown"].as_u64().unwrap() as usize
        );
        let rows = (0..300)
            .map(|id| json!({ "id": id, "path": "x".repeat(2048) }))
            .collect::<Vec<_>>();
        let next_result =
            bounded_tool_success(&next, json!({ "session": "in-memory", "rows": rows })).unwrap();
        assert_eq!(
            next_result["structuredContent"]["page"]["offset"],
            next.cursor_offset
        );
    }

    #[test]
    fn artifact_histogram_and_wordlist_collections_share_the_page_budget() {
        let baseline = prepare_tool_call(&json!({
            "name": "relift_artifacts",
            "arguments": { "source": "in-memory", "page_size": 2 }
        }))
        .unwrap();
        // Two artifacts + three histogram values + eighteen kind totals place
        // the five wordlist entries at global record offset 23.
        let cursor = encode_page_cursor(baseline.fingerprint, 23);
        let call = prepare_tool_call(&json!({
            "name": "relift_artifacts",
            "arguments": { "source": "in-memory", "page_size": 2, "cursor": cursor }
        }))
        .unwrap();
        let value = json!({
            "artifacts": [{ "value": "a" }, { "value": "b" }],
            "histogram": {
                "top": [{ "value": "a" }, { "value": "b" }, { "value": "c" }],
                "totals": (0..18).map(|kind| json!({ "kind": kind })).collect::<Vec<_>>()
            },
            "wordlist": {
                "words": (0..5).map(|word| json!({ "word": word })).collect::<Vec<_>>()
            }
        });
        let result = bounded_tool_success(&call, value).unwrap();
        let structured = &result["structuredContent"];
        assert_eq!(structured["page"]["shown"], 2);
        assert_eq!(structured["page"]["total_records"], 28);
        assert!(structured["artifacts"].as_array().unwrap().is_empty());
        assert!(structured["histogram"]["top"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(structured["wordlist"]["words"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn invalid_or_replayed_write_cursors_fail_before_dispatch() {
        let baseline = prepare_tool_call(&json!({
            "name": "relift_triage",
            "arguments": { "dir": "one" }
        }))
        .unwrap();
        let cursor = encode_page_cursor(baseline.fingerprint, 1);
        for params in [
            json!({
                "name": "relift_triage",
                "arguments": { "dir": "two", "cursor": cursor }
            }),
            json!({
                "name": "relift_triage",
                "arguments": { "dir": "one", "cursor": "not-a-cursor" }
            }),
        ] {
            let error = prepare_tool_call(&params).unwrap_err();
            assert_eq!(error.code, -32602);
            assert!(error.message.contains("cursor"));
        }
        let wrong_type = tool_call_response("relift_triage", json!({ "dir": "one", "cursor": 7 }));
        assert_eq!(wrong_type["error"]["code"], -32602);

        for name in ["relift_scan", "relift_recover", "relift_image"] {
            let tool = tool_definitions()
                .into_iter()
                .find(|tool| tool["name"] == name)
                .unwrap();
            assert!(tool["inputSchema"]["properties"].get("cursor").is_none());
            assert!(tool["inputSchema"]["properties"].get("page_size").is_none());
        }
    }

    #[test]
    fn transport_byte_cap_also_bounds_unpageable_responses() {
        let response = success_response(
            json!(1),
            json!({ "text": "x".repeat(MCP_MAX_RESPONSE_BYTES * 2) }),
        );
        let mut bytes = Vec::new();
        write_response(&mut bytes, response).unwrap();
        assert!(bytes.len() <= MCP_MAX_RESPONSE_BYTES + 1);
        let response: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(response["error"]["code"], -32603);
    }

    #[test]
    fn malformed_json_is_a_parse_error() {
        let response = handle_line("{not json").unwrap();
        assert_eq!(response["error"]["code"], -32700);
    }
}
