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
use relift_core::browser;
use relift_core::carve::{registered_format_count, registered_formats};
use relift_core::case::CaseJournal;
use relift_core::dedup;
use relift_core::devices::{
    doctor, doctor_with_options, list_devices, probe_raw_device, DoctorOptions,
};
use relift_core::docmeta;
use relift_core::email;
use relift_core::encryption::{unlock_at, Credentials, DecryptedSource, EncryptionKind};
use relift_core::engines;
use relift_core::entropy::{self, EntropyOptions};
use relift_core::exif;
use relift_core::filter::CandidateFilter;
use relift_core::fs::VolumeRef;
use relift_core::fscheck;
use relift_core::fuzzy::{self, FuzzyAlgorithm};
use relift_core::hash::{hash_file_with, HashAlgorithm};
use relift_core::hashdb::HashDb;
use relift_core::health::{
    hint_for_candidate, read_device_health, RecoverabilityHint, RecoveryPriority,
};
use relift_core::imaging::{create_image, ImageOptions};
use relift_core::mapfile;
use relift_core::mobile_backup;
use relift_core::partitions::{
    export_partition_repair_bundle, plan_partition_repair, read_partition_table,
    scan_lost_partitions, PartitionScheme, PartitionTable,
};
use relift_core::photo_forensics;
use relift_core::preview;
use relift_core::recover::{confidence_rank, run_recovery, RecoverOptions};
use relift_core::registry::{self, RegistryOptions};
use relift_core::repair;
use relift_core::report::{write_report, ReportFormat};
use relift_core::salvage::{self, SalvageOptions};
use relift_core::scan::{run_scan, ScanProgress, ScanRequest};
use relift_core::session::{
    load_candidates, load_header, CandidateReader, ManualVolume, Session, SessionStatus,
};
use relift_core::source::{
    looks_like_device, open_source, BufferSource, ReadOnlySource, SourceKind, WindowReader,
};
use relift_core::sqlite::{self, SqliteOptions};
use relift_core::timeline::{build_timeline, write_rows, TimelineFormat, TimelineOptions};
use relift_core::triage::{
    histogram_from, scan_artifacts, scan_strings, scan_wordlist, ArtifactKind, ArtifactOptions,
    StringsOptions, WordlistOptions,
};
use relift_core::util::parse_size;
use relift_core::winart::{self, WinArtifactOptions};
use relift_core::winartifacts;
use relift_core::yara;
use relift_core::{SCHEMA_VERSION, VERSION};
use serde_json::{json, Value};

use crate::parse_confidence;
use crate::{load_unlock_credential_fields, UnlockCredType, UnlockInput, UnlockKind};

const SUPPORTED_PROTOCOLS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
const LATEST_PROTOCOL: &str = "2025-06-18";
/// Identification buffers at most 16 MiB per input, rather than allocating the
/// full size of an arbitrary image or device. Larger inputs must be carved with
/// a bounded source window through the dedicated carving tools instead.
const MCP_IDENTIFY_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Upper bounds for read-only byte-window tools so one MCP request cannot
/// allocate or scan an unbounded share of a large image/device.
const MCP_EVTX_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MCP_YARA_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MCP_BROWSER_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MCP_BROWSER_DEFAULT_BYTES: u64 = 16 * 1024 * 1024;
const MCP_EMAIL_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MCP_EMAIL_DEFAULT_BYTES: u64 = 16 * 1024 * 1024;
const MCP_DOCMETA_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MCP_DOCMETA_DEFAULT_BYTES: u64 = 16 * 1024 * 1024;
const MCP_REGISTRY_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MCP_REGISTRY_DEFAULT_BYTES: u64 = 16 * 1024 * 1024;
const MCP_PREVIEW_MAX_BYTES: u64 = 32 * 1024;

const MCP_MAX_IN_FLIGHT: usize = 4;
const MCP_DEFAULT_PAGE_RECORDS: usize = 100;
const MCP_MAX_PAGE_RECORDS: usize = 1000;
/// Includes the JSON-RPC envelope, textual content and structuredContent.
/// Responses which cannot be paged below this limit fail rather than writing an
/// unbounded line to the stdio transport.
const MCP_MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MCP_MAX_CUSTOM_CARVERS: usize = 32;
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
        // Partition scan writes a catalog/sub-sessions when session or deep is
        // requested; repair exports a bundle when out_dir is supplied.
        "relift_partitions_scan" => optional_str(&call.arguments, "session").is_some(),
        "relift_partitions_repair" => optional_str(&call.arguments, "out_dir").is_some(),
        "relift_report" => true,
        "relift_case" => matches!(
            optional_str(&call.arguments, "action"),
            Some("init" | "note" | "tag" | "review" | "export")
        ),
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
    })?;
    if name == "relift_scan" {
        parse_custom_carvers(args).map_err(|error| {
            McpError::invalid_params(format!(
                "invalid arguments for {name}: custom_carvers: {error}"
            ))
        })?;
    }
    Ok(())
}

fn parse_custom_carvers(
    args: &Value,
) -> anyhow::Result<Option<Vec<relift_core::carve::CustomCarver>>> {
    let Some(value) = args.get("custom_carvers") else {
        return Ok(None);
    };
    let specs = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("must be an array"))?;
    if specs.len() > MCP_MAX_CUSTOM_CARVERS {
        anyhow::bail!("supports at most {MCP_MAX_CUSTOM_CARVERS} definitions per scan");
    }

    let mut carvers = Vec::with_capacity(specs.len());
    for (index, spec) in specs.iter().enumerate() {
        let config: relift_core::carve::CustomCarverConfig = serde_json::from_value(spec.clone())
            .map_err(|error| {
            anyhow::anyhow!("definition {index} could not be parsed: {error}")
        })?;
        carvers.push(
            config
                .compile()
                .map_err(|error| anyhow::anyhow!("definition {index} is invalid: {error}"))?,
        );
    }
    Ok(Some(carvers))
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
        if let Some(max_items) = schema.get("maxItems").and_then(Value::as_u64) {
            if items.len() as u64 > max_items {
                return Err(format!(
                    "argument {key:?} must contain at most {max_items} items"
                ));
            }
        }
        if let Some(item_schema) = schema.get("items") {
            for (index, item) in items.iter().enumerate() {
                if let Some(item_type) = item_schema.get("type").and_then(Value::as_str) {
                    if !value_matches_type(item, item_type) {
                        return Err(format!(
                            "argument {key:?} item {index} must be {}, got {}",
                            json_type_description(item_type),
                            json_type_name(item)
                        ));
                    }
                }
                validate_argument_type(&format!("{key}[{index}]"), item, item_schema)?;
            }
        }
        return Ok(());
    }

    if expected == "object" && schema.get("properties").is_some() {
        if !value.is_object() {
            return Err(format!(
                "argument {key:?} must be an object, got {}",
                json_type_name(value)
            ));
        }
        return validate_against_input_schema(value, schema)
            .map_err(|message| format!("argument {key:?}: {message}"));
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
            | "relift_find"
            | "relift_artifacts"
            | "relift_exif"
            | "relift_timeline"
            | "relift_hash"
            | "relift_identify"
            | "relift_triage"
            | "relift_dedup"
            | "relift_photo_forensics"
            | "relift_fuzzy"
            | "relift_sqlite"
            | "relift_salvage"
            | "relift_entropy"
            | "relift_repair"
            | "relift_winartifacts"
            | "relift_verify"
            | "relift_fs_check"
            | "relift_vss"
            | "relift_mapfile"
            | "relift_health"
            | "relift_mobile"
            | "relift_evtx"
            | "relift_yara"
            | "relift_browser"
            | "relift_email"
            | "relift_docmeta"
            | "relift_registry"
            | "relift_engines"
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
        "relift_find" => tool_find(args, cancelled),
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
        "relift_repair" => tool_repair(args),
        "relift_photo_forensics" => tool_photo_forensics(args),
        "relift_dedup" => tool_dedup(args),
        "relift_winartifacts" => tool_winartifacts(args),
        "relift_verify" => tool_verify(args),
        "relift_fs_check" => tool_fs_check(args),
        "relift_vss" => tool_vss(args),
        "relift_partitions_scan" => tool_partitions_scan(args, cancelled),
        "relift_partitions_repair" => tool_partitions_repair(args),
        "relift_report" => tool_report(args),
        "relift_preview" => tool_preview(args),
        "relift_case" => tool_case(args),
        "relift_mapfile" => tool_mapfile(args),
        "relift_health" => tool_health(args),
        "relift_mobile" => tool_mobile(args),
        "relift_evtx" => tool_evtx(args),
        "relift_yara" => tool_yara(args),
        "relift_browser" => tool_browser(args),
        "relift_email" => tool_email(args),
        "relift_docmeta" => tool_docmeta(args),
        "relift_registry" => tool_registry(args),
        "relift_engines" => tool_engines(args),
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
            "raw_device_gate": "enumeration is metadata-only; every source-opening tool plus report/case export of a recorded raw source require allow_raw_device=true for an exact raw device",
            "raw_image_gate": "imaging a raw device additionally requires confirm=true",
            "auxiliary_write_gate": "report writing, partition repair bundle export, and case journal mutations/export require confirm=true",
            "health_consent_gate": "smartctl diagnostics run only with consent=true"
        },
        "mcp": {
            "max_in_flight_tools": MCP_MAX_IN_FLIGHT,
            "max_response_bytes": MCP_MAX_RESPONSE_BYTES,
            "default_page_records": MCP_DEFAULT_PAGE_RECORDS,
            "max_page_records": MCP_MAX_PAGE_RECORDS,
            "cooperative_cancellation": ["relift_scan", "relift_recover", "relift_image", "relift_partitions_scan", "relift_find"],
            "other_tools": "Cancellation is observed before and after dispatch; the active core operation is not interruptible.",
            "exclusive_operations": "scan, image, writing recovery, session-writing partition scans, repair bundle export, report writing, and case journal mutations do not run concurrently with another exclusive operation"
        },
        "limitations": [
            "SSD TRIM normally makes deleted content unrecoverable",
            "full-format or overwritten sectors cannot be recovered",
            "BitLocker credential unlock is implemented for clear-key, startup key (.BEK), user password, and recovery password protectors; LUKS1/LUKS2 credential unlock is also implemented. VeraCrypt credential unlock is implemented for non-system file-based volumes (V1/V2 normal and hidden layouts, XTS mode, all registered ciphers/cascades, HMAC and Argon2id PRFs). APFS FileVault credential unlock is not implemented; unlock or convert a separate copy with a validated external tool, then scan the plaintext copy. Relift does not crack or bypass encryption",
            "Windows VSS shadow-copy inspection is read-only and reconstructs a snapshot view from the volume header, catalog, store block lists, forwarders, overlays, and bitmaps. It is fixture-tested and not yet validated against real Windows-created shadow copies; the MCP tool does not export images (use `relift vss --store N --out FILE` on the CLI, which requires a separate storage volume)",
            "fragmented files may be partial; confidence reflects the evidence",
            "validation evidence includes deterministic fixtures, a 12-case OS-created loopback run, and one user-authorized physical USB SSD run; these are not statistical recovery rates"
        ]
    })
}

fn tool_scan(args: &Value, cancelled: Arc<AtomicBool>) -> anyhow::Result<Value> {
    ensure_tool_not_cancelled(&cancelled)?;
    let source = required_str(args, "source")?;
    let session = required_str(args, "session")?;
    let custom_carvers = parse_custom_carvers(args)?;
    let src = open_mcp_source(source, args, "scan")?;

    let mode = optional_str(args, "mode").unwrap_or("quick");
    if !mode.eq_ignore_ascii_case("quick") && !mode.eq_ignore_ascii_case("deep") {
        bail!("mode must be \"quick\" or \"deep\"");
    }
    let mut request = ScanRequest::new(session);
    request.cancelled = cancelled;
    request.include_live = optional_bool(args, "include_live").unwrap_or(false);
    request.journal = optional_bool(args, "journal").unwrap_or(true);
    request.journal_after = optional_u64(args, "journal_after").filter(|_| request.journal);
    request.journal_before = optional_u64(args, "journal_before").filter(|_| request.journal);
    if let (Some(after), Some(before)) = (request.journal_after, request.journal_before) {
        if after > before {
            bail!("journal_after ({after}) is later than journal_before ({before})");
        }
    }
    request.ntfs_extra_found = optional_bool(args, "ntfs_extra_found").unwrap_or(false);
    request.fat_table = match optional_str(args, "fat_table")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        None | Some("both") => relift_core::fs::FatTableChoice::Both,
        Some("fat1") => relift_core::fs::FatTableChoice::Fat1,
        Some("fat2") => relift_core::fs::FatTableChoice::Fat2,
        Some(other) => bail!("invalid fat_table {other:?}; use fat1, fat2, or both"),
    };
    request.custom_carvers = custom_carvers;
    request.carve = optional_bool(args, "carve").unwrap_or(false)
        || mode.eq_ignore_ascii_case("deep")
        || request
            .custom_carvers
            .as_ref()
            .is_some_and(|carvers| !carvers.is_empty());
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
    request.keep_corrupted = optional_bool(args, "keep_corrupted").unwrap_or(false);
    request.brute_force = optional_bool(args, "brute_force").unwrap_or(false);
    request.low_memory = optional_bool(args, "low_memory").unwrap_or(false);
    // --pause starts paused; --resume-pause clears it. --pause wins if both.
    let pause = if optional_bool(args, "resume_pause").unwrap_or(false) {
        false
    } else {
        optional_bool(args, "pause").unwrap_or(false)
    };
    request.paused.store(pause, Ordering::Relaxed);

    // On-the-fly encrypted scanning: unlock the source, then scan the
    // decrypted view.
    let src: Box<dyn ReadOnlySource> = if let Some(unlock_kind_str) = optional_str(args, "unlock") {
        let unlock_kind: UnlockKind = match unlock_kind_str {
            "bitlocker" => UnlockKind::BitLocker,
            "luks1" => UnlockKind::Luks1,
            "luks2" => UnlockKind::Luks2,
            "apfs-fv" => UnlockKind::ApfsFv,
            "veracrypt" => UnlockKind::Veracrypt,
            other => bail!("unsupported unlock scheme {other}"),
        };
        let encryption_kind: EncryptionKind = unlock_kind.into();
        let offset = match optional_str(args, "offset") {
            Some(value) => parse_bytes(value, "offset")?,
            None => 0,
        };
        let unlock_cred = optional_str(args, "unlock_cred");
        let unlock_cred_file = optional_str(args, "unlock_cred_file").map(PathBuf::from);
        let unlock_cred_type: Option<UnlockCredType> = match optional_str(args, "unlock_cred_type")
        {
            Some(s) => Some(match s {
                "recovery-key" => UnlockCredType::RecoveryKey,
                "password" => UnlockCredType::Password,
                "bek" => UnlockCredType::Bek,
                "keyfile" => UnlockCredType::Keyfile,
                other => bail!("invalid unlock-cred-type {other}"),
            }),
            None => None,
        };
        let credential = load_unlock_credential_fields(
            Some(unlock_kind),
            unlock_cred,
            unlock_cred_file.as_ref(),
            unlock_cred_type,
        )?;
        let credentials = match &credential {
            UnlockInput::Passphrase(passphrase) => match unlock_kind {
                UnlockKind::BitLocker => Credentials::BitLockerPassword(passphrase.clone()),
                UnlockKind::Veracrypt => {
                    Credentials::VeracryptPassword(passphrase.as_bytes().to_vec())
                }
                UnlockKind::ApfsFv => Credentials::ApfsPassword(passphrase.clone()),
                _ => Credentials::LuksPassphrase(passphrase.clone()),
            },
            UnlockInput::Keyfile(bytes) => Credentials::LuksKeyfile(bytes.clone()),
            UnlockInput::RecoveryKey(recovery_key) => {
                Credentials::BitLockerRecoveryKey(recovery_key.clone())
            }
            UnlockInput::Bek(bytes) => Credentials::BitLockerBek(bytes.clone()),
        };
        let unlocked = unlock_at(encryption_kind, src.as_ref(), offset, &credentials)
            .map_err(|error| anyhow::anyhow!("failed to unlock {source}: {error}"))?;
        let decrypted = DecryptedSource::new(src, &unlocked).map_err(|error| {
            anyhow::anyhow!("failed to create decrypted view of {source}: {error}")
        })?;
        Box::new(decrypted)
    } else {
        src
    };

    // --offset/--length define a manual volume only when not unlocking.
    request.manual_volume = if optional_str(args, "unlock").is_none() {
        match (optional_str(args, "offset"), optional_str(args, "length")) {
            (Some(offset), Some(length)) => Some(ManualVolume {
                offset: parse_bytes(offset, "offset")?,
                length: parse_bytes(length, "length")?,
            }),
            (None, None) => None,
            (Some(_), None) => bail!("offset requires length when not unlocking"),
            (None, Some(_)) => bail!("length requires offset when not unlocking"),
        }
    } else {
        None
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
    let recovery_map = if let Some(path) = optional_str(args, "mapfile") {
        crate::ensure_raw_path_consent(
            Path::new(path),
            optional_bool(args, "allow_raw_device").unwrap_or(false),
        )?;
        Some(relift_core::map_recovery::RecoveryMap::load(
            path,
            header.source.size,
        )?)
    } else {
        None
    };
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

fn tool_find(args: &Value, cancelled: Arc<AtomicBool>) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let known_file = optional_str(args, "known_file");
    let formats = optional_str_array(args, "formats")?;
    if known_file.is_some() && !formats.is_empty() {
        bail!("provide either known_file or formats, not both");
    }
    if known_file.is_none() && formats.is_empty() {
        bail!("provide known_file or at least one format name");
    }
    let limit = optional_u64(args, "limit").unwrap_or(1000);
    if limit == 0 || limit > relift_core::find::MAX_FIND_MATCHES as u64 {
        bail!(
            "limit must be between 1 and {}",
            relift_core::find::MAX_FIND_MATCHES
        );
    }
    let src = open_mcp_source(source, args, "find")?;
    let (offset, length) = mcp_window(src.as_ref(), args)?;
    if !formats.is_empty() {
        let result = relift_core::find::find_formats(
            src.as_ref(),
            &formats,
            offset,
            Some(length),
            limit as usize,
            cancelled,
        )?;
        return Ok(json!({
            "source": source,
            "formats": result.formats,
            "source_size": result.source_size,
            "offset": result.offset,
            "length": result.length,
            "bytes_scanned": result.bytes_scanned,
            "match_count": result.matches.len(),
            "matches": result.matches,
            "truncated": result.truncated,
            "warnings": result.warnings,
            "method": "validated-signature"
        }));
    }
    let known_file = known_file.expect("checked above");
    let pattern = crate::read_known_content(Path::new(known_file))?;
    let result = relift_core::find::find_exact(
        src.as_ref(),
        &pattern,
        offset,
        Some(length),
        limit as usize,
        &cancelled,
    )?;
    let known_sha256 = relift_core::hash::hash_bytes_with(HashAlgorithm::Sha256, &pattern);
    Ok(json!({
        "source": source,
        "known_file": known_file,
        "known_size": pattern.len(),
        "known_sha256": known_sha256,
        "source_size": result.source_size,
        "offset": result.offset,
        "length": result.length,
        "pattern_length": result.pattern_length,
        "bytes_scanned": result.bytes_scanned,
        "match_count": result.matches.len(),
        "matches": result.matches,
        "truncated": result.truncated,
        "method": "exact-bytes"
    }))
}

fn tool_photo_forensics(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "photo-forensics")?;
    let offset = optional_str(args, "offset")
        .map(|value| parse_bytes(value, "offset"))
        .transpose()?
        .unwrap_or(0);
    let length = optional_str(args, "length")
        .map(|value| parse_bytes(value, "length"))
        .transpose()?;
    let options = photo_forensics::PhotoForensicsOptions {
        max_input_bytes: optional_str(args, "max_input")
            .map(|value| parse_bytes(value, "max_input"))
            .transpose()?
            .unwrap_or(photo_forensics::MAX_PHOTO_INPUT),
        ela_quality: optional_u64(args, "ela_quality")
            .unwrap_or(90)
            .clamp(1, 100) as u8,
        include_ela_map: false,
    };
    let report = photo_forensics::analyze_source(&*src, offset, length, &options)?;
    let mut value = serde_json::to_value(&report)?;
    value["source"] = json!(source);
    value["source_offset"] = json!(offset);
    value["note"] = json!(
        "Read-only heuristic analysis. Use the CLI `relift photo-forensics --ela-out FILE` to save an ELA heatmap."
    );
    Ok(value)
}

fn tool_dedup(args: &Value) -> anyhow::Result<Value> {
    let paths: Vec<PathBuf> = optional_str_array(args, "paths")?
        .into_iter()
        .map(PathBuf::from)
        .collect();
    if paths.is_empty() {
        bail!("paths must name at least one file or directory");
    }
    let options = dedup::DedupOptions {
        recursive: optional_bool(args, "recursive").unwrap_or(false),
        min_size: optional_str(args, "min_size")
            .map(|value| parse_bytes(value, "min_size"))
            .transpose()?
            .unwrap_or(0),
        max_files: optional_u64(args, "max_files")
            .unwrap_or(dedup::DEFAULT_MAX_DEDUP_FILES as u64)
            .clamp(1, 1_000_000) as usize,
    };
    let report = dedup::scan_dedup(&paths, &options)?;
    let mut value = serde_json::to_value(&report)?;
    value["note"] = json!(
        "Read-only duplicate report. Use the CLI `relift dedup --move-duplicates DIR` to move extra copies."
    );
    Ok(value)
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
    let format = optional_str(args, "format")
        .unwrap_or("metadata")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        format.as_str(),
        "metadata" | "json" | "text" | "gpx" | "geojson"
    ) {
        bail!("unsupported EXIF format {format:?}; use metadata, gpx, or geojson");
    }
    let metadata = exif::read(&*src, offset, length)?;
    if matches!(format.as_str(), "gpx" | "geojson") {
        let metadata =
            metadata.ok_or_else(|| anyhow::anyhow!("no EXIF metadata found at offset {offset}"))?;
        let document = if format == "gpx" {
            metadata.gps_gpx()
        } else {
            metadata.gps_geojson()
        }
        .ok_or_else(|| anyhow::anyhow!("EXIF metadata has no valid GPS latitude/longitude"))?;
        return Ok(json!({
            "source": source,
            "offset": offset,
            "found": true,
            "format": format,
            "document": document
        }));
    }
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
    let format_name = optional_str(args, "format")
        .unwrap_or("json")
        .trim()
        .to_ascii_lowercase();
    let (summary, rows) = build_timeline(session, options)?;
    if format_name == "json" {
        return Ok(json!({
            "session": session,
            "format": "json",
            "summary": summary,
            "rows": rows
        }));
    }
    let format = TimelineFormat::parse(&format_name).ok_or_else(|| {
        anyhow::anyhow!(
            "unsupported timeline format {format_name:?}; use json, jsonl, csv, bodyfile, or mactime"
        )
    })?;
    let mut rendered = Vec::new();
    write_rows(&mut rendered, &rows, format)?;
    let text = String::from_utf8(rendered)
        .map_err(|error| anyhow::anyhow!("timeline output is not UTF-8: {error}"))?;
    Ok(json!({
        "session": session,
        "format": format.as_str(),
        "summary": summary,
        "rendered": text
    }))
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

fn tool_repair(args: &Value) -> anyhow::Result<Value> {
    // MCP repair is read-only: dry-run report only. Writing requires the CLI
    // --out-dir flow with destination separation validation.
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "repair")?;
    let format = optional_str(args, "format")
        .map(|name| {
            repair::RepairFormat::parse(&name).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown format '{name}'; use jpeg, png, gif, wav, avi, mp4, mov, pdf, zip"
                )
            })
        })
        .transpose()?;
    let max_input = optional_str(args, "max_input")
        .map(|value| parse_bytes(value, "max_input"))
        .transpose()?
        .unwrap_or(256 * 1024 * 1024);
    let options = repair::RepairOptions {
        max_input_bytes: max_input,
        format,
        out_name: None,
    };
    let report = repair::repair_source(&*src, None, &options)?;
    let mut value = serde_json::to_value(&report)?;
    value["source"] = json!(source);
    value["note"] = json!(
        "Read-only dry run. Use the CLI `relift repair --out-dir DIR` to write the \
         repaired copy to a destination proven separate from the evidence source."
    );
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

/// Parse a bounded byte window from `offset`/`length` string arguments. The
/// requested length is rejected when it exceeds `max_length`; an omitted
/// length defaults to `default_length` clamped to the remaining source.
fn mcp_bounded_window(
    src: &dyn ReadOnlySource,
    args: &Value,
    default_length: u64,
    max_length: u64,
    field: &str,
) -> anyhow::Result<(u64, u64)> {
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
    let remaining = src.len() - offset;
    let length = match optional_str(args, "length") {
        Some(value) => parse_bytes(value, "length")?,
        None => default_length.min(remaining),
    };
    if length > max_length {
        bail!("length {length} exceeds the {max_length}-byte MCP {field} window limit");
    }
    Ok((offset, length.min(remaining)))
}

/// Resolve a recorded recovery output inside the recorded destination root,
/// rejecting paths that escape it or are not regular files.
fn confined_recovered_output(destination: &Path, output: &Path) -> anyhow::Result<PathBuf> {
    let root = std::fs::canonicalize(destination).with_context(|| {
        format!(
            "could not resolve recorded recovery destination {}",
            destination.display()
        )
    })?;
    let requested = if output.is_absolute() {
        output.to_path_buf()
    } else {
        root.join(output)
    };
    let canonical = std::fs::canonicalize(&requested).with_context(|| {
        format!(
            "output file is missing or inaccessible: {}",
            requested.display()
        )
    })?;
    if !canonical.starts_with(&root) {
        bail!(
            "output path escapes the recorded recovery destination: {}",
            requested.display()
        );
    }
    if !canonical.is_file() {
        bail!(
            "recovery output is not a regular file: {}",
            canonical.display()
        );
    }
    Ok(canonical)
}

/// Verify recovered files recorded in a session against their stored SHA-256
/// digests, mirroring `relift verify`.
fn tool_verify(args: &Value) -> anyhow::Result<Value> {
    let session = required_str(args, "session")?;
    let all_zero_check = optional_bool(args, "all_zero_check").unwrap_or(false);
    let header = load_header(session)?;
    let recovered_path = Path::new(session).join(relift_core::session::RECOVERED_FILE);
    let mut checked = 0u64;
    let mut ok = 0u64;
    let mut failed = 0u64;
    let mut missing = 0u64;
    let mut partial = 0u64;
    let mut failures: Vec<String> = Vec::new();
    let mut all_zero_files: Vec<String> = Vec::new();
    if recovered_path.exists() {
        let file = std::fs::File::open(&recovered_path)
            .with_context(|| format!("could not open {}", recovered_path.display()))?;
        for (line_number, line) in std::io::BufReader::new(file).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let record: Value = match serde_json::from_str(&line) {
                Ok(value) => value,
                Err(error) => {
                    failed += 1;
                    failures.push(format!(
                        "line {}: invalid recovery record: {error}",
                        line_number + 1
                    ));
                    continue;
                }
            };
            let status = record.get("status").and_then(Value::as_str).unwrap_or("");
            match status {
                "recovered" => {}
                "partial" => partial += 1,
                "failed" | "skipped" | "planned" => continue,
                _ => {
                    failed += 1;
                    failures.push(format!(
                        "line {}: unknown recovery status {status:?}",
                        line_number + 1
                    ));
                    continue;
                }
            }
            checked += 1;
            let output = record.get("output_path").and_then(Value::as_str);
            let stored_hash = record.get("sha256").and_then(Value::as_str);
            let (Some(output), Some(stored_hash)) = (output, stored_hash) else {
                missing += 1;
                failures.push(format!(
                    "line {}: output path or SHA-256 is missing",
                    line_number + 1
                ));
                continue;
            };
            let Some(destination) = header.destination.as_deref() else {
                missing += 1;
                failures.push(format!(
                    "line {}: session has no recorded destination",
                    line_number + 1
                ));
                continue;
            };
            let path = match confined_recovered_output(Path::new(destination), Path::new(output)) {
                Ok(path) => path,
                Err(error) => {
                    failed += 1;
                    failures.push(format!("line {}: {error}", line_number + 1));
                    continue;
                }
            };
            let actual = match relift_core::hash::hash_file(&path) {
                Ok(hash) => hash,
                Err(error) => {
                    failed += 1;
                    failures.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            if relift_core::hash::digest_eq(&actual, stored_hash) {
                ok += 1;
                if all_zero_check {
                    let Some(expected_size) = record.get("expected_size").and_then(Value::as_u64)
                    else {
                        bail!(
                            "line {}: expected_size is required for all_zero_check",
                            line_number + 1
                        );
                    };
                    let expected = relift_core::hash::sha256_of_zeroes(expected_size);
                    if actual == expected {
                        all_zero_files.push(path.display().to_string());
                    }
                }
            } else {
                failed += 1;
                failures.push(format!("{}: SHA-256 mismatch", path.display()));
            }
        }
    }
    Ok(json!({
        "session": session,
        "checked": checked,
        "ok": ok,
        "failed": failed,
        "missing": missing,
        "partial": partial,
        "all_zero_check": all_zero_check,
        "all_zero_count": all_zero_files.len(),
        "failures": failures,
        "all_zero_files": all_zero_files,
        "all_verified": failed == 0 && missing == 0 && partial == 0 && checked > 0,
    }))
}

/// Check primary and redundant boot-sector/superblock copies of a volume.
fn tool_fs_check(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "fs_check")?;
    let volume = if let Some(index) = optional_u64(args, "volume") {
        if optional_str(args, "offset").is_some() || optional_str(args, "length").is_some() {
            bail!("volume cannot be combined with offset/length");
        }
        let table = read_partition_table(src.as_ref())?;
        let vol = table
            .volumes
            .iter()
            .find(|vol| vol.index as u64 == index)
            .ok_or_else(|| anyhow::anyhow!("volume {index} does not exist"))?;
        VolumeRef::new(vol.offset, vol.length)
    } else {
        let (has_offset, has_length) = (
            optional_str(args, "offset").is_some(),
            optional_str(args, "length").is_some(),
        );
        if has_offset != has_length {
            bail!("offset and length must be supplied together");
        }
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
        VolumeRef::new(offset, length)
    };
    let report = fscheck::check_volume(src.as_ref(), &volume)?;
    Ok(serde_json::to_value(report)?)
}

/// List VSS shadow copies and validate one store's reconstruction metadata.
fn tool_vss(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "vss")?;
    let volume = if let Some(index) = optional_u64(args, "volume") {
        if optional_str(args, "offset").is_some() || optional_str(args, "length").is_some() {
            bail!("volume cannot be combined with offset/length");
        }
        let table = read_partition_table(src.as_ref())?;
        let vol = table
            .volumes
            .iter()
            .find(|vol| vol.index as u64 == index)
            .ok_or_else(|| anyhow::anyhow!("volume {index} does not exist"))?;
        VolumeRef::new(vol.offset, vol.length)
    } else {
        let (has_offset, has_length) = (
            optional_str(args, "offset").is_some(),
            optional_str(args, "length").is_some(),
        );
        if has_offset != has_length {
            bail!("offset and length must be supplied together");
        }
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
        VolumeRef::new(offset, length)
    };
    let catalog = relift_core::vss::VssCatalog::read(src.as_ref(), &volume)?;
    let Some(store) = optional_u64(args, "store") else {
        let mut value = serde_json::to_value(&catalog)?;
        value["source"] = json!(source);
        value["volume_offset"] = json!(volume.offset);
        value["volume_length"] = json!(volume.length);
        return Ok(value);
    };
    let index = usize::try_from(store).map_err(|_| anyhow::anyhow!("store index is too large"))?;
    let snapshot = catalog.open_snapshot(src, &volume, index)?;
    Ok(json!({
        "source": source,
        "volume_offset": volume.offset,
        "volume_length": volume.length,
        "store": index,
        "snapshot": catalog.snapshots.get(index),
        "volume_size": snapshot.len(),
        "block_descriptors": snapshot.block_descriptor_count(),
        "complete": snapshot.is_complete(),
        "problems": snapshot.problems(),
        "note": "Read-only metadata report. Export a reconstructed snapshot with the CLI (`relift vss ... --store N --out FILE`) to a separate storage volume before scanning or recovering from it.",
    }))
}

/// Signature-scan for lost partitions; optional catalog session and deep
/// per-range sub-session scans mirror `relift partitions-scan`.
fn tool_partitions_scan(args: &Value, cancelled: Arc<AtomicBool>) -> anyhow::Result<Value> {
    ensure_tool_not_cancelled(&cancelled)?;
    let source = required_str(args, "source")?;
    let max_bytes = optional_str(args, "max_bytes")
        .map(|value| parse_bytes(value, "max_bytes"))
        .transpose()?;
    let session_dir = optional_str(args, "session").map(PathBuf::from);
    let deep = optional_bool(args, "deep").unwrap_or(false);
    let carve = optional_bool(args, "carve").unwrap_or(false);
    let carve_formats_arg = optional_str_array(args, "carve_formats")?;
    if deep && session_dir.is_none() {
        bail!("deep requires session");
    }
    if carve && !deep {
        bail!("carve requires deep");
    }
    if !carve_formats_arg.is_empty() && !deep {
        bail!("carve_formats requires deep");
    }
    let format_names = if carve_formats_arg.is_empty() {
        None
    } else {
        relift_core::carve::parse_format_selection(&carve_formats_arg)
            .map_err(|error| anyhow::anyhow!("{error}"))?
    };
    let src = open_mcp_source(source, args, "partitions_scan")?;
    let mut progress = |_done: u64, _total: u64| {};
    let volumes = scan_lost_partitions(src.as_ref(), max_bytes, &mut progress)?;
    ensure_tool_not_cancelled(&cancelled)?;

    let catalog_session = if let Some(dir) = &session_dir {
        let mut session = Session::create(dir, src.identity(), Default::default())?;
        session.header_mut().partition_table = Some(PartitionTable {
            scheme: PartitionScheme::None,
            volumes: volumes.clone(),
            warnings: vec![if deep {
                "Reconstructed from signature scan; each range was deep-scanned into a lost-NN sub-session".into()
            } else {
                "Reconstructed from signature scan; catalog only, no file recovery scan was run"
                    .into()
            }],
        });
        session.finish(SessionStatus::Complete)?;
        Some(dir.display().to_string())
    } else {
        None
    };

    let mut deep_sessions: Vec<Value> = Vec::new();
    if deep {
        let dir = session_dir.as_ref().expect("deep requires session");
        for vol in &volumes {
            ensure_tool_not_cancelled(&cancelled)?;
            let sub_dir = dir.join(format!("lost-{:02}", vol.index));
            let mut request = ScanRequest::new(&sub_dir);
            request.manual_volume = Some(ManualVolume {
                offset: vol.offset,
                length: vol.length,
            });
            request.carve = carve;
            request.carve_formats = format_names.clone();
            request.cancelled = Arc::clone(&cancelled);
            let mut progress = |_progress: ScanProgress| {};
            match run_scan(src.as_ref(), &request, &mut progress) {
                Ok(header) => deep_sessions.push(json!({
                    "volume": vol.index,
                    "offset": vol.offset,
                    "length": vol.length,
                    "filesystem": vol.filesystem.as_ref().map(|fs| fs.kind.as_str()),
                    "session": sub_dir.display().to_string(),
                    "candidates": header.summary.candidates,
                    "status": format!("{:?}", header.status).to_lowercase(),
                    "warnings": header.warnings,
                })),
                Err(error) => {
                    if cancelled.load(Ordering::Relaxed) {
                        return Err(relift_core::error::Error::Cancelled.into());
                    }
                    deep_sessions.push(json!({
                        "volume": vol.index,
                        "offset": vol.offset,
                        "length": vol.length,
                        "session": sub_dir.display().to_string(),
                        "error": format!("{error}"),
                    }));
                }
            }
        }
    }

    let mut value = json!({
        "volumes": volumes,
        "deep_sessions": deep_sessions,
    });
    if let Some(session) = catalog_session {
        value["session"] = json!(session);
    }
    Ok(value)
}

/// Read-only partition repair plan, with confirm-gated export of proposed
/// patch bytes and manifest into a destination separate from the source.
fn tool_partitions_repair(args: &Value) -> anyhow::Result<Value> {
    let out_dir = optional_str(args, "out_dir");
    if out_dir.is_some() && !optional_bool(args, "confirm").unwrap_or(false) {
        bail!(
            "exporting partition repair patches writes files; pass confirm=true only after the \
             human approves the destination directory and confirms it is separate from the evidence"
        );
    }
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "partitions_repair")?;
    let plan = plan_partition_repair(src.as_ref())?;
    if let Some(out_dir) = out_dir {
        let bundle = export_partition_repair_bundle(src.as_ref(), &plan, Path::new(out_dir))?;
        Ok(serde_json::to_value(bundle)?)
    } else {
        Ok(serde_json::to_value(plan)?)
    }
}

/// Write a session report to a new file; requires confirm=true and core
/// destination-separation validation.
fn tool_report(args: &Value) -> anyhow::Result<Value> {
    if !optional_bool(args, "confirm").unwrap_or(false) {
        bail!(
            "writing a report requires confirm=true only after the human approves the \
             destination path and volume"
        );
    }
    let session = required_str(args, "session")?;
    let dest = required_str(args, "dest")?;
    let header = load_header(session)?;
    if looks_like_device(Path::new(&header.source.path))
        && !optional_bool(args, "allow_raw_device").unwrap_or(false)
    {
        bail!(
            "session source {} is a raw device; pass allow_raw_device=true only after human confirmation",
            header.source.path
        );
    }
    let format_name = optional_str(args, "format").unwrap_or("json");
    let format = ReportFormat::parse(format_name).ok_or_else(|| {
        anyhow::anyhow!("unknown report format {format_name:?}; use json, html, csv, dfxml or pdf")
    })?;
    let limit = optional_u64(args, "limit")
        .unwrap_or(0)
        .min(usize::MAX as u64) as usize;
    let info = write_report(Path::new(session), format, Path::new(dest), limit)?;
    Ok(serde_json::to_value(info)?)
}

/// Bounded preview of a host/recovered file, capped so the JSON response fits
/// the MCP byte limit.
fn tool_preview(args: &Value) -> anyhow::Result<Value> {
    let path = required_str(args, "path")?;
    let allow_raw_device = optional_bool(args, "allow_raw_device").unwrap_or(false);
    crate::ensure_raw_path_consent(Path::new(path), allow_raw_device)?;
    let max_bytes = match optional_str(args, "max_bytes") {
        Some(value) => parse_bytes(value, "max_bytes")?,
        None => 8 * 1024,
    };
    if max_bytes == 0 || max_bytes > MCP_PREVIEW_MAX_BYTES {
        bail!(
            "max_bytes must be between 1 and {MCP_PREVIEW_MAX_BYTES} for the bounded MCP preview tool"
        );
    }
    let preview = preview::preview_file(Path::new(path), max_bytes)
        .with_context(|| format!("could not preview {path}"))?;
    Ok(serde_json::to_value(preview)?)
}

fn require_case_confirmation(args: &Value) -> anyhow::Result<()> {
    if !optional_bool(args, "confirm").unwrap_or(false) {
        bail!(
            "initializing, updating or exporting the case journal requires confirm=true only \
             after the human approves the action and destination"
        );
    }
    Ok(())
}

fn case_mutation_json(journal: &CaseJournal, event_hash: &str) -> Value {
    json!({
        "session_id": journal.session_id,
        "event_count": journal.events.len(),
        "event_hash": event_hash,
        "head_hash": journal.head_hash(),
    })
}

/// Read or append the session's hash-linked case journal. Read-only actions
/// (`show`, `verify`) run without confirmation; mutations and export require
/// `confirm=true`.
fn tool_case(args: &Value) -> anyhow::Result<Value> {
    let session = required_str(args, "session")?;
    let session_dir = Path::new(session);
    let action = required_str(args, "action")?;
    let actor = optional_str(args, "actor").unwrap_or("operator");
    match action {
        "show" => {
            let journal = CaseJournal::open(session_dir)?;
            let limit = optional_u64(args, "limit").unwrap_or(50).clamp(1, 1000) as usize;
            let start = journal.events.len().saturating_sub(limit);
            let events = &journal.events[start..];
            Ok(json!({
                "schema": journal.schema,
                "session_id": journal.session_id,
                "event_count": journal.events.len(),
                "events_shown": events.len(),
                "head_hash": journal.head_hash(),
                "tags": journal.tags(),
                "notes": journal.notes().len(),
                "decisions": journal.decisions().into_values().collect::<Vec<_>>(),
                "events": events,
                "integrity": "verified",
            }))
        }
        "verify" => {
            let journal = CaseJournal::open(session_dir)?;
            Ok(json!({
                "session_id": journal.session_id,
                "valid": true,
                "event_count": journal.events.len(),
                "head_hash": journal.head_hash(),
                "note": "SHA-256 links are tamper-evident, not a signature or certified chain of custody",
            }))
        }
        "init" => {
            require_case_confirmation(args)?;
            let journal = CaseJournal::create(session_dir, actor)?;
            let head = journal.head_hash().to_string();
            Ok(case_mutation_json(&journal, &head))
        }
        "note" => {
            require_case_confirmation(args)?;
            let text = required_str(args, "text")?;
            let mut journal = CaseJournal::open(session_dir)?;
            let event = journal.note(session_dir, actor, text)?;
            Ok(case_mutation_json(&journal, &event.hash))
        }
        "tag" => {
            require_case_confirmation(args)?;
            let tag = required_str(args, "tag")?;
            let remove = optional_bool(args, "remove").unwrap_or(false);
            let mut journal = CaseJournal::open(session_dir)?;
            let event = if remove {
                journal.remove_tag(session_dir, actor, tag)?
            } else {
                journal.add_tag(session_dir, actor, tag)?
            };
            Ok(case_mutation_json(&journal, &event.hash))
        }
        "review" => {
            require_case_confirmation(args)?;
            let candidate_id = optional_u64(args, "candidate_id")
                .ok_or_else(|| anyhow::anyhow!("review requires candidate_id"))?;
            let decision = required_str(args, "decision")?;
            let rationale = required_str(args, "rationale")?;
            let mut journal = CaseJournal::open(session_dir)?;
            let event = journal.review(session_dir, actor, candidate_id, decision, rationale)?;
            Ok(case_mutation_json(&journal, &event.hash))
        }
        "export" => {
            require_case_confirmation(args)?;
            let out = required_str(args, "out")?;
            let journal = CaseJournal::open(session_dir)?;
            let header = load_header(session_dir)?;
            if looks_like_device(Path::new(&header.source.path))
                && !optional_bool(args, "allow_raw_device").unwrap_or(false)
            {
                bail!(
                    "session source {} is a raw device; pass allow_raw_device=true only after \
                     human confirmation before exporting",
                    header.source.path
                );
            }
            let mut output =
                relift_core::safety::create_auxiliary_file(&header.source, Path::new(out))?;
            serde_json::to_writer_pretty(&mut output.file, &journal)?;
            output.file.write_all(b"\n")?;
            output.file.sync_all()?;
            Ok(json!({
                "out": output.path,
                "event_count": journal.events.len(),
                "head_hash": journal.head_hash(),
            }))
        }
        other => bail!(
            "unknown case action {other:?}; use show, verify, init, note, tag, review or export"
        ),
    }
}

/// Parse and summarize a ddrescue-compatible mapfile, with optional contiguous
/// full-domain validation against a supplied rescue-domain size.
fn tool_mapfile(args: &Value) -> anyhow::Result<Value> {
    let path = required_str(args, "path")?;
    let map = mapfile::load_mapfile(Path::new(path))
        .with_context(|| format!("could not read mapfile {path}"))?;
    let validate = optional_bool(args, "validate").unwrap_or(false);
    let size_arg = optional_str(args, "size");
    if size_arg.is_some() && !validate {
        bail!("size requires validate=true");
    }
    let validated_size = if validate {
        let size_text =
            size_arg.ok_or_else(|| anyhow::anyhow!("validate requires size (for example 500G)"))?;
        let size = parse_bytes(size_text, "size")?;
        mapfile::validate_runs(&map.runs, size)
            .with_context(|| format!("mapfile {path} failed validation"))?;
        Some(size)
    } else {
        None
    };
    let total = map.total_size();
    let percent = |bytes: u64| {
        if total > 0 {
            bytes as f64 / total as f64 * 100.0
        } else {
            0.0
        }
    };
    let runs: Vec<Value> = map
        .runs
        .iter()
        .map(|run| json!({ "pos": run.pos, "size": run.size, "status": run.status.as_char() }))
        .collect();
    Ok(json!({
        "path": path,
        "total_size": total,
        "total_size_human": relift_core::util::human_bytes(total),
        "run_count": map.run_count(),
        "bad_run_count": map.bad_run_count(),
        "good_bytes": map.good_bytes(),
        "bad_bytes": map.bad_bytes(),
        "unknown_bytes": map.unknown_bytes(),
        "good_percent": percent(map.good_bytes()),
        "bad_percent": percent(map.bad_bytes()),
        "unknown_percent": percent(map.unknown_bytes()),
        "status_line": map.status_line.as_ref().map(|line| json!({
            "pos": line.pos,
            "status": line.status,
            "pass": line.pass,
        })),
        "validation_requested": validate,
        "validated_size": validated_size,
        "summary": mapfile::summarize(&map),
        "comments": map.comments,
        "runs": runs,
    }))
}

/// Drive-health readout (smartctl only with consent=true) plus optional
/// per-candidate recoverability hints for a session.
fn tool_health(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "health")?;
    let identity = src.identity();
    let consent = optional_bool(args, "consent").unwrap_or(false);
    let health = read_device_health(Path::new(&identity.path), consent);
    let mut hints: Vec<RecoverabilityHint> = Vec::new();
    if let Some(session) = optional_str(args, "session") {
        let _header = load_header(session)?;
        let candidates = load_candidates(session)?;
        for candidate in &candidates {
            hints.push(hint_for_candidate(
                candidate.id,
                candidate.confidence.likelihood,
                candidate.confidence.assessment,
                candidate.entropy.unwrap_or(0.0).clamp(0.0, 8.0) / 8.0,
                &health,
            ));
        }
        hints.sort_by(|a, b| {
            let rank = |priority: RecoveryPriority| match priority {
                RecoveryPriority::High => 3u8,
                RecoveryPriority::Standard => 2,
                RecoveryPriority::Low => 1,
            };
            rank(b.priority).cmp(&rank(a.priority))
        });
    }
    Ok(json!({
        "source": identity.path,
        "kind": identity.kind,
        "size": identity.size,
        "health": health,
        "hint_count": hints.len(),
        "hints": hints,
    }))
}

/// Scan an iPhone/iPad backup or Android storage directory for recoverable
/// names. Read-only: backing files are never copied by this tool.
fn tool_mobile(args: &Value) -> anyhow::Result<Value> {
    let dir = required_str(args, "dir")?;
    let mut report = mobile_backup::scan(Path::new(dir))?;
    let total = report.candidates.len();
    let mut truncated = false;
    if let Some(limit) = optional_u64(args, "limit") {
        let limit = (limit as usize).max(1);
        if report.candidates.len() > limit {
            truncated = true;
            report.candidates.truncate(limit);
            report.warnings.push(format!(
                "candidate list truncated to {limit} of {total} entries by limit; raise limit or page the candidates array"
            ));
        }
    }
    Ok(json!({
        "root": report.root,
        "summary": {
            "candidate_count": total,
            "shown": report.candidates.len(),
            "truncated": truncated,
            "manifest_entries": report.manifest_entries,
            "manifest_rows_scanned": report.manifest_rows_scanned,
            "missing_backing_files": report.missing_backing_files,
            "android_trashed_files": report.android_trashed_files,
        },
        "candidates": report.candidates,
        "warnings": report.warnings,
    }))
}

/// Parse EVTX records from a bounded read-only source window.
fn tool_evtx(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "evtx")?;
    let (offset, length) = mcp_bounded_window(
        src.as_ref(),
        args,
        MCP_EVTX_MAX_BYTES,
        MCP_EVTX_MAX_BYTES,
        "evtx",
    )?;
    let buffer = src.read_vec(offset, length)?;
    let buffer_source = BufferSource::new(buffer);
    let scan = winartifacts::scan(&buffer_source)?;
    let records: Vec<_> = scan
        .artifacts
        .into_iter()
        .filter(|artifact| matches!(artifact.kind, winartifacts::ArtifactKind::EvtxRecord))
        .collect();
    let total = records.len();
    Ok(json!({
        "source": source,
        "offset": offset,
        "length": length,
        "total": total,
        "records": records,
    }))
}

/// Scan a bounded source window with embedded plus optional user YARA rules.
fn tool_yara(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "yara")?;
    let (offset, length) = mcp_bounded_window(
        src.as_ref(),
        args,
        4 * 1024 * 1024,
        MCP_YARA_MAX_BYTES,
        "yara",
    )?;
    let rule_files = optional_str_array(args, "rule_files")?;
    let rule_paths: Vec<&Path> = rule_files.iter().map(Path::new).collect();
    let rules = yara::compile_rules(&rule_paths)?;
    let max_matches = optional_u64(args, "max_matches")
        .unwrap_or(1000)
        .clamp(1, 100_000) as usize;
    let buffer = src.read_vec(offset, length)?;
    let result = yara::scan_bytes(&rules, &buffer, max_matches)?;
    let scanned_bytes = result.scanned_bytes;
    let matches = result.matches;
    let match_count = matches.len();
    Ok(json!({
        "source": source,
        "offset": offset,
        "length": length,
        "rule_files": rule_files,
        "scanned_bytes": scanned_bytes,
        "match_count": match_count,
        "matches": matches,
    }))
}

/// Extract browser history, visits, cookies, downloads, bookmarks and form
/// history from SQLite databases and Bookmarks JSON inside a bounded source
/// window.
fn tool_browser(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "browser")?;
    let (offset, length) = mcp_bounded_window(
        src.as_ref(),
        args,
        MCP_BROWSER_DEFAULT_BYTES,
        MCP_BROWSER_MAX_BYTES,
        "browser",
    )?;
    let max_hits = optional_u64(args, "max_hits")
        .unwrap_or(5000)
        .clamp(1, 100_000) as usize;
    let mode = optional_str(args, "mode")
        .unwrap_or("auto")
        .to_ascii_lowercase();
    if !matches!(mode.as_str(), "auto" | "deep" | "urls") {
        bail!("unsupported browser mode {mode:?}; expected auto, deep, or urls");
    }
    let deleted_only = optional_bool(args, "deleted_only").unwrap_or(false);
    let options = browser::BrowserScanOptions {
        max_entries_per_family: max_hits,
        include_live: !deleted_only,
        window: Some((offset, length)),
        ..browser::BrowserScanOptions::default()
    };
    let mut result = match mode.as_str() {
        "deep" => browser::scan_deep(&*src, &options)?,
        "urls" => browser::scan_url_strings(&*src, Some((offset, length)), max_hits)?,
        _ => browser::scan_auto(&*src, &options, max_hits)?,
    };
    result.source = source.to_string();
    Ok(json!({
        "source": source,
        "offset": offset,
        "length": length,
        "mode": mode,
        "deleted_only": deleted_only,
        "max_hits": max_hits,
        "browser": result.browser,
        "total": result.total,
        "truncated": result.truncated,
        "history": result.history,
        "visits": result.visits,
        "cookies": result.cookies,
        "downloads": result.downloads,
        "bookmarks": result.bookmarks,
        "form_history": result.form_history,
        "databases": result.databases,
        "warnings": result.warnings,
    }))
}

/// Parse or carve email messages from a bounded source window. Host EML/MBOX
/// files (when the whole file fits in the bounded window) use the direct file
/// parser; everything else runs the bounded carving scan.
fn tool_email(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "email")?;
    let (offset, length) = mcp_bounded_window(
        src.as_ref(),
        args,
        MCP_EMAIL_DEFAULT_BYTES,
        MCP_EMAIL_MAX_BYTES,
        "email",
    )?;
    let max_messages = optional_u64(args, "max_messages")
        .unwrap_or(10_000)
        .clamp(1, 100_000) as usize;
    let max_message_bytes = optional_str(args, "max_message_bytes")
        .map(|value| parse_bytes(value, "max_message_bytes"))
        .transpose()?
        .unwrap_or(8 * 1024 * 1024)
        .clamp(1, MCP_EMAIL_MAX_BYTES);
    let max_body_preview_chars = optional_u64(args, "max_body_preview_chars")
        .unwrap_or(2048)
        .min(1_000_000) as usize;
    let options = email::EmailScanOptions {
        max_messages,
        max_message_bytes,
        max_body_preview_chars,
        window: Some((offset, length)),
    };
    let lower_ext = Path::new(source)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
    let mailbox_file = matches!(lower_ext.as_deref(), Some("eml" | "mbox" | "mbx"));
    let mut result = if mailbox_file
        && offset == 0
        && length == src.len()
        && !src.is_empty()
        && src.len() <= MCP_EMAIL_MAX_BYTES
    {
        let bytes = src.read_vec(0, length)?;
        let messages = email::parse_file(&bytes, &options, source)?;
        let total = messages.len();
        email::EmailScanResult {
            source: source.to_string(),
            messages,
            total,
            truncated: false,
            warnings: Vec::new(),
        }
    } else {
        email::scan(&*src, &options)?
    };
    result.source = source.to_string();
    Ok(json!({
        "source": source,
        "offset": offset,
        "length": length,
        "max_messages": max_messages,
        "max_message_bytes": max_message_bytes,
        "max_body_preview_chars": max_body_preview_chars,
        "total": result.total,
        "truncated": result.truncated,
        "messages": result.messages,
        "warnings": result.warnings,
    }))
}

/// Inspect document metadata inside a bounded source window.
fn tool_docmeta(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "docmeta")?;
    let (offset, length) = mcp_bounded_window(
        src.as_ref(),
        args,
        MCP_DOCMETA_DEFAULT_BYTES,
        MCP_DOCMETA_MAX_BYTES,
        "docmeta",
    )?;
    let bytes = src.read_vec(offset, length)?;
    let inspected_bytes = bytes.len();
    let metadata = docmeta::inspect_bytes(&bytes, source, offset);
    Ok(json!({
        "source": source,
        "offset": offset,
        "length": length,
        "inspected_bytes": inspected_bytes,
        "found": metadata.has_metadata(),
        "format": metadata.format,
        "docmeta": metadata,
    }))
}

/// Parse a Windows Registry hive inside a bounded source window.
fn tool_registry(args: &Value) -> anyhow::Result<Value> {
    let source = required_str(args, "source")?;
    let src = open_mcp_source(source, args, "registry")?;
    let (offset, length) = mcp_bounded_window(
        src.as_ref(),
        args,
        MCP_REGISTRY_DEFAULT_BYTES,
        MCP_REGISTRY_MAX_BYTES,
        "registry",
    )?;
    let max_keys = optional_u64(args, "max_keys")
        .unwrap_or(10_000)
        .clamp(1, 1_000_000) as usize;
    let max_values = optional_u64(args, "max_values")
        .unwrap_or(10_000)
        .clamp(1, 100_000) as usize;
    let max_value_bytes = optional_str(args, "max_value_bytes")
        .map(|value| parse_bytes(value, "max_value_bytes"))
        .transpose()?
        .unwrap_or(64 * 1024)
        .clamp(1, 16 * 1024 * 1024);
    let hive = registry::parse(
        &*src,
        offset,
        length,
        RegistryOptions {
            max_keys,
            max_values,
            max_value_bytes,
        },
    )?;
    let mut value = serde_json::to_value(&hive)?;
    if let Some(object) = value.as_object_mut() {
        object.insert("source".into(), json!(source));
        object.insert("offset".into(), json!(offset));
        object.insert("length".into(), json!(length));
        object.insert("key_count".into(), json!(hive.keys.len()));
        object.insert("value_count".into(), json!(hive.value_count()));
    }
    Ok(value)
}

/// Report optional external recovery engines detected on PATH without running
/// them.
fn tool_engines(_args: &Value) -> anyhow::Result<Value> {
    let available = engines::available_engines();
    let all = [
        engines::ExternalEngine::Photorec,
        engines::ExternalEngine::TskRecover,
        engines::ExternalEngine::Ddrescue,
    ];
    let mut rows = Vec::new();
    for engine in all {
        let present = available.contains(&engine);
        rows.push(json!({
            "engine": format!("{engine:?}").to_lowercase(),
            "binary": engine.binary_name(),
            "available": present,
            "preserves_names": engine.preserves_names(),
            "carves_signatures": engine.carves_signatures(),
            "images_media": engine.images_media(),
            "package": engines::engine_package(engine),
        }));
    }
    Ok(json!({ "engines": rows }))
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
        keep_corrupted: false,
        low_memory: false,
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
            "Scan a disk image or raw device read-only and persist deleted-file candidates in a session directory. When unlock is supplied, the source is credential-unlocked first and the decrypted view is scanned.",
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
                    "custom_carvers": {
                        "type": "array",
                        "maxItems": 32,
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string", "default": "example", "description": "Display name for the user-defined format." },
                                "ext": { "type": "string", "default": "binx", "description": "Safe output extension (1-16 ASCII letters, digits, underscore, or hyphen)." },
                                "magic": { "type": "string", "default": "AABB", "description": "Hex bytes that identify the format, for example 50 4B 03 04." },
                                "magic_offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Offset of the magic bytes from the start of the candidate." },
                                "max_size": { "type": "integer", "minimum": 1, "default": 64, "description": "Maximum candidate length in bytes (at most 1 TiB)." },
                                "length": {
                                    "type": "object",
                                    "properties": {
                                        "strategy": { "type": "string", "enum": ["fixed", "size_field", "footer"] },
                                        "size": { "type": "integer", "minimum": 1, "default": 8, "description": "For fixed: exact candidate length." },
                                        "offset": { "type": "integer", "minimum": 0, "description": "For size_field: size field offset." },
                                        "width": { "type": "integer", "enum": [8, 16, 32, 64], "description": "For size_field: integer width in bits." },
                                        "endian": { "type": "string", "enum": ["le", "be"], "description": "For size_field: little or big endian." },
                                        "mul": { "type": "integer", "minimum": 0, "description": "For size_field: multiplier applied to the decoded value." },
                                        "add": { "type": "integer", "minimum": 0, "description": "For size_field: bytes added after multiplication." },
                                        "marker": { "type": "string", "description": "For footer: hex bytes marking the candidate end." },
                                        "trailing": { "type": "integer", "minimum": 0, "description": "For footer: bytes included after the marker." }
                                    },
                                    "required": ["strategy"],
                                    "additionalProperties": false,
                                    "description": "Length rule: fixed requires size; size_field requires offset, width, endian, mul, and add; footer requires marker and trailing."
                                },
                                "secondary": {
                                    "type": "object",
                                    "properties": {
                                        "offset": { "type": "integer", "minimum": 0 },
                                        "bytes": { "type": "string", "description": "Additional hex bytes that must match at offset." }
                                    },
                                    "required": ["offset", "bytes"],
                                    "additionalProperties": false
                                }
                            },
                            "required": ["name", "ext", "magic", "max_size", "length"],
                            "additionalProperties": false
                        },
                        "description": "Optional declarative carvers validated alongside registered formats. Supplying a non-empty array enables carving. Each scan accepts at most 32 definitions."
                    },
                    "include_live": { "type": "boolean", "default": false, "description": "Include files that are not marked deleted." },
                    "journal": { "type": "boolean", "default": true, "description": "ext3/ext4: consult the jbd2 journal for older copies of deleted inodes whose extent tree was zeroed on deletion." },
                    "journal_after": { "type": "integer", "minimum": 0, "description": "ext3/ext4: journal time-window lower bound (Unix epoch seconds). The newest-first copy search stops at a journaled deletion older than this." },
                    "journal_before": { "type": "integer", "minimum": 0, "description": "ext3/ext4: journal time-window upper bound (Unix epoch seconds). Journaled copies whose inode ctime is after this are rejected." },
                    "ntfs_extra_found": { "type": "boolean", "default": false, "description": "NTFS only: also scan the volume for FILE records outside the live $MFT extents (extra found pass). Emits Partial-confidence candidates with mft-extra: record ids." },
                    "fat_table": { "type": "string", "enum": ["fat1", "fat2", "both"], "default": "both", "description": "FAT12/16/32: which allocation-table copy chain recovery may use. 'both' (default) uses whichever copy best describes each chain; fat1/fat2 force a single copy." },
                    "max_candidates": { "type": "integer", "minimum": 1, "default": 1000000 },
                    "keep_corrupted": { "type": "boolean", "default": false, "description": "Also emit carved candidates whose structural validator rejected them but whose magic-byte signature matched (keep-corrupted mode). Labeled Partial." },
                    "brute_force": { "type": "boolean", "default": false, "description": "Also run brute-force JPEG fragment reassembly: tries every RST starting number and falls back to a default restart interval when DRI is absent. Returns Partial-confidence reconstructions." },
                    "low_memory": { "type": "boolean", "default": false, "description": "Use smaller read buffers and tighter reassembly budgets to reduce memory usage on constrained systems." },
                    "pause": { "type": "boolean", "default": false, "description": "Start the scan in a paused state. The scan blocks at check points until paused is cleared externally (e.g. by another MCP call setting pause to false)." },
                    "resume_pause": { "type": "boolean", "default": false, "description": "Clear the pause flag so the scan runs normally." },
                    "offset": { "type": "string", "description": "Manual volume offset, for example 1MiB. Requires length when not unlocking; encryption volume offset when unlocking." },
                    "length": { "type": "string", "description": "Manual volume length, for example 512MiB. Requires offset when not unlocking." },
                    "resume": { "type": "boolean", "default": false },
                    "jobs": { "type": "integer", "minimum": 1, "maximum": 64, "default": 1, "description": "Worker threads for the signature scan." },
                    "recursive_depth": { "type": "integer", "minimum": 0, "maximum": 10, "default": 0, "description": "Container nesting levels descended during carving." },
                    "allow_raw_device": { "type": "boolean", "default": false, "description": "Required for a raw device, after human confirmation." },
                    "unlock": { "type": "string", "enum": ["bitlocker", "luks1", "luks2", "apfs-fv", "veracrypt"], "description": "Encryption scheme to unlock before scanning." },
                    "unlock_cred": { "type": "string", "description": "Credential string (recovery key, password, or passphrase depending on the scheme)." },
                    "unlock_cred_file": { "type": "string", "description": "Path to a credential file (passphrase text or raw 32-byte .BEK key for BitLocker)." },
                    "unlock_cred_type": { "type": "string", "enum": ["recovery-key", "password", "bek", "keyfile"], "description": "Credential type hint." }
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
            "relift_find",
            "Find exact occurrences of a known file, or find validator-approved files of selected formats, in a disk image or raw device using bounded read-only streaming. Provide known_file or formats, not both.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Disk image or raw device path." },
                    "known_file": { "type": "string", "description": "Reference file, at most 16 MiB, whose exact bytes are searched for. Mutually exclusive with formats." },
                    "formats": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Registered format names to find with structural validation (for example [\"jpg\", \"pdf\"]). Mutually exclusive with known_file."
                    },
                    "offset": { "type": "string", "description": "Start offset in the source; defaults to zero." },
                    "length": { "type": "string", "description": "Search-window size; defaults to the end of the source." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 10000, "default": 1000 },
                    "allow_raw_device": { "type": "boolean", "default": false, "description": "Required for a raw device, after human confirmation." }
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
            "Read EXIF (capture time, camera, GPS) from a JPEG/TIFF file or a byte offset inside an image, optionally exporting a GPX waypoint or GeoJSON Feature. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "default": "0" },
                    "length": { "type": "string", "default": "4M" },
                    "format": { "type": "string", "enum": ["metadata", "json", "text", "gpx", "geojson"], "default": "metadata", "description": "metadata/json return parsed metadata; gpx or geojson returns a GPS document string." },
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
                    "include_undated": { "type": "boolean", "default": false },
                    "format": { "type": "string", "enum": ["json", "jsonl", "csv", "bodyfile", "mactime"], "default": "json", "description": "json returns paged rows; jsonl, csv, bodyfile, and mactime return rendered text." }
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
            "relift_dedup",
            "Group byte-identical files under one or more paths by SHA-256 and report duplicate groups and reclaimable bytes. Read-only; files are not moved.",
            json!({
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" }, "description": "Files or directories to scan; symbolic links are not followed." },
                    "recursive": { "type": "boolean", "default": false, "description": "Descend into subdirectories." },
                    "min_size": { "type": "string", "default": "0", "description": "Ignore files smaller than this size, for example 4K." },
                    "max_files": { "type": "integer", "minimum": 1, "maximum": 1000000, "default": 200000 }
                },
                "required": ["paths"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_photo_forensics",
            "Analyze a JPEG or PNG for image-forensic heuristics: Error Level Analysis, LSB chi-square, EXIF thumbnail mismatch, quantization quality, Benford DCT deviation, and trailing data. Read-only; findings are heuristics, not proof.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "JPEG/PNG file or disk image containing one." },
                    "offset": { "type": "string", "default": "0", "description": "Byte offset of the image inside the source." },
                    "length": { "type": "string", "description": "Bytes to read from the offset; defaults to the rest of the source." },
                    "ela_quality": { "type": "integer", "minimum": 1, "maximum": 100, "default": 90 },
                    "max_input": { "type": "string", "default": "64M", "description": "Maximum input bytes to buffer." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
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
            "relift_repair",
            "Structurally repair a damaged image/audio/video/PDF/ZIP file (rebuilds containers, fixes CRCs, appends missing markers). Read-only: reports what would change without writing; use the CLI --out-dir flow for actual writes.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "format": { "type": "string", "description": "Force format: jpeg, png, gif, wav, avi, mp4, mov, pdf, zip (auto-detected if omitted)" },
                    "max_input": { "type": "string", "default": "256M", "description": "Maximum input bytes to buffer for repair" },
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
        tool(
            "relift_verify",
            "Verify recovered files recorded in a session against their stored SHA-256 hashes; optionally flag all-zero outputs (TRIM/erased). Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "all_zero_check": { "type": "boolean", "default": false, "description": "Also report recovered files whose bytes are all zero (consistent with TRIM/overwrite)." }
                },
                "required": ["session"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_fs_check",
            "Inspect primary and redundant boot-sector/superblock copies of a volume (FAT32/exFAT/NTFS/ext/Btrfs/HFS+/XFS/APFS), including the NTFS last-sector backup boot copy, and report which copies are intact. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "description": "Manual volume offset, for example 1MiB. Requires length and cannot be combined with volume." },
                    "length": { "type": "string", "description": "Manual volume length, for example 512MiB. Requires offset." },
                    "volume": { "type": "integer", "minimum": 0, "description": "Volume index from the partition table; omit to check the whole source or manual offset/length." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_vss",
            "List Windows Volume Shadow Copy (VSS) snapshots inside an NTFS volume (creation time, GUIDs, store locations, machine names) and report whether a selected store can be reconstructed from its documented block lists, forwarders, overlays, and bitmaps. Read-only; never writes or exports an image.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "description": "Manual volume offset, for example 1MiB. Requires length and cannot be combined with volume." },
                    "length": { "type": "string", "description": "Manual volume length, for example 512MiB. Requires offset." },
                    "volume": { "type": "integer", "minimum": 0, "description": "Volume index from the partition table; omit to inspect the whole source or manual offset/length." },
                    "store": { "type": "integer", "minimum": 0, "description": "Shadow-copy index to validate (0 is the oldest). Omit to list snapshots only." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_partitions_scan",
            "Signature-scan a disk image or device for lost partitions. Read-only unless session (catalog) and/or deep (per-range sub-session scans) writes session directories.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "max_bytes": { "type": "string", "description": "Maximum bytes to scan from the start; omit for the core default cap." },
                    "session": { "type": "string", "description": "Optional new or empty catalog session directory; required for deep." },
                    "deep": { "type": "boolean", "default": false, "description": "Deep-scan every found partition into {session}/lost-NN sub-sessions. Requires session." },
                    "carve": { "type": "boolean", "default": false, "description": "Enable signature carving in deep sub-scans. Requires deep." },
                    "carve_formats": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Restrict deep-scan carving to these registered formats. Requires deep."
                    },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_partitions_repair",
            "Propose a read-only partition-table repair plan with hashes of proposed bytes (GPT header/entries, protective MBR, overlap advisories). Optionally export patches and manifest to a new/empty directory with confirm=true; never writes to the source.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "out_dir": { "type": "string", "description": "New or empty output directory separate from the evidence source; requires confirm=true." },
                    "confirm": { "type": "boolean", "default": false, "description": "Required when out_dir is set." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_report",
            "Write a session report (json, html, csv, dfxml, or pdf) to a new file on a destination separate from the evidence source. Requires confirm=true.",
            json!({
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "dest": { "type": "string", "description": "New report file path; existing files are never replaced." },
                    "format": { "type": "string", "enum": ["json", "html", "csv", "dfxml", "pdf"], "default": "json" },
                    "limit": { "type": "integer", "minimum": 0, "default": 0, "description": "Maximum candidates to list; 0 means all." },
                    "confirm": { "type": "boolean", "default": false, "description": "Required to write the report file." },
                    "allow_raw_device": { "type": "boolean", "default": false, "description": "Required when the session source is a raw device, after human confirmation." }
                },
                "required": ["session", "dest"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_preview",
            "Generate a bounded read-only preview of a recovered/host file (text, hex, image thumbnail metadata, audio/video/pdf metadata).",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "max_bytes": { "type": "string", "default": "8K", "description": "Preview byte cap; maximum 32768 for the MCP response limit." },
                    "allow_raw_device": { "type": "boolean", "default": false, "description": "Required when path is a raw device, after explicit human confirmation." }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_case",
            "Read or update a session's append-only hash-linked case journal: show, verify, init, note, tag, review, export. Mutations and export require confirm=true.",
            json!({
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "action": { "type": "string", "enum": ["show", "verify", "init", "note", "tag", "review", "export"] },
                    "actor": { "type": "string", "default": "operator" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 50, "description": "Recent events shown by action=show." },
                    "text": { "type": "string", "description": "Note text for action=note." },
                    "tag": { "type": "string", "description": "Tag name for action=tag." },
                    "remove": { "type": "boolean", "default": false, "description": "Remove the tag for action=tag." },
                    "candidate_id": { "type": "integer", "minimum": 1, "description": "Existing candidate id for action=review." },
                    "decision": { "type": "string", "description": "Review decision for action=review: approved, rejected, needs_review, recovered, partial or false_positive." },
                    "rationale": { "type": "string", "description": "Review rationale for action=review." },
                    "out": { "type": "string", "description": "New export file path for action=export." },
                    "confirm": { "type": "boolean", "default": false, "description": "Required for init, note, tag, review and export." },
                    "allow_raw_device": { "type": "boolean", "default": false, "description": "Required for action=export when the recorded session source is a raw device, after human confirmation." }
                },
                "required": ["session", "action"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_mapfile",
            "Parse and summarize a ddrescue-compatible mapfile; optionally validate contiguous full-domain coverage against a source size. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Mapfile to parse." },
                    "validate": { "type": "boolean", "default": false, "description": "Validate that runs are contiguous and cover size." },
                    "size": { "type": "string", "description": "Rescue-domain size in bytes for validate, for example 500G." }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_health",
            "Read drive health metadata (runs smartctl only when consent=true) and optional per-candidate recoverability hints for a session. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "consent": { "type": "boolean", "default": false, "description": "Explicit consent to run smartctl diagnostics." },
                    "session": { "type": "string", "description": "Optional session whose candidates receive recoverability hints." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_mobile",
            "Scan an iPhone/iPad backup directory (Manifest.db SQLite including deleted rows, committed WAL/journal pages, and backing blobs) or an Android storage directory (.trashed-* files) for recoverable names. Read-only; does not export files.",
            json!({
                "type": "object",
                "properties": {
                    "dir": { "type": "string", "description": "iPhone/iPad backup root or Android storage/DCIM directory." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Optional cap on returned candidates before pagination." }
                },
                "required": ["dir"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_evtx",
            "Parse Windows Event Log (EVTX) records from a bounded read-only source window (default and maximum 64 MiB). Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "default": "0", "description": "Start offset in bytes, for example 1MiB." },
                    "length": { "type": "string", "default": "64M", "description": "Window length in bytes; maximum 64 MiB." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_yara",
            "Scan a bounded source window with embedded YARA rules plus optional rule files. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "default": "0" },
                    "length": { "type": "string", "default": "4M", "description": "Window length in bytes; maximum 64 MiB." },
                    "rule_files": { "type": "array", "items": { "type": "string" }, "description": "Additional .yar/.yara rule files to compile with the embedded defaults." },
                    "max_matches": { "type": "integer", "minimum": 1, "maximum": 100000, "default": 1000 },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_browser",
            "Schema-aware browser forensics from SQLite-format databases (Chrome, Edge, Firefox history, visits, cookies, downloads, bookmarks, form history) and Chromium Bookmarks JSON inside a bounded read-only source window. Also supports legacy URL-string mode. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "default": "0" },
                    "length": { "type": "string", "default": "16M", "description": "Window length in bytes; maximum 64 MiB." },
                    "max_hits": { "type": "integer", "minimum": 1, "maximum": 100000, "default": 5000, "description": "Maximum entries per family and max legacy carve hits." },
                    "mode": { "type": "string", "enum": ["auto", "deep", "urls"], "default": "auto", "description": "auto = schema-aware deep scan with URL-string fallback; deep = SQLite rows and bookmarks only; urls = legacy URL string scan." },
                    "deleted_only": { "type": "boolean", "default": false, "description": "When true, omit live database rows and report only deleted/freelist records." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_email",
            "Parse email messages from EML/MBOX files or carve RFC 822 email headers/attachments from a bounded read-only source window (heuristic; treat carved messages as leads). Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "default": "0" },
                    "length": { "type": "string", "default": "16M", "description": "Window length in bytes; maximum 64 MiB." },
                    "max_messages": { "type": "integer", "minimum": 1, "maximum": 100000, "default": 10000 },
                    "max_message_bytes": { "type": "string", "default": "8M", "description": "Maximum bytes accepted per message (capped at 64 MiB)." },
                    "max_body_preview_chars": { "type": "integer", "minimum": 0, "maximum": 1000000, "default": 2048 },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_docmeta",
            "Inspect document metadata from OOXML (docProps), OpenDocument, and legacy OLE compound-file SummaryInformation property sets inside a bounded read-only source window. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "default": "0" },
                    "length": { "type": "string", "default": "16M", "description": "Window length in bytes; maximum 64 MiB." },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_registry",
            "Parse a Windows Registry hive (regf base block, hbin cells, keys and values) inside a bounded read-only source window. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "offset": { "type": "string", "default": "0" },
                    "length": { "type": "string", "default": "16M", "description": "Window length in bytes; maximum 64 MiB." },
                    "max_keys": { "type": "integer", "minimum": 1, "maximum": 1000000, "default": 10000 },
                    "max_values": { "type": "integer", "minimum": 1, "maximum": 100000, "default": 10000 },
                    "max_value_bytes": { "type": "string", "default": "64K" },
                    "allow_raw_device": { "type": "boolean", "default": false }
                },
                "required": ["source"],
                "additionalProperties": false
            }),
        ),
        tool(
            "relift_engines",
            "List optional external recovery engines (PhotoRec, tsk_recover, ddrescue) detected on PATH with package hints. Read-only; never executes them.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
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
        if let Some(default) = schema.get("default") {
            return default.clone();
        }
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
            "object" => {
                let mut object = serde_json::Map::new();
                let properties = schema["properties"].as_object().unwrap();
                for (key, property) in properties {
                    let required = schema["required"]
                        .as_array()
                        .is_some_and(|required| required.iter().any(|value| value == key));
                    if required || property.get("default").is_some() {
                        object.insert(key.clone(), valid_schema_value(property));
                    }
                }
                Value::Object(object)
            }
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
            "relift_dedup",
            "relift_photo_forensics",
            "relift_fuzzy",
            "relift_sqlite",
            "relift_salvage",
            "relift_entropy",
            "relift_repair",
            "relift_winartifacts",
            "relift_verify",
            "relift_fs_check",
            "relift_vss",
            "relift_partitions_scan",
            "relift_partitions_repair",
            "relift_report",
            "relift_preview",
            "relift_case",
            "relift_mapfile",
            "relift_health",
            "relift_mobile",
            "relift_evtx",
            "relift_yara",
            "relift_browser",
            "relift_email",
            "relift_docmeta",
            "relift_registry",
            "relift_engines",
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
    fn scan_custom_carvers_are_bounded_and_validated_before_dispatch() {
        let valid = json!({
            "source": "disk.img",
            "session": "session",
            "custom_carvers": [{
                "name": "example",
                "ext": "binx",
                "magic": "AABB",
                "max_size": 64,
                "length": { "strategy": "fixed", "size": 8 }
            }]
        });
        validate_tool_arguments("relift_scan", &valid).unwrap();
        let compiled = parse_custom_carvers(&valid).unwrap().unwrap();
        assert_eq!(compiled.len(), 1);
        assert_eq!(compiled[0].magic.as_slice(), &[0xAA, 0xBB]);

        let mut bad_endian = valid.clone();
        bad_endian["custom_carvers"][0]["length"] = json!({
            "strategy": "size_field",
            "offset": 4,
            "width": 32,
            "endian": "sideways",
            "mul": 1,
            "add": 0
        });
        let error = validate_tool_arguments("relift_scan", &bad_endian).unwrap_err();
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("endian"));

        let mut unknown_nested = valid.clone();
        unknown_nested["custom_carvers"][0]["magic_offsettypo"] = json!(4);
        let error = validate_tool_arguments("relift_scan", &unknown_nested).unwrap_err();
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("magic_offsettypo"));

        let mut too_many = valid;
        let example = too_many["custom_carvers"][0].clone();
        too_many["custom_carvers"] = Value::Array(vec![example; MCP_MAX_CUSTOM_CARVERS + 1]);
        let error = validate_tool_arguments("relift_scan", &too_many).unwrap_err();
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("at most 32"));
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
                        "object" => json!("not an object"),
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
            limitations.contains("BitLocker credential unlock is implemented"),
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
    fn new_tools_expose_pagination_only_on_read_only_operations() {
        let tools = tool_definitions();
        let find = |name: &str| {
            tools
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap_or_else(|| panic!("missing tool {name}"))
        };
        for name in [
            "relift_verify",
            "relift_fs_check",
            "relift_vss",
            "relift_mapfile",
            "relift_health",
            "relift_mobile",
            "relift_evtx",
            "relift_yara",
            "relift_browser",
            "relift_email",
            "relift_docmeta",
            "relift_registry",
            "relift_engines",
            "relift_dedup",
            "relift_photo_forensics",
        ] {
            let schema = &find(name)["inputSchema"]["properties"];
            assert!(schema.get("cursor").is_some(), "{name} missing cursor");
            assert!(
                schema.get("page_size").is_some(),
                "{name} missing page_size"
            );
        }
        for name in [
            "relift_partitions_scan",
            "relift_partitions_repair",
            "relift_report",
            "relift_preview",
            "relift_case",
        ] {
            let schema = &find(name)["inputSchema"]["properties"];
            assert!(
                schema.get("cursor").is_none(),
                "{name} must not accept cursor"
            );
            assert!(
                schema.get("page_size").is_none(),
                "{name} must not accept page_size"
            );
        }
    }

    #[test]
    fn new_write_tools_require_confirmation_and_gate_raw_devices() {
        let base = unique_mcp_temp_path("gates");
        std::fs::create_dir_all(&base).unwrap();

        let out_dir = base.join("repair-bundle");
        let repair = tool_call_response(
            "relift_partitions_repair",
            json!({ "source": base.join("missing.img"), "out_dir": out_dir }),
        );
        assert_eq!(repair["result"]["isError"], true);
        assert!(repair["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("confirm=true"));
        assert!(!out_dir.exists());

        let report = tool_call_response(
            "relift_report",
            json!({ "session": base.join("missing-session"), "dest": base.join("report.json") }),
        );
        assert_eq!(report["result"]["isError"], true);
        let report_text = report["result"]["content"][0]["text"].as_str().unwrap();
        assert!(report_text.contains("confirm=true"), "{report_text}");
        assert!(!base.join("report.json").exists());

        for (action, extra) in [
            ("init", json!({})),
            ("note", json!({ "text": "note" })),
            ("tag", json!({ "tag": "photos" })),
            (
                "review",
                json!({ "candidate_id": 1, "decision": "approved", "rationale": "matches" }),
            ),
            ("export", json!({ "out": base.join("case.json") })),
        ] {
            let mut arguments =
                json!({ "session": base.join("missing-session"), "action": action });
            for (key, value) in extra.as_object().unwrap() {
                arguments[key] = value.clone();
            }
            let response = tool_call_response("relift_case", arguments);
            assert_eq!(response["result"]["isError"], true, "{action}: {response}");
            let text = response["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("confirm=true"), "{action}: {text}");
        }
        assert!(!base.join("case.json").exists());
        let show = tool_call_response(
            "relift_case",
            json!({ "session": base.join("missing-session"), "action": "show" }),
        );
        let show_text = show["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            !show_text.contains("confirm=true"),
            "read-only show must not ask for confirmation: {show_text}"
        );

        let deep_without_session = tool_call_response(
            "relift_partitions_scan",
            json!({ "source": base.join("missing.img"), "deep": true }),
        );
        assert!(deep_without_session["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("deep requires session"));
        let carve_without_deep = tool_call_response(
            "relift_partitions_scan",
            json!({ "source": base.join("missing.img"), "session": base.join("sess"), "carve": true }),
        );
        assert!(carve_without_deep["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("carve requires deep"));
        assert!(!base.join("sess").exists());

        #[cfg(windows)]
        let raw_path = r"\\.\PhysicalDriveDefinitelyNotPresent";
        #[cfg(not(windows))]
        let raw_path = "/dev/relift-definitely-not-present";
        for (tool, mut arguments) in [
            ("relift_fs_check", json!({ "source": raw_path })),
            ("relift_partitions_scan", json!({ "source": raw_path })),
            ("relift_partitions_repair", json!({ "source": raw_path })),
            ("relift_health", json!({ "source": raw_path })),
            ("relift_evtx", json!({ "source": raw_path })),
            ("relift_yara", json!({ "source": raw_path })),
            ("relift_browser", json!({ "source": raw_path })),
            ("relift_email", json!({ "source": raw_path })),
            ("relift_docmeta", json!({ "source": raw_path })),
            ("relift_registry", json!({ "source": raw_path })),
            ("relift_photo_forensics", json!({ "source": raw_path })),
        ] {
            if let Some(object) = arguments.as_object_mut() {
                object.insert("allow_raw_device".into(), json!(false));
            }
            let response = tool_call_response(tool, arguments);
            assert_eq!(response["result"]["isError"], true, "{tool}: {response}");
            let text = response["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("allow_raw_device=true"), "{tool}: {text}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn new_read_only_tools_work_on_bounded_inputs() {
        let base = unique_mcp_temp_path("readonly");
        std::fs::create_dir_all(&base).unwrap();

        let text_path = base.join("note.txt");
        std::fs::write(&text_path, b"hello preview\n").unwrap();
        let preview = tool_call_response(
            "relift_preview",
            json!({ "path": text_path, "max_bytes": "1K" }),
        );
        assert_eq!(preview["result"]["isError"], false, "{preview}");
        assert!(preview["result"]["structuredContent"]
            .to_string()
            .contains("hello preview"));
        let preview_too_big = tool_call_response(
            "relift_preview",
            json!({ "path": text_path, "max_bytes": "64K" }),
        );
        assert_eq!(preview_too_big["result"]["isError"], true);
        assert!(preview_too_big["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("max_bytes"));

        let map_path = base.join("rescue.map");
        std::fs::write(
            &map_path,
            "0x00000000 0x00001000 +\n0x00001000 0x00001000 ?\n",
        )
        .unwrap();
        let map = tool_call_response(
            "relift_mapfile",
            json!({ "path": map_path, "validate": true, "size": "8192" }),
        );
        assert_eq!(map["result"]["isError"], false, "{map}");
        let structured = &map["result"]["structuredContent"];
        assert_eq!(structured["total_size"], 8192);
        assert_eq!(structured["run_count"], 2);
        assert_eq!(structured["good_bytes"], 4096);
        assert_eq!(structured["unknown_bytes"], 4096);
        let bad_size = tool_call_response(
            "relift_mapfile",
            json!({ "path": map_path, "validate": true, "size": "4096" }),
        );
        assert_eq!(bad_size["result"]["isError"], true);

        let zero_path = base.join("zero.img");
        std::fs::write(&zero_path, vec![0u8; 4096]).unwrap();
        let fs_check = tool_call_response("relift_fs_check", json!({ "source": zero_path }));
        assert_eq!(fs_check["result"]["isError"], false, "{fs_check}");
        let report = &fs_check["result"]["structuredContent"];
        assert_eq!(report["kind"], "unknown");
        assert_eq!(report["any_intact"], false);
        assert!(report["verdict"].as_str().unwrap().contains("damaged"));
        assert_eq!(report["copies"].as_array().unwrap().len(), 1);
        let fs_check_bad_args = tool_call_response(
            "relift_fs_check",
            json!({ "source": zero_path, "offset": "0" }),
        );
        assert!(fs_check_bad_args["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("together"));

        let engines = tool_call_response("relift_engines", json!({}));
        assert_eq!(engines["result"]["isError"], false);
        assert_eq!(
            engines["result"]["structuredContent"]["engines"]
                .as_array()
                .unwrap()
                .len(),
            3
        );

        let raw_key = base.join("key.bin");
        std::fs::write(&raw_key, b"prefix -----BEGIN OPENSSH PRIVATE KEY-----\nabc").unwrap();
        let yara = tool_call_response(
            "relift_yara",
            json!({ "source": raw_key, "max_matches": 25 }),
        );
        assert_eq!(yara["result"]["isError"], false, "{yara}");
        assert!(
            yara["result"]["structuredContent"]["match_count"]
                .as_u64()
                .unwrap()
                >= 1
        );
        assert!(yara["result"]["structuredContent"]["matches"]
            .to_string()
            .contains("ssh_key"));

        let mut sqlite = vec![0u8; 4096];
        sqlite[..16].copy_from_slice(b"SQLite format 3\0");
        let url = b"https://example.test/secret";
        sqlite[100..100 + url.len()].copy_from_slice(url);
        let browser_path = base.join("History");
        std::fs::write(&browser_path, sqlite).unwrap();
        let browser = tool_call_response(
            "relift_browser",
            json!({ "source": browser_path, "max_hits": 10 }),
        );
        assert_eq!(browser["result"]["isError"], false, "{browser}");
        let browser_content = &browser["result"]["structuredContent"];
        assert_eq!(browser_content["total"], 1);
        assert_eq!(
            browser_content["history"][0]["url"],
            "https://example.test/secret"
        );
        let browser_bad_mode = tool_call_response(
            "relift_browser",
            json!({ "source": browser_path, "mode": "nope" }),
        );
        assert_eq!(browser_bad_mode["result"]["isError"], true);

        let eml_path = base.join("mail.eml");
        std::fs::write(
            &eml_path,
            b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hello\r\nDate: Mon, 01 Jan 2024 00:00:00 +0000\r\nMessage-ID: <abc@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nbody hi\r\n",
        )
        .unwrap();
        let email = tool_call_response("relift_email", json!({ "source": eml_path }));
        assert_eq!(email["result"]["isError"], false, "{email}");
        let email_content = &email["result"]["structuredContent"];
        assert_eq!(email_content["total"], 1);
        assert_eq!(email_content["messages"][0]["subject"], "Hello");
        assert_eq!(email_content["messages"][0]["from"], "alice@example.com");
        let email_bad_type = tool_call_response(
            "relift_email",
            json!({ "source": eml_path, "max_messages": "not-a-number" }),
        );
        assert_eq!(email_bad_type["error"]["code"], -32602, "{email_bad_type}");

        let doc = tool_call_response("relift_docmeta", json!({ "source": text_path }));
        assert_eq!(doc["result"]["isError"], false, "{doc}");
        let doc_content = &doc["result"]["structuredContent"];
        assert_eq!(doc_content["format"], "unknown");
        assert_eq!(doc_content["found"], false);
        let doc_too_big = tool_call_response(
            "relift_docmeta",
            json!({ "source": text_path, "length": "128M" }),
        );
        assert_eq!(doc_too_big["result"]["isError"], true);

        let regf_path = base.join("SYSTEM");
        std::fs::write(&regf_path, minimal_regf_hive()).unwrap();
        let registry = tool_call_response("relift_registry", json!({ "source": regf_path }));
        assert_eq!(registry["result"]["isError"], false, "{registry}");
        let registry_content = &registry["result"]["structuredContent"];
        assert_eq!(registry_content["hive_name"], "TEST");
        assert_eq!(registry_content["checksum_valid"], true);
        assert_eq!(registry_content["key_count"], 1);
        assert_eq!(registry_content["keys"][0]["path"], "TEST");
        assert_eq!(registry_content["keys"][0]["flags"], 0x20);
        let registry_too_big = tool_call_response(
            "relift_registry",
            json!({ "source": regf_path, "length": "128M" }),
        );
        assert_eq!(registry_too_big["result"]["isError"], true);

        let tiff_path = base.join("photo.tif");
        std::fs::write(&tiff_path, gps_tiff_fixture()).unwrap();
        let exif_metadata = tool_call_response(
            "relift_exif",
            json!({ "source": tiff_path, "format": "metadata" }),
        );
        assert_eq!(exif_metadata["result"]["isError"], false, "{exif_metadata}");
        assert_eq!(exif_metadata["result"]["structuredContent"]["found"], true);
        let exif_gpx = tool_call_response(
            "relift_exif",
            json!({ "source": tiff_path, "format": "gpx" }),
        );
        assert_eq!(exif_gpx["result"]["isError"], false, "{exif_gpx}");
        let gpx = exif_gpx["result"]["structuredContent"]["document"]
            .as_str()
            .unwrap();
        assert!(gpx.contains("<gpx version=\"1.1\""), "{gpx}");
        assert!(gpx.contains("lat=\"51.507222\" lon=\"-0.127500\""), "{gpx}");
        let exif_geojson = tool_call_response(
            "relift_exif",
            json!({ "source": tiff_path, "format": "geojson" }),
        );
        assert_eq!(exif_geojson["result"]["isError"], false, "{exif_geojson}");
        let geojson_text = exif_geojson["result"]["structuredContent"]["document"]
            .as_str()
            .unwrap();
        let feature: Value = serde_json::from_str(geojson_text).unwrap();
        assert_eq!(feature["geometry"]["type"], "Point");
        let exif_bad_format = tool_call_response(
            "relift_exif",
            json!({ "source": tiff_path, "format": "not-a-format" }),
        );
        assert_eq!(exif_bad_format["result"]["isError"], true);

        let timeline_dir = base.join("timeline-session");
        create_mcp_test_session(&base, &timeline_dir);
        let timeline_json =
            tool_call_response("relift_timeline", json!({ "session": timeline_dir }));
        assert_eq!(timeline_json["result"]["isError"], false, "{timeline_json}");
        assert_eq!(
            timeline_json["result"]["structuredContent"]["format"],
            "json"
        );
        assert!(timeline_json["result"]["structuredContent"]["rows"].is_array());
        for format in ["csv", "jsonl", "bodyfile", "mactime"] {
            let rendered = tool_call_response(
                "relift_timeline",
                json!({ "session": timeline_dir, "format": format }),
            );
            assert_eq!(rendered["result"]["isError"], false, "{format}: {rendered}");
            assert_eq!(rendered["result"]["structuredContent"]["format"], format);
            assert!(rendered["result"]["structuredContent"]["rendered"].is_string());
        }
        let timeline_bad = tool_call_response(
            "relift_timeline",
            json!({ "session": timeline_dir, "format": "not-a-format" }),
        );
        assert_eq!(timeline_bad["result"]["isError"], true);

        let evtx = tool_call_response("relift_evtx", json!({ "source": zero_path }));
        assert_eq!(evtx["result"]["isError"], false, "{evtx}");
        assert_eq!(evtx["result"]["structuredContent"]["total"], 0);

        let mut mbr = vec![0u8; 4096];
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        let mbr_path = base.join("mbr.img");
        std::fs::write(&mbr_path, mbr).unwrap();
        let repair = tool_call_response("relift_partitions_repair", json!({ "source": mbr_path }));
        assert_eq!(repair["result"]["isError"], false, "{repair}");
        assert_eq!(repair["result"]["structuredContent"]["read_only"], true);
        let blocked = tool_call_response(
            "relift_partitions_repair",
            json!({ "source": mbr_path, "out_dir": base.join("bundle"), "confirm": true }),
        );
        assert_eq!(blocked["result"]["isError"], true, "{blocked}");
        assert!(blocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("destination"));
        assert!(!base.join("bundle").exists());
        let scan = tool_call_response("relift_partitions_scan", json!({ "source": mbr_path }));
        assert_eq!(scan["result"]["isError"], false, "{scan}");
        assert!(scan["result"]["structuredContent"]["volumes"].is_array());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn verify_and_case_journal_tools_work_with_confirmated_writes() {
        let base = unique_mcp_temp_path("session");
        let session_dir = base.join("session");
        let dest_dir = base.join("recovered");
        std::fs::create_dir_all(&session_dir).unwrap();
        std::fs::create_dir_all(&dest_dir).unwrap();
        create_mcp_test_session(&base, &session_dir);
        let recovered = dest_dir.join("note.txt");
        std::fs::write(&recovered, b"hello").unwrap();
        let hash = relift_core::hash::hash_file(&recovered).unwrap();
        std::fs::write(
            session_dir.join(relift_core::session::RECOVERED_FILE),
            format!(
                "{}\n",
                json!({
                    "status": "recovered",
                    "output_path": "note.txt",
                    "sha256": hash,
                    "expected_size": 5,
                })
            ),
        )
        .unwrap();
        let verify = tool_call_response(
            "relift_verify",
            json!({ "session": session_dir, "all_zero_check": true }),
        );
        assert_eq!(verify["result"]["isError"], false, "{verify}");
        let content = &verify["result"]["structuredContent"];
        assert_eq!(content["checked"], 1);
        assert_eq!(content["ok"], 1);
        assert_eq!(content["failed"], 0);
        assert_eq!(content["all_verified"], true);
        assert_eq!(content["all_zero_count"], 0);

        std::fs::write(&recovered, b"\0\0\0\0").unwrap();
        let zero_hash = relift_core::hash::sha256_of_zeroes(4);
        std::fs::write(
            session_dir.join(relift_core::session::RECOVERED_FILE),
            format!(
                "{}\n",
                json!({
                    "status": "recovered",
                    "output_path": "note.txt",
                    "sha256": zero_hash,
                    "expected_size": 4,
                })
            ),
        )
        .unwrap();
        let zero_verify = tool_call_response(
            "relift_verify",
            json!({ "session": session_dir, "all_zero_check": true }),
        );
        assert_eq!(zero_verify["result"]["isError"], false, "{zero_verify}");
        assert_eq!(
            zero_verify["result"]["structuredContent"]["all_zero_count"],
            1
        );

        let init = tool_call_response(
            "relift_case",
            json!({ "session": session_dir, "action": "init", "actor": "Examiner", "confirm": true }),
        );
        assert_eq!(init["result"]["isError"], false, "{init}");
        assert_eq!(init["result"]["structuredContent"]["event_count"], 1);
        let note = tool_call_response(
            "relift_case",
            json!({ "session": session_dir, "action": "note", "text": "Preserved source", "confirm": true }),
        );
        assert_eq!(note["result"]["isError"], false, "{note}");
        let tag = tool_call_response(
            "relift_case",
            json!({ "session": session_dir, "action": "tag", "tag": "photos", "confirm": true }),
        );
        assert_eq!(tag["result"]["isError"], false, "{tag}");
        let show = tool_call_response(
            "relift_case",
            json!({ "session": session_dir, "action": "show", "limit": 10 }),
        );
        assert_eq!(show["result"]["isError"], false, "{show}");
        let journal = &show["result"]["structuredContent"];
        assert_eq!(journal["event_count"], 3);
        assert_eq!(journal["notes"], 1);
        assert_eq!(journal["tags"][0], "photos");
        let verify_journal = tool_call_response(
            "relift_case",
            json!({ "session": session_dir, "action": "verify" }),
        );
        assert_eq!(verify_journal["result"]["isError"], false);
        assert_eq!(verify_journal["result"]["structuredContent"]["valid"], true);

        let export_path = base.join("case-export.json");
        let export = tool_call_response(
            "relift_case",
            json!({ "session": session_dir, "action": "export", "out": export_path, "confirm": true }),
        );
        assert_eq!(export["result"]["isError"], false, "{export}");
        assert_eq!(export["result"]["structuredContent"]["event_count"], 3);
        let exported = std::fs::read_to_string(&export_path).unwrap();
        assert!(exported.contains("Preserved source"));
        assert!(exported.contains("photos"));

        // A recorded raw-device source must be explicitly re-authorized before
        // exporting the journal, even with confirm=true.
        let header_path = session_dir.join(relift_core::session::SESSION_FILE);
        let mut header: Value =
            serde_json::from_slice(&std::fs::read(&header_path).unwrap()).unwrap();
        #[cfg(windows)]
        let raw_path = r"\\.\PhysicalDriveMCPExportTest";
        #[cfg(not(windows))]
        let raw_path = "/dev/relift-mcp-export-test";
        header["source"]["kind"] = json!("raw_device");
        header["source"]["path"] = json!(raw_path);
        std::fs::write(&header_path, serde_json::to_vec_pretty(&header).unwrap()).unwrap();
        let raw_export = base.join("raw-case-export.json");
        let raw_response = tool_call_response(
            "relift_case",
            json!({ "session": session_dir, "action": "export", "out": raw_export, "confirm": true }),
        );
        assert_eq!(raw_response["result"]["isError"], true, "{raw_response}");
        assert!(raw_response["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("allow_raw_device=true"));
        assert!(!raw_export.exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    fn minimal_regf_hive() -> Vec<u8> {
        let mut hive = vec![0u8; 8192];
        {
            let h = &mut hive[..4096];
            h[0..4].copy_from_slice(b"regf");
            h[4..8].copy_from_slice(&1u32.to_le_bytes());
            h[8..12].copy_from_slice(&1u32.to_le_bytes());
            h[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
            h[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
            h[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
            h[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes());
            h[0x28..0x2C].copy_from_slice(&4096u32.to_le_bytes());
            h[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
            for (index, unit) in "TEST".encode_utf16().enumerate() {
                let at = 0x30 + index * 2;
                h[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            }
            let mut checksum = 0u32;
            for chunk in h[..0x1FC].chunks_exact(4) {
                checksum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
            let checksum = match checksum {
                0 => 1,
                0xFFFF_FFFF => 0xFFFF_FFFE,
                other => other,
            };
            h[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());
        }
        {
            let bin = &mut hive[4096..];
            bin[0..4].copy_from_slice(b"hbin");
            bin[8..12].copy_from_slice(&4096u32.to_le_bytes());
            let cell = &mut bin[0x20..];
            cell[0..4].copy_from_slice(&(-0x80i32).to_le_bytes());
            let body = &mut cell[4..];
            body[0..2].copy_from_slice(b"nk");
            body[0x02..0x04].copy_from_slice(&0x0020u16.to_le_bytes());
            body[0x10..0x14].copy_from_slice(&u32::MAX.to_le_bytes());
            body[0x1C..0x20].copy_from_slice(&u32::MAX.to_le_bytes());
            body[0x28..0x2C].copy_from_slice(&u32::MAX.to_le_bytes());
            body[0x30..0x34].copy_from_slice(&u32::MAX.to_le_bytes());
            body[0x48..0x4A].copy_from_slice(&4u16.to_le_bytes());
            body[0x4C..0x50].copy_from_slice(b"TEST");
        }
        hive
    }

    fn gps_tiff_fixture() -> Vec<u8> {
        fn entry(out: &mut Vec<u8>, tag: u16, kind: u16, count: u32, value: [u8; 4]) {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&value);
        }
        fn triplet(out: &mut Vec<u8>, degrees: u32, minutes: u32, seconds: u32) {
            for numerator in [degrees, minutes, seconds] {
                out.extend_from_slice(&numerator.to_le_bytes());
                out.extend_from_slice(&1u32.to_le_bytes());
            }
        }
        let mut data = Vec::new();
        data.extend_from_slice(b"II*\0");
        data.extend_from_slice(&8u32.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        let gps_ifd_at = 26u32;
        entry(&mut data, 0x8825, 4, 1, gps_ifd_at.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&4u16.to_le_bytes());
        entry(&mut data, 0x0001, 2, 2, *b"N\0\0\0");
        entry(&mut data, 0x0002, 5, 3, 80u32.to_le_bytes());
        entry(&mut data, 0x0003, 2, 2, *b"W\0\0\0");
        entry(&mut data, 0x0004, 5, 3, 104u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        triplet(&mut data, 51, 30, 26);
        triplet(&mut data, 0, 7, 39);
        data
    }

    fn unique_mcp_temp_path(tag: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "relift-mcp-test-{}-{tag}-{nanos}-{sequence}",
            std::process::id()
        ))
    }

    fn create_mcp_test_session(base: &Path, session_dir: &Path) {
        let source_path = base.join("fixture.img");
        let identity = relift_core::source::SourceIdentity {
            kind: SourceKind::Image,
            path: source_path.display().to_string(),
            device_id: None,
            storage_id: Some("synthetic-other-volume".into()),
            backing_storage_ids: Vec::new(),
            size: 4096,
            fingerprint: "a".repeat(64),
        };
        let dest_dir = base.join("recovered");
        let mut session = Session::create(session_dir, identity, Default::default())
            .expect("create test session");
        session.header_mut().destination = Some(dest_dir.display().to_string());
        session
            .finish(SessionStatus::Complete)
            .expect("finish test session");
    }

    #[test]
    fn photo_forensics_and_dedup_tools_work_read_only() {
        let base = unique_mcp_temp_path("newtools");
        std::fs::create_dir_all(&base).unwrap();
        let image = image::RgbImage::from_fn(16, 16, |x, y| {
            image::Rgb([(x * 12) as u8, (y * 12) as u8, 40])
        });
        let mut jpeg = Vec::new();
        let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 85);
        encoder
            .encode_image(&image::DynamicImage::ImageRgb8(image))
            .unwrap();
        let photo_path = base.join("photo.jpg");
        std::fs::write(&photo_path, &jpeg).unwrap();

        let response =
            tool_call_response("relift_photo_forensics", json!({ "source": photo_path }));
        assert_eq!(response["result"]["isError"], false, "{response}");
        let structured = &response["result"]["structuredContent"];
        assert_eq!(structured["format"], "jpeg");
        assert_eq!(structured["width"], 16);
        assert!(structured["lsb"]["p_value"].as_f64().is_some());

        std::fs::write(base.join("one.txt"), b"same bytes").unwrap();
        std::fs::write(base.join("two.txt"), b"same bytes").unwrap();
        let response = tool_call_response("relift_dedup", json!({ "paths": [base] }));
        assert_eq!(response["result"]["isError"], false, "{response}");
        let structured = &response["result"]["structuredContent"];
        assert_eq!(structured["duplicate_files"], 1);
        assert_eq!(structured["duplicate_groups"].as_array().unwrap().len(), 1);

        // relift_find requires either known_file or formats.
        let response = tool_call_response("relift_find", json!({ "source": photo_path }));
        assert_eq!(response["result"]["isError"], true);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mobile_tool_scans_android_trash_read_only() {
        let base = unique_mcp_temp_path("mobile");
        let root = base.join("sdcard");
        std::fs::create_dir_all(root.join("DCIM").join("Camera")).unwrap();
        std::fs::write(
            root.join("DCIM")
                .join("Camera")
                .join(".trashed-1700000000000-IMG_0002.JPG"),
            b"trashed bytes",
        )
        .unwrap();

        let response = tool_call_response("relift_mobile", json!({ "dir": root }));
        assert_eq!(response["result"]["isError"], false, "{response}");
        let structured = &response["result"]["structuredContent"];
        assert_eq!(structured["summary"]["candidate_count"], 1);
        assert_eq!(structured["summary"]["android_trashed_files"], 1);
        assert_eq!(
            structured["candidates"][0]["original_path"],
            "DCIM/Camera/IMG_0002.JPG"
        );
        assert_eq!(structured["candidates"][0]["platform"], "android");
        assert_eq!(structured["candidates"][0]["deleted"], true);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn malformed_json_is_a_parse_error() {
        let response = handle_line("{not json").unwrap();
        assert_eq!(response["error"]["code"], -32700);
    }
}
