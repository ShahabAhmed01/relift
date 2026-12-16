//! Bounded execution of benchmark child processes.
//!
//! Standard `Command::output` has no deadline and can also wait indefinitely
//! when a child fills a pipe. This module drains both output pipes concurrently,
//! enforces a monotonic wall-clock deadline, and kills and reaps the direct
//! child when that deadline expires. Pipe draining is also bounded after child
//! exit so an inherited pipe held by a descendant cannot hang the benchmark.

use std::io::{self, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::ToolConfig;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const CAPTURE_POLL_INTERVAL: Duration = Duration::from_millis(1);
const CAPTURE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub(crate) struct BoundedOutput {
    /// Exit status observed while reaping the child. On timeout this is the
    /// status after `kill`, not a claim that the tool exited normally.
    pub status: ExitStatus,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// A kill error is retained separately because `wait` still reaps the
    /// child and its status remains useful evidence.
    pub kill_error: Option<String>,
}

impl BoundedOutput {
    pub fn succeeded(&self) -> bool {
        !self.timed_out && self.kill_error.is_none() && self.status.success()
    }
}

/// Run a configured command for at most `config.timeout_seconds` per process.
/// A zero-second configuration is an immediate deadline, never an unbounded
/// execution request. Pipe draining has a separate short grace period after
/// the direct child exits or is killed.
pub(crate) fn run_bounded(config: &ToolConfig, mut command: Command) -> io::Result<BoundedOutput> {
    command.args(&config.args).envs(&config.env);
    run_bounded_with_timeout(command, Duration::from_secs(config.timeout_seconds))
}

fn run_bounded_with_timeout(mut command: Command, timeout: Duration) -> io::Result<BoundedOutput> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let started = Instant::now();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("child stdout pipe was not created"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("child stderr pipe was not created"))?;

    // Each reader owns its pipe and publishes bytes incrementally. Reading
    // concurrently is necessary for children that fill either OS pipe buffer;
    // incremental publication preserves partial evidence if a descendant keeps
    // its inherited pipe open after the direct child has been reaped.
    let stdout_capture = Capture::default();
    let stderr_capture = Capture::default();
    let stdout_reader = spawn_reader(stdout, &stdout_capture);
    let stderr_reader = spawn_reader(stderr, &stderr_capture);

    let supervision = supervise(&mut child, timeout, started);
    let (status, timed_out, kill_error) = match supervision {
        Ok(outcome) => outcome,
        Err(error) => {
            // Do not leave a process running or unreaped if polling itself
            // fails. The original supervision error is more useful to callers.
            let _ = child.kill();
            let _ = child.wait();
            let _ = collect_output(stdout_reader, stdout_capture, stderr_reader, stderr_capture);
            return Err(error);
        }
    };

    let (stdout, stderr) =
        collect_output(stdout_reader, stdout_capture, stderr_reader, stderr_capture);
    Ok(BoundedOutput {
        status,
        timed_out,
        stdout,
        stderr,
        kill_error,
    })
}

type Supervision = (ExitStatus, bool, Option<String>);

fn supervise(child: &mut Child, timeout: Duration, started: Instant) -> io::Result<Supervision> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((status, false, None));
        }

        let elapsed = started.elapsed();
        if elapsed >= timeout {
            // There is an unavoidable race with natural exit here. `wait` is
            // still required even if `kill` reports that the child just exited.
            let kill_error = child.kill().err().map(|error| error.to_string());
            let status = child.wait()?;
            return Ok((status, true, kill_error));
        }

        thread::sleep(POLL_INTERVAL.min(timeout.saturating_sub(elapsed)));
    }
}

#[derive(Debug, Default)]
struct CaptureState {
    bytes: Vec<u8>,
    error: Option<String>,
}

type Capture = Arc<Mutex<CaptureState>>;

fn spawn_reader<R>(mut pipe: R, capture: &Capture) -> thread::JoinHandle<()>
where
    R: Read + Send + 'static,
{
    let capture = Arc::clone(capture);
    thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => return,
                Ok(count) => lock_capture(&capture)
                    .bytes
                    .extend_from_slice(&chunk[..count]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    lock_capture(&capture).error = Some(error.to_string());
                    return;
                }
            }
        }
    })
}

fn lock_capture(capture: &Capture) -> std::sync::MutexGuard<'_, CaptureState> {
    capture
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn collect_output(
    stdout_reader: thread::JoinHandle<()>,
    stdout_capture: Capture,
    stderr_reader: thread::JoinHandle<()>,
    stderr_capture: Capture,
) -> (Vec<u8>, Vec<u8>) {
    let deadline = Instant::now() + CAPTURE_DRAIN_TIMEOUT;
    while (!stdout_reader.is_finished() || !stderr_reader.is_finished())
        && Instant::now() < deadline
    {
        thread::sleep(CAPTURE_POLL_INTERVAL);
    }

    let (stdout, stdout_warning) = finish_capture(stdout_reader, &stdout_capture, "stdout");
    let (mut stderr, stderr_warning) = finish_capture(stderr_reader, &stderr_capture, "stderr");
    for warning in [stdout_warning, stderr_warning].into_iter().flatten() {
        if !stderr.is_empty() && !stderr.ends_with(b"\n") {
            stderr.push(b'\n');
        }
        stderr.extend_from_slice(format!("[relift-benchmark] {warning}\n").as_bytes());
    }
    (stdout, stderr)
}

fn finish_capture(
    reader: thread::JoinHandle<()>,
    capture: &Capture,
    stream: &str,
) -> (Vec<u8>, Option<String>) {
    let mut warning = if reader.is_finished() {
        reader
            .join()
            .err()
            .map(|_| format!("{stream} reader panicked; captured output is partial"))
    } else {
        // Dropping a JoinHandle detaches rather than blocking. This path means
        // a descendant retained the pipe or a reader is otherwise stuck.
        drop(reader);
        Some(format!(
            "{stream} pipe did not reach EOF after the direct child exited; captured output is partial"
        ))
    };

    let mut state = lock_capture(capture);
    if let Some(error) = state.error.take() {
        let read_warning = format!("{stream} capture failed: {error}; captured output is partial");
        warning = Some(match warning {
            Some(warning) => format!("{warning}; {read_warning}"),
            None => read_warning,
        });
    }
    (std::mem::take(&mut state.bytes), warning)
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::io::Write;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::run_bounded_with_timeout;

    const HELPER_TEST: &str = "process::tests::external_process_helper";
    const HELPER_ENV: &str = "RELIFT_BENCHMARK_PROCESS_TEST_HELPER";

    fn helper_command(mode: &str) -> Command {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg(HELPER_TEST)
            .arg("--nocapture")
            .env(HELPER_ENV, mode);
        command
    }

    #[test]
    fn external_process_helper() {
        let Ok(mode) = env::var(HELPER_ENV) else {
            return;
        };
        println!("helper stdout: {mode}");
        eprintln!("helper stderr: {mode}");
        std::io::stdout().flush().unwrap();
        std::io::stderr().flush().unwrap();
        match mode.as_str() {
            "hang" => loop {
                // Parking avoids a slow test sleep; the parent kills this
                // process as soon as its short test deadline expires.
                std::thread::park();
            },
            "fail" => std::process::exit(7),
            "succeed" => {}
            other => panic!("unknown helper mode: {other}"),
        }
    }

    #[test]
    fn successful_child_output_is_captured() {
        let output =
            run_bounded_with_timeout(helper_command("succeed"), Duration::from_secs(10)).unwrap();
        assert!(output.succeeded());
        assert!(!output.timed_out);
        assert!(String::from_utf8_lossy(&output.stdout).contains("helper stdout: succeed"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("helper stderr: succeed"));
    }

    #[test]
    fn nonzero_child_is_an_explicit_failed_execution() {
        let output =
            run_bounded_with_timeout(helper_command("fail"), Duration::from_secs(10)).unwrap();
        assert!(!output.succeeded());
        assert!(!output.timed_out);
        assert_eq!(output.status.code(), Some(7));
        assert!(String::from_utf8_lossy(&output.stdout).contains("helper stdout: fail"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("helper stderr: fail"));
    }

    #[test]
    fn timeout_kills_and_reaps_child_and_retains_partial_output() {
        let started = Instant::now();
        // The helper is this test executable, so it must parse arguments, start
        // the exact test, print, and flush before it parks. Keep a generous
        // deadline: a 250 ms budget was observed to expire during a loaded
        // full-suite run before the helper could flush, which tests startup
        // latency rather than timeout handling.
        let output =
            run_bounded_with_timeout(helper_command("hang"), Duration::from_secs(3)).unwrap();

        assert!(output.timed_out);
        assert!(!output.succeeded());
        assert!(!output.status.success());
        assert!(started.elapsed() < Duration::from_secs(15));
        assert!(String::from_utf8_lossy(&output.stdout).contains("helper stdout: hang"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("helper stderr: hang"));
    }
}
