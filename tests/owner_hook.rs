//! Process coverage for the hook's host-safe exit behavior.
use serde_json::json;
use std::{process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

/// A bad payload, connection failure and bad hook arguments all preserve the turn.
#[tokio::test]
async fn owner_hook_failures_exit_zero() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let no_socket = directory.path().join("missing.sock");
    let receipt = json!({
        "hook_event_name":"PostToolUse",
        "tool_name":"mcp__agent-pool__pool_start",
        "session_id":"private-session-canary",
        "tool_response":{"pool_id":"00000000-0000-4000-8000-000000000001"}
    })
    .to_string();
    for (socket, payload) in [
        (Some(&no_socket), "private-input-canary".as_bytes()),
        (Some(&no_socket), receipt.as_bytes()),
        (None, b""),
    ] {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_agent-pool"));
        cli.args(["hook", "bind"]);
        if let Some(path) = socket {
            cli.args(["--server-uid", "1003", "--owner-socket"])
                .arg(path);
        }
        let mut child = cli
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("hook stdin")?;
        stdin.write_all(payload).await?;
        drop(stdin);
        let output =
            tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await??;
        assert!(output.status.success());
        assert!(output.stdout.is_empty());
        let note = std::str::from_utf8(&output.stderr)?;
        assert!(note.starts_with("agent-pool: "));
        assert!(!note.contains("canary"));
    }
    Ok(())
}

/// An input pipe whose writer stays open cannot hold the host turn indefinitely.
#[tokio::test]
async fn owner_hook_times_out_with_open_stdin() -> Result<(), Box<dyn std::error::Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_agent-pool"))
        .args([
            "hook",
            "bind",
            "--owner-socket",
            "/nonexistent/owner.sock",
            "--server-uid",
            "1003",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdin = child.stdin.take().ok_or("hook stdin")?;
    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await??;
    drop(stdin);
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"agent-pool: owner binding timed out\n");
    Ok(())
}

/// Runs one hook bind with explicit owner socket arguments and closed stdin.
async fn run_bind(
    socket: &std::path::Path,
    server_uid: u32,
    payload: &[u8],
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_agent-pool"))
        .args(["hook", "bind", "--server-uid"])
        .arg(server_uid.to_string())
        .arg("--owner-socket")
        .arg(socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("hook stdin")?;
    stdin.write_all(payload).await?;
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await??;
    Ok(output)
}

/// Unrelated PostToolUse and non-PostToolUse events do not bind; exact stdout stays empty.
#[tokio::test]
async fn owner_hook_nonmatching_events_emit_no_stdout() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    let directory = tempfile::tempdir()?;
    let uid = std::fs::metadata(directory.path())?.uid();
    let no_socket = directory.path().join("missing.sock");
    let pool = "00000000-0000-4000-8000-000000000001";
    for payload in [
        json!({
            "hook_event_name":"PostToolUse",
            "tool_name":"mcp__agent-pool__pool_get",
            "session_id":"synthetic-session",
            "tool_response":{"pool_id":pool}
        }),
        json!({
            "hook_event_name":"PreToolUse",
            "tool_name":"mcp__agent-pool__pool_start",
            "session_id":"synthetic-session",
            "tool_response":{"pool_id":pool}
        }),
    ] {
        let output = run_bind(&no_socket, uid, payload.to_string().as_bytes()).await?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"");
        assert_eq!(
            output.stderr,
            b"agent-pool: unusable pool_start hook receipt\n"
        );
    }
    Ok(())
}

/// Creates a disposable socket directory whose protected ancestors accept owner ingress.
#[cfg(target_os = "linux")]
fn protected_socket() -> Result<(tempfile::TempDir, std::path::PathBuf), Box<dyn std::error::Error>>
{
    use std::os::unix::fs::PermissionsExt;
    // Prefer the explicit test root and the per-user runtime directory over a
    // shared TMPDIR, whose ancestors may be group-writable or foreign-owned.
    let base = std::env::var_os("AGENT_RUN_TEST_SOCKET_TMP")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("XDG_RUNTIME_DIR")
                .map(std::path::PathBuf::from)
                .filter(|path| path.is_dir())
        })
        .unwrap_or_else(std::env::temp_dir);
    let directory = tempfile::Builder::new()
        .prefix("ap-hook-")
        .tempdir_in(base)?;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
    let socket = directory.path().join("owner.sock");
    Ok((directory, socket))
}

/// Reads one newline-delimited JSON frame from the hook client.
#[cfg(target_os = "linux")]
async fn read_hook_request(
    stream: &mut tokio::net::UnixStream,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use tokio::io::AsyncReadExt;
    let mut frame = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            return Err("hook request ended before newline".into());
        }
        frame.extend_from_slice(&buffer[..count]);
        if let Some(end) = frame.iter().position(|byte| *byte == b'\n') {
            if end + 1 != frame.len() {
                return Err("hook sent more than one frame".into());
            }
            return Ok(serde_json::from_slice(&frame[..end])?);
        }
    }
}

/// Answers one synthetic owner bind request with the supplied single reply frame.
#[cfg(target_os = "linux")]
async fn serve_bind_reply(
    listener: tokio::net::UnixListener,
    reply: &'static [u8],
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;
    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let request = read_hook_request(&mut stream).await?;
    stream.write_all(reply).await?;
    Ok(request)
}

/// A matched synthetic receipt binds through the owner socket with exact empty stdout and stderr.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn owner_hook_matched_binding_emits_no_stdout() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (directory, socket) = protected_socket()?;
    let uid = std::fs::metadata(directory.path())?.uid();
    let listener = tokio::net::UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let pool = "00000000-0000-4000-8000-000000000001";
    let receipt = json!({
        "hook_event_name":"PostToolUse",
        "tool_name":"mcp__agent-pool__pool_start",
        "session_id":"synthetic-session",
        "tool_response":{"pool_id":pool}
    })
    .to_string();
    let server = serve_bind_reply(
        listener,
        b"{\"content\":[{\"type\":\"text\",\"text\":\"Leader binding saved.\"}],\"isError\":false}\n",
    );
    let client = run_bind(&socket, uid, receipt.as_bytes());
    let (server_result, output_result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, client)
    })
    .await?;
    let request = server_result?;
    assert_eq!(
        request,
        json!({
            "tool":"pool_bind_owner_v1",
            "arguments":{
                "pool_id":pool,
                "harness":"codex",
                "session_id":"synthetic-session"
            }
        })
    );
    let output = output_result?;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"");
    assert_eq!(output.stderr, b"");
    Ok(())
}

/// A resident refusal stays diagnostic-only, echoes no reply text, and emits exact empty stdout.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn owner_hook_resident_refusal_emits_no_stdout() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (directory, socket) = protected_socket()?;
    let uid = std::fs::metadata(directory.path())?.uid();
    let listener = tokio::net::UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let pool = "00000000-0000-4000-8000-000000000001";
    let receipt = json!({
        "hook_event_name":"PostToolUse",
        "tool_name":"mcp__agent-pool__pool_start",
        "session_id":"synthetic-session",
        "tool_response":{"pool_id":pool}
    })
    .to_string();
    let server = serve_bind_reply(
        listener,
        b"{\"content\":[{\"type\":\"text\",\"text\":\"private-reply-canary\"}],\"isError\":true}\n",
    );
    let client = run_bind(&socket, uid, receipt.as_bytes());
    let (server_result, output_result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, client)
    })
    .await?;
    let request = server_result?;
    assert_eq!(request["tool"], "pool_bind_owner_v1");
    assert_eq!(request["arguments"]["pool_id"], pool);
    let output = output_result?;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"");
    assert_eq!(
        output.stderr,
        b"agent-pool: resident refused owner binding\n"
    );
    Ok(())
}
