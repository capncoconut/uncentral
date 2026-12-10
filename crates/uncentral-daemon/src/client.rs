//! Authenticated local IPC client for controlling a running headless Uncentral daemon.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
#[cfg(not(unix))]
use uncentral_ipc::default_daemon_endpoint_path;
#[cfg(unix)]
use uncentral_ipc::default_daemon_socket_path;
use uncentral_ipc::{DaemonRequest, DaemonResponse, read_frame, write_frame};
use uncentral_platform::AppPaths;

const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Sends a single [`DaemonRequest`] to the running local Uncentral daemon and awaits its reply.
pub async fn send_daemon_request(paths: &AppPaths, req: &DaemonRequest) -> Result<DaemonResponse> {
    send_daemon_request_with_timeout(paths, req, DEFAULT_IPC_TIMEOUT).await
}

/// Sends a single [`DaemonRequest`] with an explicit connect + round-trip timeout.
pub async fn send_daemon_request_with_timeout(
    paths: &AppPaths,
    req: &DaemonRequest,
    timeout: Duration,
) -> Result<DaemonResponse> {
    #[cfg(unix)]
    {
        let sock = default_daemon_socket_path(&paths.runtime_dir);
        let fut = async {
            let mut stream = tokio::net::UnixStream::connect(&sock)
                .await
                .with_context(|| {
                    format!(
                        "Uncentral daemon is not running (failed to connect to {})",
                        sock.display()
                    )
                })?;
            uncentral_ipc::unix_transport::verify_peer_same_uid(&stream)
                .context("refusing daemon IPC connection to mismatched UID")?;
            write_frame(&mut stream, req).await?;
            let resp: DaemonResponse = read_frame(&mut stream).await?;
            Ok::<DaemonResponse, anyhow::Error>(resp)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .context("timed out waiting for Uncentral daemon response")?
    }

    #[cfg(not(unix))]
    {
        let ep_path = default_daemon_endpoint_path(&paths.runtime_dir);
        let raw = std::fs::read_to_string(&ep_path).with_context(|| {
            format!(
                "Uncentral daemon is not running (missing endpoint {})",
                ep_path.display()
            )
        })?;
        let mut lines = raw.lines();
        let addr = lines
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("malformed daemon endpoint file"))?;
        let token = lines
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("missing daemon auth token"))?;
        let fut = async {
            let mut stream = tokio::net::TcpStream::connect(addr)
                .await
                .with_context(|| format!("connecting to daemon loopback {addr}"))?;
            write_frame(&mut stream, &serde_json::json!({ "token": token })).await?;
            write_frame(&mut stream, req).await?;
            let resp: DaemonResponse = read_frame(&mut stream).await?;
            Ok::<DaemonResponse, anyhow::Error>(resp)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .context("timed out waiting for Uncentral daemon response")?
    }
}

/// Checks whether a live Uncentral daemon is reachable, returning `(pid, uptime_secs)`.
pub async fn probe_daemon(paths: &AppPaths) -> Option<(u32, u64)> {
    match send_daemon_request_with_timeout(paths, &DaemonRequest::Ping, Duration::from_millis(800))
        .await
    {
        Ok(DaemonResponse::Pong { pid, uptime_secs }) => Some((pid, uptime_secs)),
        _ => None,
    }
}

/// Polls until the daemon control socket answers `Ping` or `timeout` elapses.
pub async fn wait_for_daemon_ready(paths: &AppPaths, timeout: Duration) -> Result<(u32, u64)> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(info) = probe_daemon(paths).await {
            return Ok(info);
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "timed out after {}s waiting for Uncentral daemon to become ready",
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

/// Polls until the daemon stops answering `Ping` or `timeout` elapses.
pub async fn wait_for_daemon_stopped(paths: &AppPaths, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if probe_daemon(paths).await.is_none() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
