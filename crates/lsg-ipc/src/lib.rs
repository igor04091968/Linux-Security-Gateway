//! Typed, bounded local IPC protocol. No raw Netlink or command payload exists.

use std::{
    io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

pub const PROTOCOL_VERSION: u16 = 7;
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
pub const IPC_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentCommand {
    Ping,
    Version,
    Capabilities,
    SelfTest,
    ListInterfaces,
    GetInterface { ifindex: u32 },
    ListInterfaceAddresses { ifindex: u32 },
    GetInterfaceStatistics { ifindex: u32 },
    GetRoutingSnapshot,
    GetFirewallSnapshot,
    GetConntrackSnapshot,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRequest {
    pub protocol_version: u16,
    pub request_id: String,
    pub command: AgentCommand,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentResponse {
    pub protocol_version: u16,
    pub request_id: String,
    pub result: AgentResult,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentResult {
    Ok {
        component: String,
        version: String,
        capabilities: Vec<String>,
        self_test: String,
    },
    Error {
        code: String,
    },
    Discovery {
        component: String,
        version: String,
        payload: Box<lsg_core::AgentNetworkResponse>,
    },
    Routing {
        component: String,
        version: String,
        payload: Box<lsg_core::AgentRoutingResponse>,
    },
    Firewall {
        component: String,
        version: String,
        payload: Box<lsg_core::AgentFirewallResponse>,
    },
    Conntrack {
        component: String,
        version: String,
        payload: Box<lsg_core::ConntrackSnapshot>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("IPC transport failed")]
    Io(#[from] io::Error),
    #[error("IPC operation timed out")]
    Timeout,
    #[error("IPC message exceeded the size limit")]
    Oversized,
    #[error("IPC message was malformed")]
    Malformed,
    #[error("IPC protocol version mismatch")]
    VersionMismatch,
    #[error("IPC response request id mismatch")]
    RequestMismatch,
    #[error("IPC peer credentials did not match the configured agent")]
    UnauthorizedPeer,
}

pub fn request(command: AgentCommand) -> AgentRequest {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    AgentRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: format!("lsg-ipc-{}", NEXT_ID.fetch_add(1, Ordering::Relaxed)),
        command,
    }
}

pub fn decode_request(bytes: &[u8]) -> Result<AgentRequest, IpcError> {
    let request: AgentRequest = serde_json::from_slice(bytes).map_err(|_| IpcError::Malformed)?;
    if request.protocol_version != PROTOCOL_VERSION {
        return Err(IpcError::VersionMismatch);
    }
    if request.request_id.is_empty() || request.request_id.len() > 80 {
        return Err(IpcError::Malformed);
    }
    if matches!(
        request.command,
        AgentCommand::GetInterface { ifindex: 0 }
            | AgentCommand::ListInterfaceAddresses { ifindex: 0 }
            | AgentCommand::GetInterfaceStatistics { ifindex: 0 }
    ) {
        return Err(IpcError::Malformed);
    }
    Ok(request)
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, IpcError> {
    let len = reader.read_u32().await? as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(IpcError::Oversized);
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), IpcError> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(IpcError::Oversized);
    }
    writer.write_u32(bytes.len() as u32).await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn exchange(path: &Path, command: AgentCommand) -> Result<AgentResponse, IpcError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() || metadata.mode() & 0o077 != 0 {
        return Err(IpcError::UnauthorizedPeer);
    }
    exchange_as(path, command, metadata.uid()).await
}

pub async fn exchange_as(
    path: &Path,
    command: AgentCommand,
    expected_uid: u32,
) -> Result<AgentResponse, IpcError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != expected_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err(IpcError::UnauthorizedPeer);
    }
    exchange_as_request(path, request(command), expected_uid).await
}

pub async fn exchange_as_request(
    path: &Path,
    request: AgentRequest,
    expected_uid: u32,
) -> Result<AgentResponse, IpcError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != expected_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err(IpcError::UnauthorizedPeer);
    }
    timeout(IPC_TIMEOUT, async {
        let mut stream = UnixStream::connect(path).await?;
        let peer = stream.peer_cred()?;
        if peer.uid() != expected_uid {
            return Err(IpcError::UnauthorizedPeer);
        }
        let bytes = serde_json::to_vec(&request).map_err(|_| IpcError::Malformed)?;
        write_frame(&mut stream, &bytes).await?;
        let response: AgentResponse = serde_json::from_slice(&read_frame(&mut stream).await?)
            .map_err(|_| IpcError::Malformed)?;
        if response.protocol_version != PROTOCOL_VERSION {
            return Err(IpcError::VersionMismatch);
        }
        if response.request_id != request.request_id {
            return Err(IpcError::RequestMismatch);
        }
        Ok(response)
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn unknown_commands_fields_and_versions_fail_closed() {
        assert!(matches!(
            decode_request(br#"{"protocol_version":2,"request_id":"x","command":"shell"}"#),
            Err(IpcError::Malformed)
        ));
        assert!(matches!(
            decode_request(br#"{"protocol_version":1,"request_id":"x","command":"ping"}"#),
            Err(IpcError::VersionMismatch)
        ));
        assert!(matches!(
            decode_request(br#"{"protocol_version":6,"request_id":"x","command":"ping"}"#),
            Err(IpcError::VersionMismatch)
        ));
        assert!(matches!(
            decode_request(
                br#"{"protocol_version":2,"request_id":"x","command":"ping","arguments":[]}"#
            ),
            Err(IpcError::Malformed)
        ));
    }

    #[tokio::test]
    async fn frames_are_length_bounded_and_round_trip() {
        let (mut left, mut right) = duplex(128);
        let send = tokio::spawn(async move {
            write_frame(&mut left, br#"{"protocol_version":1}"#)
                .await
                .unwrap();
        });
        let bytes = read_frame(&mut right).await.unwrap();
        send.await.unwrap();
        assert_eq!(bytes, br#"{"protocol_version":1}"#);
        assert!(matches!(
            write_frame(&mut right, &vec![0; MAX_FRAME_BYTES + 1]).await,
            Err(IpcError::Oversized)
        ));
        let (mut oversized_writer, mut oversized_reader) = duplex(4);
        oversized_writer
            .write_u32((MAX_FRAME_BYTES + 1) as u32)
            .await
            .unwrap();
        assert!(matches!(
            read_frame(&mut oversized_reader).await,
            Err(IpcError::Oversized)
        ));
    }
}
