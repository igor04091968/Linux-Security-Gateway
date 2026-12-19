//! Non-privileged local IPC prototype; no system configuration operations.

use std::{
    env,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use lsg_ipc::{
    AgentCommand, AgentRequest, AgentResponse, AgentResult, MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
use tokio::{
    io::AsyncWriteExt,
    net::{UnixListener, UnixStream},
    time::{Duration, timeout},
};

async fn serve(path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("lsg-agent не должен запускаться от root".into());
    }
    let parent = path
        .parent()
        .ok_or("путь IPC socket должен иметь родительский каталог")?;
    std::fs::create_dir_all(parent)?;
    let parent_meta = std::fs::metadata(parent)?;
    if parent_meta.uid() != unsafe { libc::geteuid() } || parent_meta.mode() & 0o077 != 0 {
        return Err(format!(
            "каталог IPC должен принадлежать пользователю агента и иметь права не шире 0700 (uid={}, mode={:o})",
            parent_meta.uid(), parent_meta.mode() & 0o777,
        ).into());
    }
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err("IPC socket path уже существует; автоматическое удаление запрещено".into());
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let socket_uid = std::fs::metadata(&path)?.uid();
    tracing::info!(socket = %path.display(), socket_uid, "непривилегированный IPC agent слушает локальный socket");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                tokio::spawn(async move { let _ = handle(stream, socket_uid).await; });
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    drop(listener);
    std::fs::remove_file(path)?;
    Ok(())
}

async fn handle(
    mut stream: UnixStream,
    socket_uid: u32,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let peer = stream.peer_cred()?;
    if !authorized_peer(peer.uid(), socket_uid, unsafe { libc::geteuid() }) {
        return Ok(());
    }
    let result = timeout(Duration::from_secs(2), async {
        let frame = lsg_ipc::read_frame(&mut stream).await?;
        let request = lsg_ipc::decode_request(&frame)?;
        let response = response(request);
        let encoded = serde_json::to_vec(&response)?;
        if encoded.len() > MAX_FRAME_BYTES {
            return Err::<(), Box<dyn std::error::Error + Send + Sync>>(
                "response exceeds IPC frame limit".into(),
            );
        }
        lsg_ipc::write_frame(&mut stream, &encoded).await?;
        stream.shutdown().await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await;
    match result {
        Ok(result) => result,
        Err(_) => Err("IPC request timed out".into()),
    }
}

fn authorized_peer(peer_uid: u32, socket_uid: u32, agent_uid: u32) -> bool {
    peer_uid == socket_uid && peer_uid == agent_uid
}

fn response(request: AgentRequest) -> AgentResponse {
    let version = env!("CARGO_PKG_VERSION").to_owned();
    let result = if request.protocol_version != PROTOCOL_VERSION {
        AgentResult::Error {
            code: "protocol_version_mismatch".into(),
        }
    } else {
        match request.command {
            AgentCommand::Ping => ok(version, "ping"),
            AgentCommand::Version => ok(version, "version"),
            AgentCommand::Capabilities => AgentResult::Ok {
                component: "lsg-agent".into(),
                version,
                capabilities: vec![
                    "ping".into(),
                    "version".into(),
                    "capabilities".into(),
                    "self_test".into(),
                ],
                self_test: "not_requested".into(),
            },
            AgentCommand::SelfTest => AgentResult::Ok {
                component: "lsg-agent".into(),
                version,
                capabilities: vec![
                    "ping".into(),
                    "version".into(),
                    "capabilities".into(),
                    "self_test".into(),
                ],
                self_test: "passed_no_privileged_operations_registered".into(),
            },
        }
    };
    AgentResponse {
        protocol_version: PROTOCOL_VERSION,
        request_id: request.request_id,
        result,
    }
}

fn ok(version: String, self_test: &str) -> AgentResult {
    AgentResult::Ok {
        component: "lsg-agent".into(),
        version,
        capabilities: vec![],
        self_test: self_test.into(),
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let first = args.next();
    match (first.as_deref(), args.next()) {
        (Some("--version"), None) => println!("lsg-agent {}", env!("CARGO_PKG_VERSION")),
        (Some("--self-test"), None) => {
            println!("agent_state=ipc_prototype_only");
            println!("netlink_access=false");
            println!("privileged_operations=false");
        }
        (Some("--listen"), Some(path)) if args.next().is_none() => {
            tracing_subscriber::fmt().json().init();
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("lsg-agent: runtime creation failed: {error}");
                    std::process::exit(1);
                }
            };
            if let Err(error) = runtime.block_on(serve(Path::new(&path).to_path_buf())) {
                eprintln!("lsg-agent: {error}");
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!(
                "Использование: lsg-agent --version | --self-test | --listen <private-socket-path>"
            );
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lsg_ipc::{decode_request, request};

    #[test]
    fn protocol_exposes_only_allowlisted_operations() {
        let known = ["ping", "version", "capabilities", "self_test"];
        assert_eq!(known.len(), 4);
        assert!(
            decode_request(br#"{"protocol_version":1,"request_id":"x","command":"shell"}"#)
                .is_err()
        );
        let response = response(request(AgentCommand::SelfTest));
        assert!(matches!(response.result, AgentResult::Ok { .. }));
    }

    #[test]
    fn peer_credentials_must_match_agent_and_socket_owner() {
        assert!(authorized_peer(1000, 1000, 1000));
        assert!(!authorized_peer(1001, 1000, 1000));
        assert!(!authorized_peer(1000, 1000, 1001));
    }
}
