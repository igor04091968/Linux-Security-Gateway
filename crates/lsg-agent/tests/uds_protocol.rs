use std::{
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    process::{Child, Command},
    time::Duration,
};

use lsg_ipc::{AgentCommand, AgentResult, IpcError};
use tokio::time::sleep;

struct AgentProcess(Child);

impl Drop for AgentProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn local_agent_uses_private_uds_and_only_typed_read_only_commands() {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "IPC integration test must run without root"
    );
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = directory.path().join("agent.sock");
    let mut process = AgentProcess(
        Command::new(env!("CARGO_BIN_EXE_lsg-agent"))
            .arg("--listen")
            .arg(&socket)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "agent exited before creating socket"
        );
        sleep(Duration::from_millis(20)).await;
    }
    assert!(socket.exists(), "agent did not create its UDS listener");
    let metadata = std::fs::symlink_metadata(&socket).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });

    for command in [
        AgentCommand::Ping,
        AgentCommand::Version,
        AgentCommand::Capabilities,
        AgentCommand::SelfTest,
    ] {
        let response = lsg_ipc::exchange_as(&socket, command, unsafe { libc::geteuid() })
            .await
            .unwrap();
        assert_eq!(response.protocol_version, lsg_ipc::PROTOCOL_VERSION);
        assert!(matches!(response.result, AgentResult::Ok { .. }));
    }
    assert!(matches!(
        lsg_ipc::exchange_as(
            &socket,
            AgentCommand::Ping,
            (unsafe { libc::geteuid() }).wrapping_add(1)
        )
        .await,
        Err(IpcError::UnauthorizedPeer)
    ));
}
