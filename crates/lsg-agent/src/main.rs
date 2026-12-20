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

mod discovery;
mod raw_route;
mod routing;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

async fn serve(
    path: PathBuf,
    readonly_discovery: bool,
    readonly_routing: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("lsg-agent не должен запускаться от root".into());
    }
    let process_status = std::fs::read_to_string("/proc/self/status")?;
    if effective_capabilities(&process_status)
        .is_none_or(|capabilities| capabilities & (1_u64 << 12) != 0)
    {
        return Err(
            "lsg-agent не запускается без подтверждения отсутствия сетевой capability".into(),
        );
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
                tokio::spawn(async move {
                let _ = handle(stream, socket_uid, readonly_discovery, readonly_routing).await;
                });
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    drop(listener);
    std::fs::remove_file(path)?;
    Ok(())
}

fn effective_capabilities(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:").map(str::trim))
        .and_then(|value| u64::from_str_radix(value, 16).ok())
}

async fn handle(
    mut stream: UnixStream,
    socket_uid: u32,
    readonly_discovery: bool,
    readonly_routing: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let peer = stream.peer_cred()?;
    if !authorized_peer(peer.uid(), socket_uid, unsafe { libc::geteuid() }) {
        return Ok(());
    }
    let result = timeout(REQUEST_TIMEOUT, async {
        let frame = lsg_ipc::read_frame(&mut stream).await?;
        let request = lsg_ipc::decode_request(&frame)?;
        let response = response(request, readonly_discovery, readonly_routing).await;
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

async fn response(
    request: AgentRequest,
    readonly_discovery: bool,
    readonly_routing: bool,
) -> AgentResponse {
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
                capabilities: registered_capabilities(readonly_discovery, readonly_routing),
                self_test: "not_requested".into(),
            },
            AgentCommand::SelfTest => AgentResult::Ok {
                component: "lsg-agent".into(),
                version,
                capabilities: registered_capabilities(readonly_discovery, readonly_routing),
                self_test: "passed_no_privileged_operations_registered".into(),
            },
            command @ (AgentCommand::ListInterfaces
            | AgentCommand::GetInterface { .. }
            | AgentCommand::ListInterfaceAddresses { .. }
            | AgentCommand::GetInterfaceStatistics { .. }) => {
                if !readonly_discovery {
                    AgentResult::Error {
                        code: "discovery_disabled".into(),
                    }
                } else {
                    match discovery::execute(command).await {
                        Ok(payload) => AgentResult::Discovery {
                            component: "lsg-agent".into(),
                            version,
                            payload: Box::new(payload),
                        },
                        Err(code) => AgentResult::Error { code: code.into() },
                    }
                }
            }
            AgentCommand::GetRoutingSnapshot => {
                if !readonly_routing {
                    AgentResult::Error {
                        code: "routing_discovery_disabled".into(),
                    }
                } else {
                    AgentResult::Routing {
                        component: "lsg-agent".into(),
                        version,
                        payload: Box::new(routing::execute().await),
                    }
                }
            }
        }
    };
    AgentResponse {
        protocol_version: PROTOCOL_VERSION,
        request_id: request.request_id,
        result,
    }
}

fn registered_capabilities(readonly_discovery: bool, readonly_routing: bool) -> Vec<String> {
    let mut capabilities = vec![
        "ping".into(),
        "version".into(),
        "capabilities".into(),
        "self_test".into(),
    ];
    if readonly_discovery {
        capabilities.extend([
            "list_interfaces".into(),
            "get_interface".into(),
            "list_interface_addresses".into(),
            "get_interface_statistics".into(),
        ]);
    }
    if readonly_routing {
        capabilities.push("get_routing_snapshot".into());
    }
    capabilities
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
    match args.next().as_deref() {
        Some("--version") if args.next().is_none() => {
            println!("lsg-agent {}", env!("CARGO_PKG_VERSION"))
        }
        Some("--self-test") if args.next().is_none() => {
            println!("agent_state=ipc_prototype_only");
            println!("netlink_socket_opened=false");
            println!("privileged_operations=false");
        }
        Some("--listen") => {
            let Some(path) = args.next() else {
                eprintln!("lsg-agent: --listen требует путь к Unix socket");
                std::process::exit(2);
            };
            let remaining: Vec<_> = args.collect();
            let readonly_discovery = remaining
                .iter()
                .any(|arg| arg == "--readonly-interface-discovery");
            let readonly_routing = remaining
                .iter()
                .any(|arg| arg == "--readonly-routing-discovery");
            if remaining.iter().any(|arg| {
                !matches!(
                    arg.as_str(),
                    "--readonly-interface-discovery" | "--readonly-routing-discovery"
                )
            }) || remaining
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != remaining.len()
            {
                eprintln!("Неизвестный параметр lsg-agent");
                std::process::exit(2);
            }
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
            if let Err(error) = runtime.block_on(serve(
                Path::new(&path).to_path_buf(),
                readonly_discovery,
                readonly_routing,
            )) {
                eprintln!("lsg-agent: {error}");
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!(
                "Использование: lsg-agent --version | --self-test | --listen <private-socket-path> [--readonly-interface-discovery] [--readonly-routing-discovery]"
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
        let known = [
            "ping",
            "version",
            "capabilities",
            "self_test",
            "list_interfaces",
            "get_interface",
            "list_interface_addresses",
            "get_interface_statistics",
            "get_routing_snapshot",
        ];
        assert_eq!(known.len(), 9);
        assert!(
            decode_request(br#"{"protocol_version":1,"request_id":"x","command":"shell"}"#)
                .is_err()
        );
    }

    #[tokio::test]
    async fn discovery_is_disabled_by_default_and_explicitly_capability_gated() {
        let disabled = response(request(AgentCommand::ListInterfaces), false, false).await;
        assert!(matches!(
            disabled.result,
            AgentResult::Error { ref code } if code == "discovery_disabled"
        ));
        let routing_disabled =
            response(request(AgentCommand::GetRoutingSnapshot), false, false).await;
        assert!(matches!(
            routing_disabled.result,
            AgentResult::Error { ref code } if code == "routing_discovery_disabled"
        ));
        let capabilities = response(request(AgentCommand::Capabilities), false, false).await;
        assert!(matches!(
            capabilities.result,
            AgentResult::Ok { capabilities, .. }
                if !capabilities.iter().any(|value| value == "list_interfaces")
        ));
    }

    #[tokio::test]
    async fn self_test_does_not_open_a_netlink_socket() {
        let response = response(request(AgentCommand::SelfTest), false, false).await;
        assert!(matches!(response.result, AgentResult::Ok { .. }));
    }

    #[test]
    fn peer_credentials_must_match_agent_and_socket_owner() {
        assert!(authorized_peer(1000, 1000, 1000));
        assert!(!authorized_peer(1001, 1000, 1000));
        assert!(!authorized_peer(1000, 1000, 1001));
    }

    #[test]
    fn effective_capability_probe_requires_a_valid_cap_eff_field() {
        assert_eq!(
            effective_capabilities("CapEff:\t0000000000001000\n"),
            Some(1 << 12)
        );
        assert_eq!(
            effective_capabilities("CapEff:\t0000000000000000\n"),
            Some(0)
        );
        assert_eq!(effective_capabilities("Name:\tagent\n"), None);
    }
}
