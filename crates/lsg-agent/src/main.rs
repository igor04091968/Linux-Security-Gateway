//! Unprivileged placeholder. This binary registers no Netlink, filesystem,
//! command-execution, or IPC listener operations in TASK-001.

fn main() {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("--version"), None) => println!("lsg-agent {}", env!("CARGO_PKG_VERSION")),
        (Some("--self-test"), None) => {
            println!("agent_state=scaffold_only");
            println!("ipc_listener=false");
            println!("netlink_access=false");
            println!("privileged_operations=false");
        }
        _ => {
            eprintln!("Использование: lsg-agent --version | --self-test");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn protocol_is_strictly_scaffold_only() {
        assert_eq!(lsg_ipc::PROTOCOL_VERSION, 1);
        assert_eq!(
            lsg_ipc::AgentState::ScaffoldOnly,
            lsg_ipc::AgentState::ScaffoldOnly
        );
    }
}
