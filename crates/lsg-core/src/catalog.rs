use serde::{Deserialize, Serialize};

use crate::RunMode;

type MenuPageDefinition = (&'static str, &'static str, &'static str, &'static str);
type MenuSectionDefinition = (&'static str, &'static str, &'static [MenuPageDefinition]);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CapabilityState {
    Implemented,
    Partial,
    NotImplemented,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Capability {
    pub id: String,
    pub label: String,
    pub state: CapabilityState,
    pub module: Option<String>,
    pub note: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Page {
    pub id: String,
    pub label: String,
    pub path: String,
    pub capability_id: String,
    pub menu_reference: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavigationSection {
    pub id: String,
    pub label: String,
    pub pages: Vec<Page>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavigationCatalog {
    pub mode: RunMode,
    pub data_source: String,
    pub sections: Vec<NavigationSection>,
    pub capabilities: Vec<Capability>,
}

impl NavigationCatalog {
    pub fn current(mode: RunMode) -> Self {
        let section_data: [MenuSectionDefinition; 8] = [
            (
                "system",
                "System",
                &[
                    ("general", "General Setup", "/system/general", "MENU-003"),
                    ("users", "User Manager", "/system/user-manager", "MENU-004"),
                    ("groups", "Groups / Roles", "/system/groups", "MENU-005"),
                    ("sessions", "Sessions", "/system/sessions", "MENU-006"),
                    ("advanced", "Advanced", "/system/advanced", "MENU-001"),
                    (
                        "configuration",
                        "Configuration Candidates",
                        "/system/configuration",
                        "FR-05",
                    ),
                    (
                        "certificates",
                        "Certificates",
                        "/system/certificates",
                        "MENU-002",
                    ),
                ],
            ),
            (
                "interfaces",
                "Interfaces",
                &[
                    (
                        "assignments",
                        "Assignments",
                        "/interfaces/assignments",
                        "MENU-014",
                    ),
                    ("vlans", "VLANs", "/interfaces/vlans", "MENU-017"),
                    ("bridges", "Bridges", "/interfaces/bridges", "MENU-018"),
                    ("bonds", "Bonds", "/interfaces/bonds", "TASK-003.1"),
                    ("wan", "WAN", "/interfaces/wan", "MENU-015"),
                    ("lan", "LAN", "/interfaces/lan", "MENU-016"),
                ],
            ),
            (
                "firewall",
                "Firewall",
                &[
                    ("rules", "Rules", "/firewall/rules", "MENU-020"),
                    (
                        "discovery",
                        "Read-only Discovery",
                        "/firewall/discovery",
                        "FR-02",
                    ),
                    ("nat", "NAT", "/firewall/nat", "MENU-021"),
                    ("aliases", "Aliases", "/firewall/aliases", "MENU-022"),
                ],
            ),
            (
                "services",
                "Services",
                &[
                    ("dhcp", "DHCP Server", "/services/dhcp", "MENU-026"),
                    ("dns", "DNS Resolver", "/services/dns", "MENU-027"),
                    ("ntp", "NTP", "/services/ntp", "MENU-028"),
                ],
            ),
            (
                "vpn",
                "VPN",
                &[
                    ("ipsec", "IPsec", "/vpn/ipsec", "MENU-042"),
                    ("openvpn", "OpenVPN", "/vpn/openvpn", "MENU-043"),
                    ("wireguard", "WireGuard", "/vpn/wireguard", "MENU-044"),
                ],
            ),
            (
                "status",
                "Status",
                &[
                    ("system", "System", "/status/system", "MENU-048"),
                    (
                        "authentication-logs",
                        "Authentication Logs",
                        "/status/authentication-logs",
                        "MENU-051",
                    ),
                    ("audit-logs", "Audit Logs", "/status/audit-logs", "MENU-052"),
                    ("interfaces", "Interfaces", "/status/interfaces", "MENU-049"),
                    ("services", "Services", "/status/services", "MENU-050"),
                    ("monitoring", "Monitoring", "/status/monitoring", "FR-04"),
                ],
            ),
            (
                "diagnostics",
                "Diagnostics",
                &[
                    (
                        "backup",
                        "Backup / Restore",
                        "/diagnostics/backup",
                        "MENU-061",
                    ),
                    ("logs", "System Logs", "/diagnostics/logs", "MENU-062"),
                    ("routes", "Routes", "/diagnostics/routes", "MENU-063"),
                    (
                        "routing-tables",
                        "Routing Tables",
                        "/diagnostics/routing-tables",
                        "TASK-003.2",
                    ),
                    (
                        "policy",
                        "Policy Routing",
                        "/diagnostics/policy-routing",
                        "TASK-003.2",
                    ),
                    ("arp", "ARP Table", "/diagnostics/arp", "TASK-003.2"),
                    ("ndp", "NDP Table", "/diagnostics/ndp", "TASK-003.2"),
                    ("conntrack", "Conntrack", "/diagnostics/conntrack", "FR-03"),
                    (
                        "nexthops",
                        "Nexthops",
                        "/diagnostics/nexthops",
                        "TASK-003.2",
                    ),
                ],
            ),
            (
                "help",
                "Help",
                &[("about", "About LSG", "/help/about", "DOCUMENTED-ABOUT")],
            ),
        ];

        let sections = section_data
            .into_iter()
            .map(|(id, label, pages)| NavigationSection {
                id: id.to_owned(),
                label: label.to_owned(),
                pages: pages
                    .iter()
                    .map(|(page_id, page_label, path, menu_reference)| Page {
                        id: format!("{id}.{page_id}"),
                        label: (*page_label).to_owned(),
                        path: (*path).to_owned(),
                        capability_id: match *path {
                            "/status/system" => "status.system",
                            "/status/monitoring" => "status.monitoring",
                            "/system/configuration" => "config.candidates",
                            "/help/about" => "help.about",
                            "/system/general" => "system.general",
                            "/system/user-manager" => "system.users",
                            "/system/groups" => "system.roles",
                            "/system/sessions" => "system.sessions",
                            "/status/authentication-logs" => "status.auth_logs",
                            "/status/audit-logs" => "status.audit_logs",
                            "/interfaces/assignments" => "network.interfaces",
                            "/interfaces/vlans" => "network.interfaces",
                            "/interfaces/bridges" => "network.interfaces",
                            "/interfaces/bonds" => "network.interfaces",
                            "/status/interfaces" => "network.interfaces",
                            "/diagnostics/routes"
                            | "/diagnostics/routing-tables"
                            | "/diagnostics/policy-routing"
                            | "/diagnostics/arp"
                            | "/diagnostics/ndp"
                            | "/diagnostics/nexthops" => "network.routing",
                            "/diagnostics/conntrack" => "network.conntrack",
                            "/firewall/rules" => "firewall.rules.viewer",
                            "/firewall/discovery" => "firewall.discovery",
                            _ => "page.not_implemented",
                        }
                        .to_owned(),
                        menu_reference: (*menu_reference).to_owned(),
                    })
                    .collect(),
            })
            .collect();

        let capabilities = vec![
            Capability {
                id: "config.candidates".to_owned(),
                label: "Configuration candidates".to_owned(),
                state: CapabilityState::Partial,
                module: Some("configuration_engine".to_owned()),
                note: "Можно хранить, проверять и сравнивать ограниченные drafts; running state ещё не принят, Apply отсутствует.".to_owned(),
            },
            Capability {
                id: "dashboard.overview".to_owned(),
                label: "Dashboard shell and API overview".to_owned(),
                state: CapabilityState::Implemented,
                module: None,
                note: "Reports the live LSG API health and build version only.".to_owned(),
            },
            Capability {
                id: "status.system".to_owned(),
                label: "LSG process status".to_owned(),
                state: CapabilityState::Implemented,
                module: None,
                note: "Shows API health, readiness, and version endpoints.".to_owned(),
            },
            Capability {
                id: "status.monitoring".to_owned(),
                label: "System resource monitoring".to_owned(),
                state: CapabilityState::Partial,
                module: Some("monitoring".to_owned()),
                note: "Read-only /proc metrics are available; network drift and interface, routing, firewall and conntrack collectors are not implemented.".to_owned(),
            },
            Capability {
                id: "help.about".to_owned(),
                label: "About LSG".to_owned(),
                state: CapabilityState::Implemented,
                module: None,
                note: "Displays build metadata supplied by the running server.".to_owned(),
            },
            Capability {
                id: "system.general".to_owned(), label: "Security and session settings".to_owned(),
                state: CapabilityState::Implemented, module: Some("authentication".to_owned()),
                note: "Показывает параметры безопасности; настройка сетевых служб не подключена.".to_owned(),
            },
            Capability {
                id: "system.users".to_owned(), label: "Local user management".to_owned(),
                state: CapabilityState::Implemented, module: Some("authentication".to_owned()),
                note: "Управление локальными учётными записями через серверный API и SQLite.".to_owned(),
            },
            Capability {
                id: "system.roles".to_owned(), label: "Role and permission catalog".to_owned(),
                state: CapabilityState::Implemented, module: Some("authorization".to_owned()),
                note: "Гранулярные разрешения проверяются сервером; матрица доступна в Groups / Roles.".to_owned(),
            },
            Capability {
                id: "system.sessions".to_owned(), label: "Session management".to_owned(),
                state: CapabilityState::Implemented, module: Some("authentication".to_owned()),
                note: "Просмотр и отзыв сессий с серверным idle и absolute timeout.".to_owned(),
            },
            Capability {
                id: "status.auth_logs".to_owned(), label: "Authentication events".to_owned(),
                state: CapabilityState::Implemented, module: Some("audit".to_owned()),
                note: "Журнал успешных и неуспешных попыток входа без паролей и токенов.".to_owned(),
            },
            Capability {
                id: "status.audit_logs".to_owned(), label: "Security audit trail".to_owned(),
                state: CapabilityState::Implemented, module: Some("audit".to_owned()),
                note: "Только чтение; endpoint удаления событий не зарегистрирован.".to_owned(),
            },
            Capability {
                id: "page.not_implemented".to_owned(),
                label: "pfSense reference page".to_owned(),
                state: CapabilityState::NotImplemented,
                module: None,
                note: "UI route placeholder only. No system operation or service is connected.".to_owned(),
            },
            Capability {
                id: "firewall.rules.viewer".to_owned(),
                label: "Просмотр правил в демонстрационном режиме".to_owned(),
                state: CapabilityState::Implemented,
                module: Some("firewall".to_owned()),
                note: "Экран умеет показывать только явно помеченные синтетические примеры. Чтение ядра и применение изменений отключены.".to_owned(),
            },
            Capability {
                id: "firewall.management".to_owned(),
                label: "Управление firewall".to_owned(),
                state: CapabilityState::NotImplemented,
                module: Some("firewall".to_owned()),
                note: "Управление firewall не реализовано и не включено.".to_owned(),
            },
            Capability {
                id: "firewall.discovery".to_owned(),
                label: "Read-only native nftables discovery".to_owned(),
                state: CapabilityState::Implemented,
                module: Some("firewall".to_owned()),
                note: "Явно включаемый NETLINK_NETFILTER dump. Синтаксис правил в этой версии показывается как opaque; чтение не меняет активный ruleset.".to_owned(),
            },
            Capability {
                id: "network.interfaces".to_owned(),
                label: "Read-only обнаружение интерфейсов".to_owned(),
                state: CapabilityState::Implemented,
                module: Some("discovery".to_owned()),
                note: "Только NETLINK_ROUTE RTM_GETLINK/RTM_GETADDR через явно запущенный агент. Запись, маршруты и автоматическое назначение WAN/LAN недоступны.".to_owned(),
            },
            Capability {
                id: "network.routing".to_owned(),
                label: "Read-only routing, RPDB and neighbour discovery".to_owned(),
                state: CapabilityState::Implemented,
                module: Some("routing".to_owned()),
                note: "Только dump RTM_GETROUTE/GETRULE/GETNEIGH/GETNEXTHOP. Источник отключён по умолчанию; режим DEMO содержит синтетические данные.".to_owned(),
            },
            Capability {
                id: "network.conntrack".to_owned(),
                label: "Read-only connection tracking inventory".to_owned(),
                state: CapabilityState::Implemented,
                module: Some("conntrack".to_owned()),
                note: "Локальный GET dump IPv4/IPv6 доступен только при явном включении; изменения и probes не регистрируются.".to_owned(),
            },
        ];

        Self {
            mode,
            data_source: match mode {
                RunMode::Normal => "disabled".to_owned(),
                RunMode::Demo => "synthetic_demo".to_owned(),
            },
            sections,
            capabilities,
        }
    }

    pub fn capability(&self, id: &str) -> Option<&Capability> {
        self.capabilities
            .iter()
            .find(|capability| capability.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_has_all_eight_required_sections() {
        let labels = NavigationCatalog::current(RunMode::Normal)
            .sections
            .into_iter()
            .map(|s| s.label)
            .collect::<Vec<_>>();
        assert_eq!(
            labels,
            [
                "System",
                "Interfaces",
                "Firewall",
                "Services",
                "VPN",
                "Status",
                "Diagnostics",
                "Help"
            ]
        );
    }

    #[test]
    fn every_menu_page_has_a_registered_capability() {
        let catalog = NavigationCatalog::current(RunMode::Normal);
        for page in catalog.sections.iter().flat_map(|section| &section.pages) {
            assert!(
                catalog.capability(&page.capability_id).is_some(),
                "{}",
                page.path
            );
        }
    }

    #[test]
    fn firewall_management_is_not_claimed_available() {
        let catalog = NavigationCatalog::current(RunMode::Normal);
        assert_eq!(
            catalog.capability("firewall.management").unwrap().state,
            CapabilityState::NotImplemented
        );
        let discovery = catalog.capability("network.interfaces").unwrap();
        assert_eq!(discovery.state, CapabilityState::Implemented);
        assert!(discovery.note.contains("явно запущенный агент"));
    }

    #[test]
    fn monitoring_is_not_mislabeled_as_complete() {
        let catalog = NavigationCatalog::current(RunMode::Normal);
        let monitoring = catalog.capability("status.monitoring").unwrap();
        assert_eq!(monitoring.state, CapabilityState::Partial);
        assert!(monitoring.note.contains("drift"));
    }
}
