use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HealthReport {
    pub status: String,
    pub component: String,
}

impl HealthReport {
    pub fn api() -> Self {
        Self {
            status: "ok".to_owned(),
            component: "lsg-api".to_owned(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReadinessReport {
    pub ready: bool,
    pub scope: String,
}

impl ReadinessReport {
    pub fn api() -> Self {
        Self {
            ready: true,
            scope: "Готовность приложения; необязательные модули и доступность Netfilter не проверяются".to_owned(),
        }
    }
}
