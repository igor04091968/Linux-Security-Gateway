use serde::{Deserialize, Serialize};

use crate::PRODUCT_NAME;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VersionReport {
    pub product: String,
    pub component: String,
    pub version: String,
    pub api_version: String,
    pub build_id: String,
}

impl VersionReport {
    pub fn api() -> Self {
        Self {
            product: PRODUCT_NAME.to_owned(),
            component: "lsg-api".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            api_version: "v1".to_owned(),
            build_id: "development".to_owned(),
        }
    }
}
