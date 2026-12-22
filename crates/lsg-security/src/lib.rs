//! Authentication, session, role, permission and audit primitives for LSG.

use std::{
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use lsg_core::{CONFIG_MAX_ENCODED_BYTES, CONFIG_MAX_OBJECTS, ConfigDocument, ConfigValidation};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use subtle::ConstantTimeEq;

pub const SESSION_ABSOLUTE_TTL_SECS: i64 = 8 * 60 * 60;
pub const SESSION_IDLE_TTL_SECS: i64 = 30 * 60;
pub const LOGIN_WINDOW_SECS: i64 = 10 * 60;
pub const LOGIN_ATTEMPT_LIMIT: i64 = 5;
pub const LOGIN_SOURCE_ATTEMPT_LIMIT: i64 = 60;
const CONFIG_MAX_CANDIDATES: i64 = 100;
const CONFIG_MAX_CANDIDATE_STORAGE_BYTES: i64 = 64 * 1024 * 1024;
const CONFIG_MAX_REVISIONS: i64 = 1_000;
const CONFIG_MAX_REVISION_STORAGE_BYTES: i64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    SuperAdmin,
    FirewallAdmin,
    NetworkAdmin,
    SecurityAuditor,
    ReadOnly,
}

impl Role {
    pub const ALL: [Self; 5] = [
        Self::SuperAdmin,
        Self::FirewallAdmin,
        Self::NetworkAdmin,
        Self::SecurityAuditor,
        Self::ReadOnly,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "super_admin",
            Self::FirewallAdmin => "firewall_admin",
            Self::NetworkAdmin => "network_admin",
            Self::SecurityAuditor => "security_auditor",
            Self::ReadOnly => "read_only",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SuperAdmin => "SuperAdmin",
            Self::FirewallAdmin => "FirewallAdmin",
            Self::NetworkAdmin => "NetworkAdmin",
            Self::SecurityAuditor => "SecurityAuditor",
            Self::ReadOnly => "ReadOnly",
        }
    }

    pub fn from_db(value: &str) -> Result<Self, SecurityError> {
        match value {
            "super_admin" => Ok(Self::SuperAdmin),
            "firewall_admin" => Ok(Self::FirewallAdmin),
            "network_admin" => Ok(Self::NetworkAdmin),
            "security_auditor" => Ok(Self::SecurityAuditor),
            "read_only" => Ok(Self::ReadOnly),
            _ => Err(SecurityError::InvalidRole),
        }
    }

    pub fn permissions(self) -> &'static [Permission] {
        use Permission::*;
        match self {
            Self::SuperAdmin => &[
                ConfigView,
                DiagnosticsView,
                NetworkView,
                DraftCreate,
                ConfigEdit,
                ConfigValidate,
                ConfigConfirm,
                ConfigApply,
                ConfigRestore,
                UsersView,
                UsersCreate,
                UsersEdit,
                UsersLock,
                RolesView,
                RolesAssign,
                SessionsView,
                SessionsRevoke,
                AuditView,
                AuthLogsView,
            ],
            Self::FirewallAdmin => &[
                ConfigView,
                DiagnosticsView,
                DraftCreate,
                ConfigEdit,
                ConfigValidate,
                ConfigConfirm,
                ConfigApply,
                ConfigRestore,
            ],
            Self::NetworkAdmin => &[
                ConfigView,
                DiagnosticsView,
                NetworkView,
                DraftCreate,
                ConfigEdit,
                ConfigValidate,
                ConfigConfirm,
                ConfigApply,
                ConfigRestore,
            ],
            Self::SecurityAuditor => &[
                ConfigView,
                DiagnosticsView,
                NetworkView,
                RolesView,
                AuditView,
                AuthLogsView,
            ],
            Self::ReadOnly => &[ConfigView, DiagnosticsView],
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    ConfigView,
    DiagnosticsView,
    NetworkView,
    DraftCreate,
    ConfigEdit,
    ConfigValidate,
    ConfigConfirm,
    ConfigApply,
    ConfigRestore,
    UsersView,
    UsersCreate,
    UsersEdit,
    UsersLock,
    RolesView,
    RolesAssign,
    SessionsView,
    SessionsRevoke,
    AuditView,
    AuthLogsView,
}

impl Permission {
    pub const ALL: [Self; 19] = [
        Self::ConfigView,
        Self::DiagnosticsView,
        Self::NetworkView,
        Self::DraftCreate,
        Self::ConfigEdit,
        Self::ConfigValidate,
        Self::ConfigConfirm,
        Self::ConfigApply,
        Self::ConfigRestore,
        Self::UsersView,
        Self::UsersCreate,
        Self::UsersEdit,
        Self::UsersLock,
        Self::RolesView,
        Self::RolesAssign,
        Self::SessionsView,
        Self::SessionsRevoke,
        Self::AuditView,
        Self::AuthLogsView,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfigView => "config.view",
            Self::DiagnosticsView => "diagnostics.view",
            Self::NetworkView => "network.interfaces.view",
            Self::DraftCreate => "config.draft.create",
            Self::ConfigEdit => "config.edit",
            Self::ConfigValidate => "config.validate",
            Self::ConfigConfirm => "config.confirm",
            Self::ConfigApply => "config.apply",
            Self::ConfigRestore => "config.restore",
            Self::UsersView => "users.view",
            Self::UsersCreate => "users.create",
            Self::UsersEdit => "users.edit",
            Self::UsersLock => "users.lock",
            Self::RolesView => "roles.view",
            Self::RolesAssign => "roles.assign",
            Self::SessionsView => "sessions.view",
            Self::SessionsRevoke => "sessions.revoke",
            Self::AuditView => "audit.view",
            Self::AuthLogsView => "auth_logs.view",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UserView {
    pub user_id: String,
    pub username: String,
    pub role: Role,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub user_id: String,
    pub username: String,
    pub role: Role,
}

impl Principal {
    pub fn allows(&self, permission: Permission) -> bool {
        self.role.permissions().contains(&permission)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionView {
    pub session_id: String,
    pub username: String,
    pub source: String,
    pub user_agent: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    pub current: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub event_id: String,
    pub request_id: String,
    pub occurred_at: String,
    pub user_id: Option<String>,
    pub username: Option<String>,
    pub role: Option<Role>,
    pub source: String,
    pub operation: String,
    pub object: String,
    pub result: String,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LoginGrant {
    pub principal: Principal,
    pub session_id: String,
    pub token: String,
    pub csrf_token: String,
    pub expires_at: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    #[error("database operation failed")]
    Database(#[from] sqlx::Error),
    #[error("database schema migration failed")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("password hashing failed")]
    Password,
    #[error("initial administrator already exists")]
    AlreadyInitialized,
    #[error("invalid username or password policy")]
    InvalidInput,
    #[error("invalid role")]
    InvalidRole,
    #[error("user not found")]
    NotFound,
    #[error("last active SuperAdmin cannot be disabled or demoted")]
    LastSuperAdmin,
    #[error("invalid current password")]
    InvalidCurrentPassword,
    #[error("candidate is based on a stale desired revision")]
    StaleConfigurationRevision,
    #[error("configuration candidate must pass validation before revision commit")]
    ConfigurationNotValidated,
    #[error("a committed configuration candidate is immutable")]
    ConfigurationCandidateImmutable,
    #[error("configuration candidate exceeds the storage limit")]
    ConfigurationTooLarge,
    #[error("configuration candidate store is full")]
    ConfigurationStoreFull,
    #[error("configuration revision history reached its storage limit")]
    ConfigurationRevisionStoreFull,
    #[error("stored configuration candidate is corrupt")]
    CorruptConfiguration,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationCandidate {
    pub candidate_id: String,
    pub base_revision: Option<i64>,
    pub model_digest: String,
    pub model: ConfigDocument,
    pub state: String,
    pub validation: Option<ConfigValidation>,
    pub created_at: String,
    pub updated_at: String,
    pub committed_revision: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationCandidateSummary {
    pub candidate_id: String,
    pub base_revision: Option<i64>,
    pub model_digest: String,
    pub object_count: usize,
    pub state: String,
    pub validation_valid: Option<bool>,
    pub created_at: String,
    pub updated_at: String,
    pub committed_revision: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConfigurationRunningState {
    pub state: String,
    pub revision: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ConfigurationDesiredState {
    pub revision: Option<i64>,
    pub parent_revision: Option<i64>,
    pub model_digest: Option<String>,
    pub object_count: Option<usize>,
    pub created_at: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationRevision {
    pub revision: i64,
    pub parent_revision: Option<i64>,
    pub model_digest: String,
    pub object_count: usize,
    pub created_at: String,
}

#[derive(Clone)]
pub struct SecurityStore {
    pool: SqlitePool,
}

impl SecurityStore {
    pub async fn connect(database_url: &str) -> Result<Self, SecurityError> {
        let options = SqliteConnectOptions::from_str(database_url)
            .map_err(|_| SecurityError::InvalidInput)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
        if let Some(filename) = database_filename(database_url) {
            let path = std::path::PathBuf::from(filename);
            let parent = path.parent().ok_or(SecurityError::InvalidInput)?;
            std::fs::create_dir_all(parent).map_err(|_| SecurityError::InvalidInput)?;
            let metadata = std::fs::metadata(parent).map_err(|_| SecurityError::InvalidInput)?;
            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err(SecurityError::InvalidInput);
            }
            if metadata.mode() & 0o077 != 0 {
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                    .map_err(|_| SecurityError::InvalidInput)?;
            }
            if !path.exists() {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(|_| SecurityError::InvalidInput)?;
            } else {
                let file = std::fs::metadata(&path).map_err(|_| SecurityError::InvalidInput)?;
                if file.uid() != unsafe { libc::geteuid() } {
                    return Err(SecurityError::InvalidInput);
                }
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|_| SecurityError::InvalidInput)?;
            }
        }
        let pool = SqlitePoolOptions::new()
            .max_connections(if database_url == "sqlite::memory:" {
                1
            } else {
                5
            })
            .connect_with(options)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub async fn configuration_running_state(
        &self,
    ) -> Result<ConfigurationRunningState, SecurityError> {
        let revision: Option<i64> = sqlx::query_scalar(
            "SELECT running_revision FROM configuration_state WHERE singleton=1",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(ConfigurationRunningState {
            state: if revision.is_some() {
                "managed"
            } else {
                "not_adopted"
            }
            .to_owned(),
            revision,
        })
    }

    pub async fn configuration_desired_state(
        &self,
    ) -> Result<ConfigurationDesiredState, SecurityError> {
        let row = sqlx::query_as::<_, (Option<i64>, Option<i64>, Option<String>, Option<i64>, Option<String>)>(
            "SELECT r.revision_id,r.parent_revision,r.model_digest,r.object_count,r.created_at FROM configuration_state s LEFT JOIN configuration_revisions r ON r.revision_id=s.desired_revision WHERE s.singleton=1",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(ConfigurationDesiredState {
            revision: row.0,
            parent_revision: row.1,
            model_digest: row.2,
            object_count: row.3.map(|count| count as usize),
            created_at: row.4,
            status: if row.0.is_some() {
                "stored_desired_not_applied"
            } else {
                "empty"
            },
        })
    }

    pub async fn configuration_revision_document(
        &self,
        revision: i64,
    ) -> Result<Option<ConfigDocument>, SecurityError> {
        let row = sqlx::query_as::<_, (String, String, i64)>(
            "SELECT model_json,model_digest,object_count FROM configuration_revisions WHERE revision_id=?",
        )
        .bind(revision)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(json, digest, object_count)| {
            if json.len() > CONFIG_MAX_ENCODED_BYTES {
                return Err(SecurityError::CorruptConfiguration);
            }
            let model: ConfigDocument =
                serde_json::from_str(&json).map_err(|_| SecurityError::CorruptConfiguration)?;
            if model.objects.len() as i64 != object_count
                || model
                    .digest()
                    .map_err(|_| SecurityError::CorruptConfiguration)?
                    != digest
            {
                return Err(SecurityError::CorruptConfiguration);
            }
            Ok(model)
        })
        .transpose()
    }

    pub async fn commit_configuration_candidate_revision(
        &self,
        candidate_id: &str,
        principal: &Principal,
        request_id: &str,
        source: &str,
    ) -> Result<ConfigurationRevision, SecurityError> {
        let mut tx = self.pool.begin().await?;
        // SQLite transactions start deferred; take the single-writer reservation
        // before reading the pointer so concurrent CAS callers serialize cleanly.
        sqlx::query(
            "UPDATE configuration_state SET desired_revision=desired_revision WHERE singleton=1",
        )
        .execute(&mut *tx)
        .await?;
        let current_revision: Option<i64> = sqlx::query_scalar(
            "SELECT desired_revision FROM configuration_state WHERE singleton=1",
        )
        .fetch_one(&mut *tx)
        .await?;
        let candidate = sqlx::query_as::<_, (Option<i64>, String, String, i64, String, Option<i64>)>(
            "SELECT base_revision,model_json,model_digest,object_count,state,committed_revision FROM configuration_candidates WHERE candidate_id=?",
        )
        .bind(candidate_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(SecurityError::NotFound)?;
        let (base_revision, model_json, model_digest, object_count, state, committed_revision) =
            candidate;
        if let Some(revision) = committed_revision {
            let stored = sqlx::query_as::<_, (Option<i64>, String, i64, String)>(
                "SELECT parent_revision,model_digest,object_count,created_at FROM configuration_revisions WHERE revision_id=?",
            )
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(SecurityError::CorruptConfiguration)?;
            tx.commit().await?;
            return Ok(ConfigurationRevision {
                revision,
                parent_revision: stored.0,
                model_digest: stored.1,
                object_count: stored.2 as usize,
                created_at: stored.3,
            });
        }
        if current_revision != base_revision {
            return Err(SecurityError::StaleConfigurationRevision);
        }
        if state != "schema_validated" {
            return Err(SecurityError::ConfigurationNotValidated);
        }
        let model: ConfigDocument =
            serde_json::from_str(&model_json).map_err(|_| SecurityError::CorruptConfiguration)?;
        if model_json.len() > CONFIG_MAX_ENCODED_BYTES
            || model.objects.len() as i64 != object_count
            || model
                .digest()
                .map_err(|_| SecurityError::CorruptConfiguration)?
                != model_digest
        {
            return Err(SecurityError::CorruptConfiguration);
        }
        let validation = model.validate();
        if !validation.valid {
            return Err(SecurityError::ConfigurationNotValidated);
        }
        let (revision_count, revision_bytes): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*),COALESCE(SUM(length(CAST(model_json AS BLOB))),0) FROM configuration_revisions",
        )
        .fetch_one(&mut *tx)
        .await?;
        if !configuration_revision_store_has_capacity_with_incoming(
            revision_count,
            revision_bytes,
            model_json.len(),
        ) {
            return Err(SecurityError::ConfigurationRevisionStoreFull);
        }
        let inserted = sqlx::query(
            "INSERT INTO configuration_revisions(parent_revision,model_json,model_digest,object_count,actor_user_id) VALUES(?,?,?,?,?)",
        )
        .bind(base_revision)
        .bind(&model_json)
        .bind(&model_digest)
        .bind(object_count)
        .bind(&principal.user_id)
        .execute(&mut *tx)
        .await?;
        let revision = inserted.last_insert_rowid();
        let updated = sqlx::query(
            "UPDATE configuration_state SET desired_revision=? WHERE singleton=1 AND desired_revision IS ?",
        )
        .bind(revision)
        .bind(base_revision)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(SecurityError::StaleConfigurationRevision);
        }
        let sealed = sqlx::query("UPDATE configuration_candidates SET committed_revision=? WHERE candidate_id=? AND committed_revision IS NULL")
            .bind(revision)
            .bind(candidate_id)
            .execute(&mut *tx)
            .await?;
        if sealed.rows_affected() != 1 {
            return Err(SecurityError::CorruptConfiguration);
        }
        sqlx::query("INSERT INTO audit_events(event_id,request_id,user_id,username,role,source,operation,object,result,reason) VALUES(?,?,?,?,?,?,?,?,?,?)")
            .bind(random_id())
            .bind(request_id)
            .bind(&principal.user_id)
            .bind(&principal.username)
            .bind(principal.role.as_str())
            .bind(source)
            .bind("configuration.revision.commit")
            .bind(revision.to_string())
            .bind("success")
            .bind(Option::<String>::None)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let created_at: String = sqlx::query_scalar(
            "SELECT created_at FROM configuration_revisions WHERE revision_id=?",
        )
        .bind(revision)
        .fetch_one(&self.pool)
        .await?;
        Ok(ConfigurationRevision {
            revision,
            parent_revision: base_revision,
            model_digest,
            object_count: object_count as usize,
            created_at,
        })
    }

    pub async fn create_configuration_candidate(
        &self,
        model: &ConfigDocument,
        expected_base_revision: Option<i64>,
        principal: &Principal,
        request_id: &str,
        source: &str,
    ) -> Result<ConfigurationCandidate, SecurityError> {
        let json = serde_json::to_string(model).map_err(|_| SecurityError::CorruptConfiguration)?;
        if json.len() > CONFIG_MAX_ENCODED_BYTES || model.objects.len() > CONFIG_MAX_OBJECTS {
            return Err(SecurityError::ConfigurationTooLarge);
        }
        let digest = model
            .digest()
            .map_err(|_| SecurityError::CorruptConfiguration)?;
        let candidate_id = random_id();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE configuration_state SET desired_revision=desired_revision WHERE singleton=1",
        )
        .execute(&mut *tx)
        .await?;
        let actual_base: Option<i64> = sqlx::query_scalar(
            "SELECT desired_revision FROM configuration_state WHERE singleton=1",
        )
        .fetch_one(&mut *tx)
        .await?;
        if actual_base != expected_base_revision {
            return Err(SecurityError::StaleConfigurationRevision);
        }
        let (candidate_count, stored_bytes): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(length(CAST(model_json AS BLOB))), 0) FROM configuration_candidates",
        )
        .fetch_one(&mut *tx)
        .await?;
        if !candidate_store_has_capacity(candidate_count, stored_bytes, json.len()) {
            return Err(SecurityError::ConfigurationStoreFull);
        }
        sqlx::query("INSERT INTO configuration_candidates(candidate_id,base_revision,model_json,model_digest,object_count,actor_user_id) VALUES(?,?,?,?,?,?)")
            .bind(&candidate_id)
            .bind(expected_base_revision)
            .bind(&json)
            .bind(&digest)
            .bind(model.objects.len() as i64)
            .bind(&principal.user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO audit_events(event_id,request_id,user_id,username,role,source,operation,object,result,reason) VALUES(?,?,?,?,?,?,?,?,?,?)")
            .bind(random_id())
            .bind(request_id)
            .bind(&principal.user_id)
            .bind(&principal.username)
            .bind(principal.role.as_str())
            .bind(source)
            .bind("configuration.candidate.create")
            .bind(&candidate_id)
            .bind("success")
            .bind(Option::<String>::None)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.configuration_candidate(&candidate_id)
            .await?
            .ok_or(SecurityError::CorruptConfiguration)
    }

    pub async fn configuration_candidate(
        &self,
        candidate_id: &str,
    ) -> Result<Option<ConfigurationCandidate>, SecurityError> {
        let row = sqlx::query_as::<_, (String, Option<i64>, String, String, i64, String, Option<String>, String, String, Option<i64>)>(
            "SELECT candidate_id,base_revision,model_json,model_digest,object_count,state,validation_json,created_at,updated_at,committed_revision FROM configuration_candidates WHERE candidate_id=?",
        )
        .bind(candidate_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(
            |(
                candidate_id,
                base_revision,
                model_json,
                model_digest,
                object_count,
                state,
                validation_json,
                created_at,
                updated_at,
                committed_revision,
            )| {
                let model: ConfigDocument = serde_json::from_str(&model_json)
                    .map_err(|_| SecurityError::CorruptConfiguration)?;
                if model
                    .digest()
                    .map_err(|_| SecurityError::CorruptConfiguration)?
                    != model_digest
                    || model_json.len() > CONFIG_MAX_ENCODED_BYTES
                    || model.objects.len() as i64 != object_count
                {
                    return Err(SecurityError::CorruptConfiguration);
                }
                let validation: Option<ConfigValidation> = validation_json
                    .map(|json| {
                        serde_json::from_str(&json).map_err(|_| SecurityError::CorruptConfiguration)
                    })
                    .transpose()?;
                if (state == "schema_validated")
                    != validation.as_ref().is_some_and(|report| report.valid)
                {
                    return Err(SecurityError::CorruptConfiguration);
                }
                Ok(ConfigurationCandidate {
                    candidate_id,
                    base_revision,
                    model_digest,
                    model,
                    state,
                    validation,
                    created_at,
                    updated_at,
                    committed_revision,
                })
            },
        )
        .transpose()
    }

    pub async fn save_configuration_validation(
        &self,
        candidate_id: &str,
        validation: &ConfigValidation,
        principal: &Principal,
        request_id: &str,
        source: &str,
    ) -> Result<(), SecurityError> {
        let report =
            serde_json::to_string(validation).map_err(|_| SecurityError::CorruptConfiguration)?;
        let state = if validation.valid {
            "schema_validated"
        } else {
            "draft"
        };
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query("UPDATE configuration_candidates SET state=?,validation_json=?,validation_valid=?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE candidate_id=? AND committed_revision IS NULL")
            .bind(state)
            .bind(report)
            .bind(validation.valid)
            .bind(candidate_id)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            let exists: Option<i64> = sqlx::query_scalar(
                "SELECT committed_revision FROM configuration_candidates WHERE candidate_id=?",
            )
            .bind(candidate_id)
            .fetch_optional(&mut *tx)
            .await?;
            return if exists.is_some() {
                Err(SecurityError::ConfigurationCandidateImmutable)
            } else {
                Err(SecurityError::NotFound)
            };
        }
        sqlx::query("INSERT INTO audit_events(event_id,request_id,user_id,username,role,source,operation,object,result,reason) VALUES(?,?,?,?,?,?,?,?,?,?)")
            .bind(random_id())
            .bind(request_id)
            .bind(&principal.user_id)
            .bind(&principal.username)
            .bind(principal.role.as_str())
            .bind(source)
            .bind("configuration.candidate.schema_validate")
            .bind(candidate_id)
            .bind(if validation.valid { "success" } else { "failure" })
            .bind(Option::<String>::None)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn configuration_candidates(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ConfigurationCandidateSummary>, SecurityError> {
        let rows = sqlx::query_as::<_, (String, Option<i64>, String, i64, String, Option<i64>, String, String, Option<i64>)>(
            "SELECT candidate_id,base_revision,model_digest,object_count,state,validation_valid,created_at,updated_at,committed_revision FROM configuration_candidates ORDER BY created_at DESC,candidate_id LIMIT ? OFFSET ?",
        )
        .bind(limit.clamp(1, 100))
        .bind(offset.clamp(0, 1_000_000))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    candidate_id,
                    base_revision,
                    model_digest,
                    object_count,
                    state,
                    validation_valid,
                    created_at,
                    updated_at,
                    committed_revision,
                )| ConfigurationCandidateSummary {
                    candidate_id,
                    base_revision,
                    model_digest,
                    object_count: object_count as usize,
                    state,
                    validation_valid: validation_valid.map(|value| value != 0),
                    created_at,
                    updated_at,
                    committed_revision,
                },
            )
            .collect())
    }

    pub async fn initialize_admin(
        &self,
        username: &str,
        password: &str,
    ) -> Result<(), SecurityError> {
        validate_credentials(username, password)?;
        let mut tx = self.pool.begin().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?;
        if count != 0 {
            return Err(SecurityError::AlreadyInitialized);
        }
        let hash = password_hash(password)?;
        sqlx::query("INSERT INTO users(user_id, username, password_hash, role, enabled) VALUES (?, ?, ?, 'super_admin', 1)")
            .bind(random_id()).bind(username).bind(hash).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn create_user(
        &self,
        username: &str,
        password: &str,
        role: Role,
    ) -> Result<UserView, SecurityError> {
        validate_credentials(username, password)?;
        let user_id = random_id();
        let hash = password_hash(password)?;
        sqlx::query("INSERT INTO users(user_id, username, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)")
            .bind(&user_id).bind(username).bind(hash).bind(role.as_str())
            .execute(&self.pool).await?;
        self.get_user(&user_id)
            .await?
            .ok_or(SecurityError::NotFound)
    }

    pub async fn get_user(&self, id: &str) -> Result<Option<UserView>, SecurityError> {
        let row = sqlx::query_as::<_, (String, String, String, i64, String)>(
            "SELECT user_id, username, role, enabled, created_at FROM users WHERE user_id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(user_id, username, role, enabled, created_at)| {
            Ok(UserView {
                user_id,
                username,
                role: Role::from_db(&role)?,
                enabled: enabled != 0,
                created_at,
            })
        })
        .transpose()
    }

    pub async fn list_users(&self) -> Result<Vec<UserView>, SecurityError> {
        let rows = sqlx::query_as::<_, (String, String, String, i64, String)>(
            "SELECT user_id, username, role, enabled, created_at FROM users ORDER BY username COLLATE NOCASE")
            .fetch_all(&self.pool).await?;
        rows.into_iter()
            .map(|(user_id, username, role, enabled, created_at)| {
                Ok(UserView {
                    user_id,
                    username,
                    role: Role::from_db(&role)?,
                    enabled: enabled != 0,
                    created_at,
                })
            })
            .collect()
    }

    pub async fn set_role(&self, user_id: &str, role: Role) -> Result<UserView, SecurityError> {
        let mut tx = self.pool.begin().await?;
        let current =
            sqlx::query_as::<_, (String, i64)>("SELECT role, enabled FROM users WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(SecurityError::NotFound)?;
        if current.0 == Role::SuperAdmin.as_str() && current.1 != 0 && role != Role::SuperAdmin {
            ensure_another_super_admin(&mut tx, user_id).await?;
        }
        sqlx::query("UPDATE users SET role = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE user_id = ?")
            .bind(role.as_str()).bind(user_id).execute(&mut *tx).await?;
        tx.commit().await?;
        self.get_user(user_id).await?.ok_or(SecurityError::NotFound)
    }

    pub async fn set_enabled(
        &self,
        user_id: &str,
        enabled: bool,
    ) -> Result<UserView, SecurityError> {
        let mut tx = self.pool.begin().await?;
        let (role, current_enabled) =
            sqlx::query_as::<_, (String, i64)>("SELECT role, enabled FROM users WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(SecurityError::NotFound)?;
        if !enabled && current_enabled != 0 && role == Role::SuperAdmin.as_str() {
            ensure_another_super_admin(&mut tx, user_id).await?;
        }
        sqlx::query("UPDATE users SET enabled = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE user_id = ?")
            .bind(i64::from(enabled)).bind(user_id).execute(&mut *tx).await?;
        if !enabled {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        self.get_user(user_id).await?.ok_or(SecurityError::NotFound)
    }

    pub async fn login(
        &self,
        username: &str,
        password: &str,
        source: &str,
        user_agent: &str,
    ) -> Result<Option<LoginGrant>, LoginError> {
        let now = unix_time();
        let username_key = username
            .trim()
            .chars()
            .take(64)
            .collect::<String>()
            .to_lowercase();
        self.reserve_login_attempt(&username_key, source, now)
            .await?;
        if username.trim().len() > 64 || password.len() > 1024 || password.chars().count() > 256 {
            verify_dummy(&random_secret())?;
            return Ok(None);
        }
        let row = sqlx::query_as::<_, (String, String, String, i64)>(
            "SELECT user_id, username, password_hash, enabled FROM users WHERE username = ? COLLATE NOCASE")
            .bind(&username_key).fetch_optional(&self.pool).await.map_err(SecurityError::Database)?;
        let Some((user_id, canonical_name, encoded_hash, enabled)) = row else {
            let _ = verify_dummy(password);
            return Ok(None);
        };
        let valid = password_verify(password, &encoded_hash)?;
        if !valid || enabled == 0 {
            return Ok(None);
        }
        let role_name: String = sqlx::query_scalar("SELECT role FROM users WHERE user_id = ?")
            .bind(&user_id)
            .fetch_one(&self.pool)
            .await
            .map_err(SecurityError::Database)?;
        let role = Role::from_db(&role_name).map_err(LoginError::Security)?;
        sqlx::query("DELETE FROM login_attempts WHERE username_key = ? AND source = ?")
            .bind(&username_key)
            .bind(source)
            .execute(&self.pool)
            .await
            .map_err(SecurityError::Database)?;
        let token = random_secret();
        let csrf_token = random_secret();
        let session_id = random_id();
        let expires_at = now + SESSION_ABSOLUTE_TTL_SECS;
        sqlx::query("INSERT INTO sessions(session_id,user_id,token_hash,csrf_token,source,user_agent,created_at,last_seen_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)")
            .bind(&session_id).bind(&user_id).bind(token_hash(&token)).bind(&csrf_token)
            .bind(source).bind(safe_user_agent(user_agent)).bind(now).bind(now).bind(expires_at)
            .execute(&self.pool).await.map_err(SecurityError::Database)?;
        Ok(Some(LoginGrant {
            principal: Principal {
                user_id,
                username: canonical_name,
                role,
            },
            session_id,
            token,
            csrf_token,
            expires_at,
        }))
    }

    async fn reserve_login_attempt(
        &self,
        username: &str,
        source: &str,
        now: i64,
    ) -> Result<(), LoginError> {
        let mut transaction = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(SecurityError::Database)?;
        sqlx::query("DELETE FROM login_attempts WHERE attempted_at <= ?")
            .bind(now - LOGIN_WINDOW_SECS)
            .execute(&mut *transaction)
            .await
            .map_err(SecurityError::Database)?;
        let recent: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_attempts WHERE username_key = ? AND source = ? AND attempted_at > ?")
            .bind(username).bind(source).bind(now - LOGIN_WINDOW_SECS)
            .fetch_one(&mut *transaction).await.map_err(SecurityError::Database)?;
        let recent_from_source: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM login_attempts WHERE source = ? AND attempted_at > ?",
        )
        .bind(source)
        .bind(now - LOGIN_WINDOW_SECS)
        .fetch_one(&mut *transaction)
        .await
        .map_err(SecurityError::Database)?;
        if recent >= LOGIN_ATTEMPT_LIMIT || recent_from_source >= LOGIN_SOURCE_ATTEMPT_LIMIT {
            transaction
                .rollback()
                .await
                .map_err(SecurityError::Database)?;
            return Err(LoginError::RateLimited);
        }
        sqlx::query("INSERT INTO login_attempts(username_key,source,attempted_at) VALUES(?,?,?)")
            .bind(username)
            .bind(source)
            .bind(now)
            .execute(&mut *transaction)
            .await
            .map_err(SecurityError::Database)?;
        transaction
            .commit()
            .await
            .map_err(SecurityError::Database)?;
        Ok(())
    }

    pub async fn principal_for_token(
        &self,
        token: &str,
    ) -> Result<Option<(Principal, String, String)>, SecurityError> {
        let now = unix_time();
        let row = sqlx::query_as::<_, (String, String, String, String, String, i64, i64)>(
            "SELECT s.session_id, s.csrf_token, u.user_id, u.username, u.role, s.expires_at, s.last_seen_at FROM sessions s JOIN users u ON u.user_id=s.user_id WHERE s.token_hash=? AND u.enabled=1")
            .bind(token_hash(token)).fetch_optional(&self.pool).await?;
        let Some((session_id, csrf, user_id, username, role, expires, last_seen)) = row else {
            return Ok(None);
        };
        if expires <= now || last_seen <= now - SESSION_IDLE_TTL_SECS {
            sqlx::query("DELETE FROM sessions WHERE session_id=?")
                .bind(session_id)
                .execute(&self.pool)
                .await?;
            return Ok(None);
        }
        sqlx::query("UPDATE sessions SET last_seen_at=? WHERE session_id=?")
            .bind(now)
            .bind(&session_id)
            .execute(&self.pool)
            .await?;
        Ok(Some((
            Principal {
                user_id,
                username,
                role: Role::from_db(&role)?,
            },
            session_id,
            csrf,
        )))
    }

    pub fn verify_csrf(expected: &str, supplied: &str) -> bool {
        expected.as_bytes().ct_eq(supplied.as_bytes()).into()
    }

    pub async fn logout(&self, session_id: &str) -> Result<(), SecurityError> {
        sqlx::query("DELETE FROM sessions WHERE session_id=?")
            .bind(session_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn change_password(
        &self,
        user_id: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), SecurityError> {
        validate_password(new_password)?;
        let current_hash: String =
            sqlx::query_scalar("SELECT password_hash FROM users WHERE user_id=? AND enabled=1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(SecurityError::NotFound)?;
        if !password_verify(current_password, &current_hash)? {
            return Err(SecurityError::InvalidCurrentPassword);
        }
        let next_hash = password_hash(new_password)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET password_hash=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE user_id=?")
            .bind(next_hash).bind(user_id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM sessions WHERE user_id=?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn sessions(
        &self,
        owner: Option<&str>,
        current_session: &str,
    ) -> Result<Vec<SessionView>, SecurityError> {
        let rows = if let Some(owner) = owner {
            sqlx::query_as::<_, (String,String,String,String,i64,i64,i64)>("SELECT s.session_id,u.username,s.source,s.user_agent,s.created_at,s.last_seen_at,s.expires_at FROM sessions s JOIN users u ON u.user_id=s.user_id WHERE s.user_id=? AND s.expires_at>? ORDER BY s.created_at DESC")
                .bind(owner).bind(unix_time()).fetch_all(&self.pool).await?
        } else {
            sqlx::query_as::<_, (String,String,String,String,i64,i64,i64)>("SELECT s.session_id,u.username,s.source,s.user_agent,s.created_at,s.last_seen_at,s.expires_at FROM sessions s JOIN users u ON u.user_id=s.user_id WHERE s.expires_at>? ORDER BY s.created_at DESC")
                .bind(unix_time()).fetch_all(&self.pool).await?
        };
        Ok(rows
            .into_iter()
            .map(
                |(
                    session_id,
                    username,
                    source,
                    user_agent,
                    created_at,
                    last_seen_at,
                    expires_at,
                )| SessionView {
                    current: session_id == current_session,
                    session_id,
                    username,
                    source,
                    user_agent,
                    created_at,
                    last_seen_at,
                    expires_at,
                },
            )
            .collect())
    }

    pub async fn revoke_session(
        &self,
        session_id: &str,
        owner: Option<&str>,
    ) -> Result<(), SecurityError> {
        let result = if let Some(owner) = owner {
            sqlx::query("DELETE FROM sessions WHERE session_id=? AND user_id=?")
                .bind(session_id)
                .bind(owner)
                .execute(&self.pool)
                .await?
        } else {
            sqlx::query("DELETE FROM sessions WHERE session_id=?")
                .bind(session_id)
                .execute(&self.pool)
                .await?
        };
        if result.rows_affected() == 0 {
            return Err(SecurityError::NotFound);
        }
        Ok(())
    }

    pub async fn audit(
        &self,
        limit: i64,
        auth_only: bool,
    ) -> Result<Vec<AuditEvent>, SecurityError> {
        let bounded = limit.clamp(1, 500);
        let rows = if auth_only {
            sqlx::query_as::<_, (String,String,String,Option<String>,Option<String>,Option<String>,String,String,String,String,Option<String>)>("SELECT event_id,request_id,occurred_at,user_id,username,role,source,operation,object,result,reason FROM audit_events WHERE operation LIKE 'auth.%' ORDER BY occurred_at DESC LIMIT ?")
                .bind(bounded).fetch_all(&self.pool).await?
        } else {
            sqlx::query_as::<_, (String,String,String,Option<String>,Option<String>,Option<String>,String,String,String,String,Option<String>)>("SELECT event_id,request_id,occurred_at,user_id,username,role,source,operation,object,result,reason FROM audit_events ORDER BY occurred_at DESC LIMIT ?")
                .bind(bounded).fetch_all(&self.pool).await?
        };
        rows.into_iter()
            .map(
                |(
                    event_id,
                    request_id,
                    occurred_at,
                    user_id,
                    username,
                    role,
                    source,
                    operation,
                    object,
                    result,
                    reason,
                )| {
                    Ok(AuditEvent {
                        event_id,
                        request_id,
                        occurred_at,
                        user_id,
                        username,
                        role: role.as_deref().map(Role::from_db).transpose()?,
                        source,
                        operation,
                        object,
                        result,
                        reason,
                    })
                },
            )
            .collect()
    }

    // These parameters intentionally match the structured audit event fields.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit(
        &self,
        request_id: &str,
        principal: Option<&Principal>,
        source: &str,
        operation: &str,
        object: &str,
        result: &str,
        reason: Option<&str>,
    ) -> Result<(), SecurityError> {
        let role = principal.map(|p| p.role.as_str());
        let user_id = principal.map(|p| p.user_id.as_str());
        let username = principal.map(|p| p.username.as_str());
        sqlx::query("INSERT INTO audit_events(event_id,request_id,user_id,username,role,source,operation,object,result,reason) VALUES(?,?,?,?,?,?,?,?,?,?)")
            .bind(random_id()).bind(request_id).bind(user_id).bind(username).bind(role).bind(source)
            .bind(operation).bind(object).bind(result).bind(reason.map(|r| r.chars().take(240).collect::<String>()))
            .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn user_count(&self) -> Result<i64, SecurityError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?)
    }
}

fn database_filename(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("sqlite://")?;
    let file = rest.split('?').next()?;
    (!file.is_empty() && file != ":memory:").then_some(file)
}

fn candidate_store_has_capacity(
    candidate_count: i64,
    stored_bytes: i64,
    incoming_bytes: usize,
) -> bool {
    let Ok(incoming_bytes) = i64::try_from(incoming_bytes) else {
        return false;
    };
    candidate_count < CONFIG_MAX_CANDIDATES
        && stored_bytes
            .checked_add(incoming_bytes)
            .is_some_and(|total| total <= CONFIG_MAX_CANDIDATE_STORAGE_BYTES)
}

fn configuration_revision_store_has_capacity_with_incoming(
    revision_count: i64,
    stored_bytes: i64,
    incoming_bytes: usize,
) -> bool {
    let Ok(incoming_bytes) = i64::try_from(incoming_bytes) else {
        return false;
    };
    (0..CONFIG_MAX_REVISIONS).contains(&revision_count)
        && (0..=CONFIG_MAX_REVISION_STORAGE_BYTES).contains(&stored_bytes)
        && stored_bytes
            .checked_add(incoming_bytes)
            .is_some_and(|total| total <= CONFIG_MAX_REVISION_STORAGE_BYTES)
}

#[derive(Debug)]
pub enum LoginError {
    RateLimited,
    Security(SecurityError),
}

impl From<SecurityError> for LoginError {
    fn from(error: SecurityError) -> Self {
        Self::Security(error)
    }
}

async fn ensure_another_super_admin(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    current_id: &str,
) -> Result<(), SecurityError> {
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users WHERE role='super_admin' AND enabled=1 AND user_id<>?",
    )
    .bind(current_id)
    .fetch_one(&mut **tx)
    .await?;
    if others == 0 {
        Err(SecurityError::LastSuperAdmin)
    } else {
        Ok(())
    }
}

fn validate_credentials(username: &str, password: &str) -> Result<(), SecurityError> {
    let name = username.trim();
    if name.len() < 3
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(SecurityError::InvalidInput);
    }
    validate_password(password)
}

fn validate_password(password: &str) -> Result<(), SecurityError> {
    let chars = password.chars().count();
    if !(14..=256).contains(&chars) {
        return Err(SecurityError::InvalidInput);
    }
    Ok(())
}

fn password_hash(password: &str) -> Result<String, SecurityError> {
    let salt = argon2::password_hash::SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| SecurityError::Password)
}

fn password_verify(password: &str, encoded: &str) -> Result<bool, SecurityError> {
    let parsed = PasswordHash::new(encoded).map_err(|_| SecurityError::Password)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

fn verify_dummy(password: &str) -> Result<(), SecurityError> {
    use std::sync::OnceLock;
    static DUMMY: OnceLock<Result<String, ()>> = OnceLock::new();
    let hash = DUMMY
        .get_or_init(|| password_hash(&random_secret()).map_err(|_| ()))
        .as_ref()
        .map_err(|_| SecurityError::Password)?;
    let _ = password_verify(password, hash)?;
    Ok(())
}

fn random_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn token_hash(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}
fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}
pub fn unix_time_public() -> i64 {
    unix_time()
}
pub fn new_request_id() -> String {
    random_id()
}
fn safe_user_agent(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    fn test_password() -> &'static str {
        static PASSWORD: OnceLock<String> = OnceLock::new();
        PASSWORD.get_or_init(random_secret)
    }

    fn replacement_password() -> &'static str {
        static PASSWORD: OnceLock<String> = OnceLock::new();
        PASSWORD.get_or_init(random_secret)
    }

    fn wrong_test_password() -> &'static str {
        static PASSWORD: OnceLock<String> = OnceLock::new();
        PASSWORD.get_or_init(random_secret)
    }

    async fn store() -> SecurityStore {
        SecurityStore::connect("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn candidates_are_bounded_revision_checked_and_digest_verified() {
        let store = store().await;
        assert_eq!(
            store.configuration_running_state().await.unwrap(),
            ConfigurationRunningState {
                state: "not_adopted".into(),
                revision: None,
            }
        );
        let model = ConfigDocument::default();
        let principal = Principal {
            user_id: "test-user".into(),
            username: "operator".into(),
            role: Role::SuperAdmin,
        };
        let candidate = store
            .create_configuration_candidate(&model, None, &principal, "request-1", "local-test")
            .await
            .unwrap();
        assert_eq!(candidate.base_revision, None);
        assert_eq!(candidate.model_digest, model.digest().unwrap());
        assert_eq!(candidate.model, model);
        assert_eq!(candidate.state, "draft");
        assert!(candidate.validation.is_none());

        let stale = store
            .create_configuration_candidate(&model, Some(1), &principal, "request-2", "local-test")
            .await;
        assert!(matches!(
            stale,
            Err(SecurityError::StaleConfigurationRevision)
        ));
        assert_eq!(
            store.configuration_candidates(10, 0).await.unwrap().len(),
            1
        );
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE operation='configuration.candidate.create'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(audit_count, 1);
    }

    #[tokio::test]
    async fn candidate_schema_validation_is_persisted_without_apply_state() {
        let store = store().await;
        let principal = Principal {
            user_id: "test-user".into(),
            username: "operator".into(),
            role: Role::SuperAdmin,
        };
        let candidate = store
            .create_configuration_candidate(
                &ConfigDocument::default(),
                None,
                &principal,
                "request-1",
                "local-test",
            )
            .await
            .unwrap();
        let report = ConfigDocument::default().validate();
        store
            .save_configuration_validation(
                &candidate.candidate_id,
                &report,
                &principal,
                "request-2",
                "local-test",
            )
            .await
            .unwrap();
        let loaded = store
            .configuration_candidate(&candidate.candidate_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.state, "schema_validated");
        assert_eq!(loaded.validation, Some(report));
        assert!(matches!(
            loaded.state.as_str(),
            "draft" | "schema_validated"
        ));
    }

    #[tokio::test]
    async fn desired_revision_commit_is_immutable_audited_and_never_marks_host_managed() {
        let store = store().await;
        let principal = Principal {
            user_id: "test-user".into(),
            username: "operator".into(),
            role: Role::SuperAdmin,
        };
        let first_model = ConfigDocument::default();
        let first = store
            .create_configuration_candidate(&first_model, None, &principal, "request-1", "test")
            .await
            .unwrap();
        assert!(matches!(
            store
                .commit_configuration_candidate_revision(
                    &first.candidate_id,
                    &principal,
                    "request-2",
                    "test",
                )
                .await,
            Err(SecurityError::ConfigurationNotValidated)
        ));
        store
            .save_configuration_validation(
                &first.candidate_id,
                &first_model.validate(),
                &principal,
                "request-3",
                "test",
            )
            .await
            .unwrap();
        let revision_one = store
            .commit_configuration_candidate_revision(
                &first.candidate_id,
                &principal,
                "request-4",
                "test",
            )
            .await
            .unwrap();
        assert_eq!(revision_one.revision, 1);
        assert_eq!(revision_one.parent_revision, None);
        assert_eq!(revision_one.model_digest, first_model.digest().unwrap());
        assert_eq!(
            store.configuration_running_state().await.unwrap(),
            ConfigurationRunningState {
                state: "not_adopted".into(),
                revision: None,
            }
        );
        let desired = store.configuration_desired_state().await.unwrap();
        assert_eq!(desired.revision, Some(1));
        assert_eq!(desired.status, "stored_desired_not_applied");
        assert_eq!(
            store.configuration_revision_document(1).await.unwrap(),
            Some(first_model.clone())
        );
        assert_eq!(
            store
                .commit_configuration_candidate_revision(
                    &first.candidate_id,
                    &principal,
                    "request-5",
                    "test",
                )
                .await
                .unwrap(),
            revision_one
        );
        assert!(
            sqlx::query("UPDATE configuration_revisions SET model_digest=? WHERE revision_id=1")
                .bind("0".repeat(64))
                .execute(store.pool())
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM configuration_revisions WHERE revision_id=1")
                .execute(store.pool())
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM configuration_candidates WHERE candidate_id=?")
                .bind(&first.candidate_id)
                .execute(store.pool())
                .await
                .is_err()
        );
        assert!(
            sqlx::query("UPDATE configuration_candidates SET model_digest=? WHERE candidate_id=?")
                .bind("0".repeat(64))
                .bind(&first.candidate_id)
                .execute(store.pool())
                .await
                .is_err()
        );
        assert!(matches!(
            store
                .save_configuration_validation(
                    &first.candidate_id,
                    &first_model.validate(),
                    &principal,
                    "request-6",
                    "test",
                )
                .await,
            Err(SecurityError::ConfigurationCandidateImmutable)
        ));

        let second_model = ConfigDocument {
            schema_version: 1,
            objects: vec![lsg_core::ConfigObject::AddressGroup {
                id: "office-net".into(),
                name: "Office".into(),
                entries: vec![lsg_core::IpPrefix {
                    address: "192.0.2.0".into(),
                    prefix_length: 24,
                }],
            }],
        };
        let second = store
            .create_configuration_candidate(&second_model, Some(1), &principal, "request-7", "test")
            .await
            .unwrap();
        let competing = store
            .create_configuration_candidate(
                &second_model,
                Some(1),
                &principal,
                "request-7b",
                "test",
            )
            .await
            .unwrap();
        store
            .save_configuration_validation(
                &second.candidate_id,
                &second_model.validate(),
                &principal,
                "request-8",
                "test",
            )
            .await
            .unwrap();
        store
            .save_configuration_validation(
                &competing.candidate_id,
                &second_model.validate(),
                &principal,
                "request-8b",
                "test",
            )
            .await
            .unwrap();
        let revision_two = store
            .commit_configuration_candidate_revision(
                &second.candidate_id,
                &principal,
                "request-9",
                "test",
            )
            .await
            .unwrap();
        assert_eq!(revision_two.parent_revision, Some(1));
        assert_eq!(revision_two.revision, 2);
        assert!(matches!(
            store
                .commit_configuration_candidate_revision(
                    &competing.candidate_id,
                    &principal,
                    "request-competing-commit",
                    "test",
                )
                .await,
            Err(SecurityError::StaleConfigurationRevision)
        ));
        assert_eq!(
            store.configuration_desired_state().await.unwrap().revision,
            Some(2)
        );
        assert_eq!(
            store.configuration_running_state().await.unwrap().state,
            "not_adopted"
        );
        let stale = store
            .create_configuration_candidate(
                &first_model,
                Some(1),
                &principal,
                "request-stale",
                "test",
            )
            .await;
        assert!(matches!(
            stale,
            Err(SecurityError::StaleConfigurationRevision)
        ));
    }

    #[tokio::test]
    async fn desired_revision_commit_rolls_back_when_audit_storage_fails() {
        let store = store().await;
        let principal = Principal {
            user_id: "test-user".into(),
            username: "operator".into(),
            role: Role::SuperAdmin,
        };
        let model = ConfigDocument::default();
        let candidate = store
            .create_configuration_candidate(&model, None, &principal, "request-1", "test")
            .await
            .unwrap();
        store
            .save_configuration_validation(
                &candidate.candidate_id,
                &model.validate(),
                &principal,
                "request-2",
                "test",
            )
            .await
            .unwrap();
        sqlx::query("CREATE TRIGGER reject_revision_audit BEFORE INSERT ON audit_events WHEN NEW.operation='configuration.revision.commit' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            store
                .commit_configuration_candidate_revision(
                    &candidate.candidate_id,
                    &principal,
                    "request-3",
                    "test",
                )
                .await,
            Err(SecurityError::Database(_))
        ));
        assert_eq!(
            store.configuration_desired_state().await.unwrap().revision,
            None
        );
        let revision_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM configuration_revisions")
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(revision_count, 0);
        assert_eq!(
            store
                .configuration_candidate(&candidate.candidate_id)
                .await
                .unwrap()
                .unwrap()
                .committed_revision,
            None
        );
    }

    #[test]
    fn revision_history_capacity_is_bounded() {
        assert!(configuration_revision_store_has_capacity_with_incoming(
            999,
            256 * 1024 * 1024 - 1,
            1,
        ));
        assert!(!configuration_revision_store_has_capacity_with_incoming(
            1_000, 0, 1
        ));
        assert!(!configuration_revision_store_has_capacity_with_incoming(
            0,
            256 * 1024 * 1024,
            1,
        ));
        assert!(!configuration_revision_store_has_capacity_with_incoming(
            0, -1, 1
        ));
        assert!(!configuration_revision_store_has_capacity_with_incoming(
            0,
            0,
            usize::MAX
        ));
    }

    #[tokio::test]
    async fn candidate_write_rolls_back_when_atomic_audit_insert_fails() {
        let store = store().await;
        let principal = Principal {
            user_id: "test-user".into(),
            username: "operator".into(),
            role: Role::SuperAdmin,
        };
        sqlx::query("CREATE TRIGGER reject_configuration_audit BEFORE INSERT ON audit_events WHEN NEW.operation='configuration.candidate.create' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END")
            .execute(store.pool())
            .await
            .unwrap();
        let result = store
            .create_configuration_candidate(
                &ConfigDocument::default(),
                None,
                &principal,
                "request-failed",
                "local-test",
            )
            .await;
        assert!(matches!(result, Err(SecurityError::Database(_))));
        assert!(
            store
                .configuration_candidates(10, 0)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn candidate_store_capacity_is_bounded_by_count_and_total_bytes() {
        assert!(candidate_store_has_capacity(
            99,
            63 * 1024 * 1024,
            1024 * 1024
        ));
        assert!(!candidate_store_has_capacity(100, 0, 1));
        assert!(!candidate_store_has_capacity(0, 64 * 1024 * 1024, 1));
        assert!(!candidate_store_has_capacity(0, i64::MAX, 1));
        assert!(!candidate_store_has_capacity(0, 0, usize::MAX));
    }

    #[tokio::test]
    async fn full_candidate_store_rejects_new_drafts_without_partial_audit() {
        let store = store().await;
        let principal = Principal {
            user_id: "test-user".into(),
            username: "operator".into(),
            role: Role::SuperAdmin,
        };
        let model = ConfigDocument::default();
        for index in 0..CONFIG_MAX_CANDIDATES {
            store
                .create_configuration_candidate(
                    &model,
                    None,
                    &principal,
                    &format!("request-{index}"),
                    "local-test",
                )
                .await
                .unwrap();
        }
        assert!(matches!(
            store
                .create_configuration_candidate(&model, None, &principal, "overflow", "local-test")
                .await,
            Err(SecurityError::ConfigurationStoreFull)
        ));
        assert_eq!(
            store.configuration_candidates(100, 0).await.unwrap().len(),
            100
        );
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE operation='configuration.candidate.create'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(audit_count, 100);
    }

    #[tokio::test]
    async fn initial_admin_is_explicit_unique_and_password_is_argon2id() {
        let db = store().await;
        assert_eq!(db.user_count().await.unwrap(), 0);
        db.initialize_admin("owner", test_password()).await.unwrap();
        assert!(matches!(
            db.initialize_admin("second", test_password()).await,
            Err(SecurityError::AlreadyInitialized)
        ));
        let encoded: String = sqlx::query_scalar("SELECT password_hash FROM users")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert!(encoded.starts_with("$argon2id$v=19$"));
        assert!(!encoded.contains(test_password()));
    }

    #[tokio::test]
    async fn successful_login_issues_rotated_opaque_session_and_csrf_tokens() {
        let db = store().await;
        db.initialize_admin("owner", test_password()).await.unwrap();
        let one = db
            .login("owner", test_password(), "127.0.0.1", "test")
            .await
            .unwrap()
            .unwrap();
        let two = db
            .login("owner", test_password(), "127.0.0.1", "test")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(one.token, two.token);
        assert_ne!(one.session_id, two.session_id);
        assert_ne!(one.csrf_token, two.csrf_token);
        assert_eq!(
            db.principal_for_token(&one.token)
                .await
                .unwrap()
                .unwrap()
                .0
                .role,
            Role::SuperAdmin
        );
        assert!(SecurityStore::verify_csrf(&one.csrf_token, &one.csrf_token));
        assert!(!SecurityStore::verify_csrf(
            &one.csrf_token,
            &two.csrf_token
        ));
    }

    #[tokio::test]
    async fn session_absolute_and_idle_expiry_and_logout_are_server_enforced() {
        let db = store().await;
        db.initialize_admin("owner", test_password()).await.unwrap();
        let grant = db
            .login("owner", test_password(), "local", "test")
            .await
            .unwrap()
            .unwrap();
        db.logout(&grant.session_id).await.unwrap();
        assert!(
            db.principal_for_token(&grant.token)
                .await
                .unwrap()
                .is_none()
        );
        let expired = db
            .login("owner", test_password(), "local", "test")
            .await
            .unwrap()
            .unwrap();
        sqlx::query("UPDATE sessions SET last_seen_at=? WHERE session_id=?")
            .bind(unix_time() - SESSION_IDLE_TTL_SECS - 1)
            .bind(&expired.session_id)
            .execute(db.pool())
            .await
            .unwrap();
        assert!(
            db.principal_for_token(&expired.token)
                .await
                .unwrap()
                .is_none()
        );
        let absolute_expired = db
            .login("owner", test_password(), "local", "test")
            .await
            .unwrap()
            .unwrap();
        sqlx::query("UPDATE sessions SET expires_at=? WHERE session_id=?")
            .bind(unix_time() - 1)
            .bind(&absolute_expired.session_id)
            .execute(db.pool())
            .await
            .unwrap();
        assert!(
            db.principal_for_token(&absolute_expired.token)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn disabling_non_admin_revokes_their_sessions_and_ownership_is_scoped() {
        let db = store().await;
        db.initialize_admin("owner", test_password()).await.unwrap();
        let user = db
            .create_user("viewer", test_password(), Role::ReadOnly)
            .await
            .unwrap();
        let grant = db
            .login("viewer", test_password(), "local", "test")
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            db.revoke_session(&grant.session_id, Some("other-user"))
                .await,
            Err(SecurityError::NotFound)
        ));
        db.set_enabled(&user.user_id, false).await.unwrap();
        assert!(
            db.principal_for_token(&grant.token)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            db.login("viewer", test_password(), "local", "test")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn persistent_database_files_are_private() {
        let directory = tempfile::tempdir().unwrap();
        let db_path = directory.path().join("private.sqlite3");
        let url = format!("sqlite://{}", db_path.display());
        let db = SecurityStore::connect(&url).await.unwrap();
        db.initialize_admin("owner", test_password()).await.unwrap();
        let metadata = std::fs::metadata(&db_path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn brute_force_limiter_and_disabled_account_deny_login() {
        let db = store().await;
        db.initialize_admin("owner", test_password()).await.unwrap();
        for i in 0..LOGIN_ATTEMPT_LIMIT {
            assert!(
                db.login(
                    "owner",
                    wrong_test_password(),
                    &format!("source{i}"),
                    "test"
                )
                .await
                .unwrap()
                .is_none()
            );
        }
        for _ in 0..LOGIN_ATTEMPT_LIMIT {
            let _ = db
                .login("owner", wrong_test_password(), "127.0.0.1", "test")
                .await
                .unwrap();
        }
        assert!(matches!(
            db.login("owner", test_password(), "127.0.0.1", "test")
                .await,
            Err(LoginError::RateLimited)
        ));

        let other = store().await;
        other
            .initialize_admin("owner", test_password())
            .await
            .unwrap();
        for index in 0..LOGIN_SOURCE_ATTEMPT_LIMIT {
            other
                .reserve_login_attempt(&format!("unknown{index}"), "127.0.0.1", unix_time())
                .await
                .unwrap();
        }
        assert!(matches!(
            other
                .login("owner", test_password(), "127.0.0.1", "test")
                .await,
            Err(LoginError::RateLimited)
        ));
    }

    #[tokio::test]
    async fn concurrent_login_attempts_cannot_race_past_the_rate_limit() {
        let db = store().await;
        db.initialize_admin("owner", test_password()).await.unwrap();
        let mut attempts = Vec::new();
        for _ in 0..8 {
            let db = db.clone();
            attempts.push(tokio::spawn(async move {
                db.login("owner", wrong_test_password(), "127.0.0.1", "test")
                    .await
            }));
        }
        let mut rejected_credentials = 0;
        let mut rate_limited = 0;
        for attempt in attempts {
            match attempt.await.unwrap() {
                Ok(None) => rejected_credentials += 1,
                Ok(Some(_)) => panic!("wrong credentials unexpectedly authenticated"),
                Err(LoginError::RateLimited) => rate_limited += 1,
                Err(LoginError::Security(_)) => panic!("database error during rate limit test"),
            }
        }
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM login_attempts WHERE username_key='owner' AND source='127.0.0.1'",
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert_eq!(rows, LOGIN_ATTEMPT_LIMIT);
        assert_eq!(rejected_credentials, LOGIN_ATTEMPT_LIMIT as usize);
        assert_eq!(rate_limited, 3);
    }

    #[tokio::test]
    async fn password_change_revokes_every_session_and_last_admin_is_protected() {
        let db = store().await;
        db.initialize_admin("owner", test_password()).await.unwrap();
        let user = db.list_users().await.unwrap().remove(0);
        let one = db
            .login("owner", test_password(), "local", "test")
            .await
            .unwrap()
            .unwrap();
        let two = db
            .login("owner", test_password(), "local", "test")
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            db.set_enabled(&user.user_id, false).await,
            Err(SecurityError::LastSuperAdmin)
        ));
        assert!(matches!(
            db.set_role(&user.user_id, Role::ReadOnly).await,
            Err(SecurityError::LastSuperAdmin)
        ));
        db.change_password(&user.user_id, test_password(), replacement_password())
            .await
            .unwrap();
        assert!(db.principal_for_token(&one.token).await.unwrap().is_none());
        assert!(db.principal_for_token(&two.token).await.unwrap().is_none());
        assert!(
            db.login("owner", replacement_password(), "local", "test")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn role_permission_matrix_defaults_to_no_unknown_permission() {
        assert_eq!(Permission::ALL.len(), 19);
        for role in Role::ALL {
            assert!(role.permissions().len() <= Permission::ALL.len());
        }
        assert!(
            !Role::ReadOnly
                .permissions()
                .contains(&Permission::UsersCreate)
        );
        assert!(
            Role::SecurityAuditor
                .permissions()
                .contains(&Permission::AuditView)
        );
        assert!(
            !Role::FirewallAdmin
                .permissions()
                .contains(&Permission::UsersLock)
        );
    }
}
