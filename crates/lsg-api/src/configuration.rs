use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use lsg_core::{CONFIG_MAX_ENCODED_BYTES, ChangeSetPreview, ConfigDocument, ConfigValidation};
use lsg_security::{
    ConfigurationCandidate, ConfigurationCandidateSummary, ConfigurationDesiredState,
    ConfigurationRevision, Permission, Role, SecurityError,
};
use serde::{Deserialize, Serialize};

use crate::{AppState, RequestMeta, auth};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCandidate {
    expected_base_revision: Option<i64>,
    model: ConfigDocument,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateQuery {
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
}

#[derive(Debug, Serialize)]
struct CandidatePage {
    source: &'static str,
    limit: i64,
    offset: i64,
    items: Vec<ConfigurationCandidateSummary>,
}

#[derive(Debug, Serialize)]
struct CandidateValidationResponse {
    candidate_id: String,
    validation_scope: &'static str,
    apply_available: bool,
    validation: ConfigValidation,
}

#[derive(Debug, Serialize)]
struct RevisionCommitResponse {
    revision: ConfigurationRevision,
    state: &'static str,
    apply_available: bool,
}

fn default_limit() -> i64 {
    50
}

pub(crate) fn routes() -> Router<AppState> {
    let create = Router::new()
        .route("/configuration/candidates", post(create_candidate))
        .layer(axum::extract::DefaultBodyLimit::max(
            CONFIG_MAX_ENCODED_BYTES + 8192,
        ));
    Router::new()
        .route("/configuration/running", get(running_state))
        .route("/configuration/desired", get(desired_state))
        .route("/configuration/candidates", get(list_candidates))
        .route(
            "/configuration/candidates/{candidate_id}",
            get(get_candidate),
        )
        .route(
            "/configuration/candidates/{candidate_id}/diff",
            get(candidate_diff),
        )
        .route(
            "/configuration/candidates/{candidate_id}/validate",
            post(validate_candidate),
        )
        .route(
            "/configuration/candidates/{candidate_id}/commit",
            post(commit_candidate),
        )
        .merge(create)
}

async fn desired_state(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<ConfigurationDesiredState>, axum::response::Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigView,
        "configuration.desired.read",
    )
    .await?;
    state
        .security
        .configuration_desired_state()
        .await
        .map(Json)
        .map_err(|_| auth::internal_error())
}

async fn running_state(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<lsg_security::ConfigurationRunningState>, axum::response::Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigView,
        "configuration.running.read",
    )
    .await?;
    state
        .security
        .configuration_running_state()
        .await
        .map(Json)
        .map_err(|_| auth::internal_error())
}

async fn list_candidates(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Query(query): Query<CandidateQuery>,
) -> Result<Json<CandidatePage>, axum::response::Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigView,
        "configuration.candidates.list",
    )
    .await?;
    let limit = query.limit.clamp(1, 100);
    let offset = query.offset.clamp(0, 1_000_000);
    let items = state
        .security
        .configuration_candidates(limit, offset)
        .await
        .map_err(|_| auth::internal_error())?;
    Ok(Json(CandidatePage {
        source: "local_sqlite_candidate_store",
        limit,
        offset,
        items,
    }))
}

async fn create_candidate(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Json(input): Json<CreateCandidate>,
) -> Result<(StatusCode, Json<ConfigurationCandidateSummary>), axum::response::Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::DraftCreate,
        "configuration.candidate.create",
    )
    .await?;
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigEdit,
        "configuration.candidate.create",
    )
    .await?;
    if input
        .model
        .objects
        .iter()
        .any(|object| !role_can_edit(&context.principal.role, object))
    {
        let _ = state
            .security
            .record_audit(
                &meta.request_id,
                Some(&context.principal),
                &meta.source,
                "configuration.candidate.create",
                "candidate_model",
                "denied",
                Some("object_type_outside_role_scope"),
            )
            .await;
        return Err(auth::api_error(
            StatusCode::FORBIDDEN,
            "configuration_scope_denied",
            "Роль не может редактировать один или несколько типов объектов",
        ));
    }
    let candidate = match state
        .security
        .create_configuration_candidate(
            &input.model,
            input.expected_base_revision,
            &context.principal,
            &meta.request_id,
            &meta.source,
        )
        .await
    {
        Ok(candidate) => candidate,
        Err(SecurityError::StaleConfigurationRevision) => {
            return Err(auth::api_error(
                StatusCode::CONFLICT,
                "stale_configuration_revision",
                "Базовая ревизия изменилась; обновите состояние и создайте новый candidate",
            ));
        }
        Err(SecurityError::ConfigurationTooLarge) => {
            return Err(auth::api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "configuration_too_large",
                "Configuration candidate превышает лимит размера",
            ));
        }
        Err(SecurityError::ConfigurationStoreFull) => {
            return Err(auth::api_error(
                StatusCode::INSUFFICIENT_STORAGE,
                "configuration_store_full",
                "Локальное хранилище candidate достигло установленного лимита",
            ));
        }
        Err(_) => return Err(auth::internal_error()),
    };
    let summary = ConfigurationCandidateSummary {
        candidate_id: candidate.candidate_id,
        base_revision: candidate.base_revision,
        model_digest: candidate.model_digest,
        object_count: candidate.model.objects.len(),
        state: candidate.state,
        validation_valid: candidate.validation.map(|validation| validation.valid),
        created_at: candidate.created_at,
        updated_at: candidate.updated_at,
        committed_revision: candidate.committed_revision,
    };
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn get_candidate(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Path(candidate_id): Path<String>,
) -> Result<Json<ConfigurationCandidate>, axum::response::Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigView,
        "configuration.candidate.read",
    )
    .await?;
    load_candidate(&state, &candidate_id).await.map(Json)
}

async fn candidate_diff(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Path(candidate_id): Path<String>,
) -> Result<Json<ChangeSetPreview>, axum::response::Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigView,
        "configuration.candidate.diff",
    )
    .await?;
    let candidate = load_candidate(&state, &candidate_id).await?;
    let desired = state
        .security
        .configuration_desired_state()
        .await
        .map_err(|_| auth::internal_error())?;
    if desired.revision != candidate.base_revision {
        return Err(auth::api_error(
            StatusCode::CONFLICT,
            "stale_configuration_revision",
            "Candidate основан на другой ревизии; diff недоступен",
        ));
    }
    let base_model = match candidate.base_revision {
        Some(revision) => state
            .security
            .configuration_revision_document(revision)
            .await
            .map_err(|_| auth::internal_error())?
            .ok_or_else(auth::internal_error)?,
        None => ConfigDocument::default(),
    };
    let validation = candidate.model.validate();
    let diff = base_model.diff(&candidate.model);
    Ok(Json(ChangeSetPreview {
        candidate_id: candidate.candidate_id,
        base_revision: candidate.base_revision,
        model_digest: candidate.model_digest,
        diff,
        dependency_order: validation.dependency_order.clone(),
        validation,
        preview_only: true,
        apply_available: false,
    }))
}

async fn commit_candidate(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Path(candidate_id): Path<String>,
) -> Result<Json<RevisionCommitResponse>, axum::response::Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigEdit,
        "configuration.revision.commit",
    )
    .await?;
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigConfirm,
        "configuration.revision.commit",
    )
    .await?;
    let revision = match state
        .security
        .commit_configuration_candidate_revision(
            &candidate_id,
            &context.principal,
            &meta.request_id,
            &meta.source,
        )
        .await
    {
        Ok(revision) => revision,
        Err(SecurityError::NotFound) => {
            return Err(auth::api_error(
                StatusCode::NOT_FOUND,
                "configuration_candidate_not_found",
                "Candidate не найден",
            ));
        }
        Err(SecurityError::StaleConfigurationRevision) => {
            return Err(auth::api_error(
                StatusCode::CONFLICT,
                "stale_configuration_revision",
                "Desired revision изменилась; обновите базу candidate",
            ));
        }
        Err(SecurityError::ConfigurationNotValidated) => {
            return Err(auth::api_error(
                StatusCode::CONFLICT,
                "configuration_candidate_not_validated",
                "Для фиксации revision требуется успешная проверка схемы",
            ));
        }
        Err(SecurityError::ConfigurationRevisionStoreFull) => {
            return Err(auth::api_error(
                StatusCode::INSUFFICIENT_STORAGE,
                "configuration_revision_store_full",
                "Локальное хранилище revision history достигло установленного лимита",
            ));
        }
        Err(_) => return Err(auth::internal_error()),
    };
    Ok(Json(RevisionCommitResponse {
        revision,
        state: "stored_desired_not_applied",
        apply_available: false,
    }))
}

async fn validate_candidate(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Path(candidate_id): Path<String>,
) -> Result<Json<CandidateValidationResponse>, axum::response::Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        Permission::ConfigValidate,
        "configuration.candidate.validate",
    )
    .await?;
    let candidate = load_candidate(&state, &candidate_id).await?;
    let validation = candidate.model.validate();
    state
        .security
        .save_configuration_validation(
            &candidate_id,
            &validation,
            &context.principal,
            &meta.request_id,
            &meta.source,
        )
        .await
        .map_err(|_| auth::internal_error())?;
    Ok(Json(CandidateValidationResponse {
        candidate_id,
        validation_scope: "offline_schema_and_reference_checks_only",
        apply_available: false,
        validation,
    }))
}

async fn load_candidate(
    state: &AppState,
    candidate_id: &str,
) -> Result<ConfigurationCandidate, axum::response::Response> {
    state
        .security
        .configuration_candidate(candidate_id)
        .await
        .map_err(|_| auth::internal_error())?
        .ok_or_else(|| {
            auth::api_error(
                StatusCode::NOT_FOUND,
                "configuration_candidate_not_found",
                "Candidate не найден",
            )
        })
}

fn role_can_edit(role: &Role, object: &lsg_core::ConfigObject) -> bool {
    match role {
        Role::SuperAdmin => true,
        Role::NetworkAdmin => matches!(
            object,
            lsg_core::ConfigObject::Interface { .. }
                | lsg_core::ConfigObject::AddressGroup { .. }
                | lsg_core::ConfigObject::Route { .. }
        ),
        Role::FirewallAdmin => matches!(
            object,
            lsg_core::ConfigObject::AddressGroup { .. }
                | lsg_core::ConfigObject::FirewallRule { .. }
        ),
        Role::SecurityAuditor | Role::ReadOnly => false,
    }
}
