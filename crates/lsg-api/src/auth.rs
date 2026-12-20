use axum::{
    Json, Router,
    extract::{Extension, Path, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use lsg_security::{
    AuditEvent, LoginError, Permission, Principal, Role, SecurityError, SecurityStore, SessionView,
    UserView,
};
use serde::{Deserialize, Serialize};

use crate::{AppState, RequestMeta};

#[derive(Clone)]
pub(crate) struct AuthContext {
    pub principal: Principal,
    pub session_id: String,
    pub csrf_token: String,
}

#[derive(Serialize)]
struct ApiError {
    code: &'static str,
    message: &'static str,
}

#[derive(Serialize)]
struct AuthResponse {
    authenticated: bool,
    user: Principal,
    permissions: Vec<&'static str>,
    csrf_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUser {
    username: String,
    password: String,
    role: Role,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateUser {
    role: Option<Role>,
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePassword {
    current_password: String,
    new_password: String,
}

#[derive(Serialize)]
struct UserList {
    users: Vec<UserView>,
}

#[derive(Serialize)]
struct RoleList {
    roles: Vec<RoleInfo>,
}

#[derive(Serialize)]
struct RoleInfo {
    role: Role,
    label: &'static str,
    permissions: Vec<&'static str>,
}

#[derive(Serialize)]
struct SessionList {
    sessions: Vec<SessionView>,
}

#[derive(Serialize)]
struct AuditList {
    events: Vec<AuditEvent>,
}

#[derive(Serialize)]
struct SetupStatus {
    initialized: bool,
    instruction: &'static str,
}

pub(crate) fn public_router() -> Router<AppState> {
    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/setup-status", get(setup_status))
}

pub(crate) fn protected_router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/auth/me", get(me))
        .route("/auth/logout", post(logout))
        .route("/auth/password", post(change_password))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{user_id}", patch(update_user))
        .route("/roles", get(list_roles))
        .route("/sessions", get(list_sessions))
        .route(
            "/sessions/{session_id}",
            axum::routing::delete(revoke_session),
        )
        .route("/audit", get(audit_log))
        .route("/auth-logs", get(auth_log))
        .route_layer(axum::middleware::from_fn_with_state(state, require_session))
}

pub(crate) async fn require_session(
    State(state): State<AppState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let secure = request
        .extensions()
        .get::<RequestMeta>()
        .is_some_and(|meta| meta.secure);
    let Some(token) = session_cookie(request.headers(), secure) else {
        return unauthorized();
    };
    let loaded = match state.security.principal_for_token(&token).await {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let Some((principal, session_id, csrf_token)) = loaded else {
        return unauthorized();
    };

    let method = request.method().clone();
    if !matches!(
        method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    ) {
        let supplied = request
            .headers()
            .get("x-csrf-token")
            .and_then(|h| h.to_str().ok());
        if !supplied.is_some_and(|value| SecurityStore::verify_csrf(&csrf_token, value)) {
            let meta = request
                .extensions()
                .get::<RequestMeta>()
                .cloned()
                .unwrap_or_default();
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&principal),
                    &meta.source,
                    "security.csrf.reject",
                    request.uri().path(),
                    "denied",
                    Some("missing_or_invalid_csrf_token"),
                )
                .await;
            return api_error(
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                "Запрос отклонён: CSRF-токен отсутствует или неверен",
            );
        }
    }
    request.extensions_mut().insert(AuthContext {
        principal,
        session_id,
        csrf_token,
    });
    next.run(request).await
}

async fn setup_status(State(state): State<AppState>) -> Result<Json<SetupStatus>, Response> {
    let initialized = state
        .security
        .user_count()
        .await
        .map_err(|_| internal_error())?
        > 0;
    Ok(Json(SetupStatus {
        initialized,
        instruction: "Создайте первую учётную запись локально командой lsgctl admin init.",
    }))
}

async fn login(
    State(state): State<AppState>,
    Extension(meta): Extension<RequestMeta>,
    headers: axum::http::HeaderMap,
    Json(input): Json<LoginRequest>,
) -> Result<Response, Response> {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let result = state
        .security
        .login(&input.username, &input.password, &meta.source, user_agent)
        .await;
    let grant = match result {
        Ok(Some(grant)) => grant,
        Ok(None) => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    None,
                    &meta.source,
                    "auth.login.failure",
                    "credential_check",
                    "failure",
                    Some("invalid_credentials_or_disabled_account"),
                )
                .await;
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "Имя пользователя или пароль неверны",
            ));
        }
        Err(LoginError::RateLimited) => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    None,
                    &meta.source,
                    "auth.login.rate_limited",
                    "credential_check",
                    "denied",
                    Some("rate_limit_exceeded"),
                )
                .await;
            return Err(api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "login_rate_limited",
                "Слишком много попыток входа; попробуйте позже",
            ));
        }
        Err(LoginError::Security(_)) => return Err(internal_error()),
    };
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&grant.principal),
            &meta.source,
            "auth.login.success",
            "session",
            "success",
            None,
        )
        .await;
    let mut response = Json(AuthResponse {
        authenticated: true,
        permissions: grant
            .principal
            .role
            .permissions()
            .iter()
            .map(|p| p.as_str())
            .collect(),
        user: grant.principal,
        csrf_token: grant.csrf_token,
    })
    .into_response();
    let cookie = session_cookie_header(
        &grant.token,
        meta.secure,
        Some(
            grant
                .expires_at
                .saturating_sub(lsg_security::unix_time_public()),
        ),
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    Ok(response)
}

async fn me(Extension(context): Extension<AuthContext>) -> Json<AuthResponse> {
    Json(AuthResponse {
        authenticated: true,
        permissions: context
            .principal
            .role
            .permissions()
            .iter()
            .map(|p| p.as_str())
            .collect(),
        user: context.principal,
        csrf_token: context.csrf_token,
    })
}

async fn logout(
    State(state): State<AppState>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Response, Response> {
    state
        .security
        .logout(&context.session_id)
        .await
        .map_err(|_| internal_error())?;
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&context.principal),
            &meta.source,
            "auth.logout",
            "session",
            "success",
            None,
        )
        .await;
    let mut response = Json(serde_json::json!({"logged_out": true})).into_response();
    if let Ok(value) = HeaderValue::from_str(&clear_cookie(meta.secure)) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    Ok(response)
}

async fn change_password(
    State(state): State<AppState>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Json(input): Json<ChangePassword>,
) -> Result<Response, Response> {
    match state
        .security
        .change_password(
            &context.principal.user_id,
            &input.current_password,
            &input.new_password,
        )
        .await
    {
        Ok(()) => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    "auth.password.change",
                    "current_user",
                    "success",
                    None,
                )
                .await;
            let mut response = Json(serde_json::json!({"changed": true, "sessions_revoked": true}))
                .into_response();
            if let Ok(value) = HeaderValue::from_str(&clear_cookie(meta.secure)) {
                response.headers_mut().insert(header::SET_COOKIE, value);
            }
            Ok(response)
        }
        Err(SecurityError::InvalidCurrentPassword) => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    "auth.password.change",
                    "current_user",
                    "failure",
                    Some("current_password_invalid"),
                )
                .await;
            Err(api_error(
                StatusCode::UNAUTHORIZED,
                "current_password_invalid",
                "Текущий пароль неверен",
            ))
        }
        Err(SecurityError::InvalidInput) => Err(api_error(
            StatusCode::BAD_REQUEST,
            "password_policy_rejected",
            "Новый пароль должен содержать от 14 до 256 символов",
        )),
        Err(_) => Err(internal_error()),
    }
}

async fn list_users(
    State(state): State<AppState>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<UserList>, Response> {
    authorize(
        &state,
        &context.principal,
        &meta,
        Permission::UsersView,
        "users",
    )
    .await?;
    Ok(Json(UserList {
        users: state
            .security
            .list_users()
            .await
            .map_err(|_| internal_error())?,
    }))
}

async fn create_user(
    State(state): State<AppState>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Json(input): Json<CreateUser>,
) -> Result<(StatusCode, Json<UserView>), Response> {
    authorize(
        &state,
        &context.principal,
        &meta,
        Permission::UsersCreate,
        "users",
    )
    .await?;
    let created = state
        .security
        .create_user(&input.username, &input.password, input.role)
        .await
        .map_err(|error| match error {
            SecurityError::InvalidInput => api_error(
                StatusCode::BAD_REQUEST,
                "user_input_rejected",
                "Имя пользователя или пароль не соответствует требованиям",
            ),
            SecurityError::Database(_) => api_error(
                StatusCode::CONFLICT,
                "user_conflict",
                "Пользователь уже существует",
            ),
            _ => internal_error(),
        })?;
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&context.principal),
            &meta.source,
            "users.create",
            &created.user_id,
            "success",
            None,
        )
        .await;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn update_user(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
    Json(input): Json<UpdateUser>,
) -> Result<Json<UserView>, Response> {
    if input.role.is_some() == input.enabled.is_some() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "single_update_required",
            "За один запрос можно изменить либо роль, либо состояние учётной записи",
        ));
    }
    let target = safe_path_id(&user_id)?;
    let changed = if let Some(role) = input.role {
        authorize(
            &state,
            &context.principal,
            &meta,
            Permission::RolesAssign,
            "user_role",
        )
        .await?;
        state
            .security
            .set_role(&user_id, role)
            .await
            .map_err(map_user_update_error)?
    } else {
        authorize(
            &state,
            &context.principal,
            &meta,
            Permission::UsersLock,
            "user_enabled",
        )
        .await?;
        state
            .security
            .set_enabled(&user_id, input.enabled.unwrap_or(true))
            .await
            .map_err(map_user_update_error)?
    };
    let operation = if input.role.is_some() {
        "users.role.assign"
    } else {
        "users.account.change"
    };
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&context.principal),
            &meta.source,
            operation,
            &target,
            "success",
            None,
        )
        .await;
    Ok(Json(changed))
}

fn map_user_update_error(error: SecurityError) -> Response {
    match error {
        SecurityError::NotFound => api_error(
            StatusCode::NOT_FOUND,
            "user_not_found",
            "Учётная запись не найдена",
        ),
        SecurityError::LastSuperAdmin => api_error(
            StatusCode::CONFLICT,
            "last_superadmin",
            "Нельзя заблокировать или понизить последнего активного SuperAdmin",
        ),
        _ => internal_error(),
    }
}

async fn list_roles(
    State(state): State<AppState>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<RoleList>, Response> {
    authorize(
        &state,
        &context.principal,
        &meta,
        Permission::RolesView,
        "roles",
    )
    .await?;
    Ok(Json(RoleList {
        roles: Role::ALL
            .into_iter()
            .map(|role| RoleInfo {
                role,
                label: role.label(),
                permissions: role.permissions().iter().map(|p| p.as_str()).collect(),
            })
            .collect(),
    }))
}

async fn list_sessions(
    State(state): State<AppState>,
    Extension(context): Extension<AuthContext>,
) -> Result<Json<SessionList>, Response> {
    let owner = (!context.principal.allows(Permission::SessionsView))
        .then_some(context.principal.user_id.as_str());
    Ok(Json(SessionList {
        sessions: state
            .security
            .sessions(owner, &context.session_id)
            .await
            .map_err(|_| internal_error())?,
    }))
}

async fn revoke_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Response, Response> {
    let session_id = safe_path_id(&session_id)?;
    let attempt = state
        .security
        .revoke_session(&session_id, Some(&context.principal.user_id))
        .await;
    if matches!(attempt, Err(SecurityError::NotFound)) {
        if !context.principal.allows(Permission::SessionsRevoke) {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    "rbac.deny",
                    "sessions.revoke",
                    "denied",
                    Some("permission_denied_or_object_out_of_scope"),
                )
                .await;
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "Недостаточно прав",
            ));
        }
        state
            .security
            .revoke_session(&session_id, None)
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "session_not_found",
                    "Сессия не найдена",
                )
            })?;
    } else {
        attempt.map_err(|_| {
            api_error(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "Сессия не найдена",
            )
        })?;
    }
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&context.principal),
            &meta.source,
            "sessions.revoke",
            "session",
            "success",
            None,
        )
        .await;
    let response = Json(serde_json::json!({"revoked": true})).into_response();
    if session_id == context.session_id {
        let mut response = response;
        if let Ok(value) = HeaderValue::from_str(&clear_cookie(meta.secure)) {
            response.headers_mut().insert(header::SET_COOKIE, value);
        }
        return Ok(response);
    }
    Ok(response)
}

async fn audit_log(
    State(state): State<AppState>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<AuditList>, Response> {
    authorize(
        &state,
        &context.principal,
        &meta,
        Permission::AuditView,
        "audit",
    )
    .await?;
    Ok(Json(AuditList {
        events: state
            .security
            .audit(200, false)
            .await
            .map_err(|_| internal_error())?,
    }))
}

async fn auth_log(
    State(state): State<AppState>,
    Extension(context): Extension<AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<AuditList>, Response> {
    authorize(
        &state,
        &context.principal,
        &meta,
        Permission::AuthLogsView,
        "auth_logs",
    )
    .await?;
    Ok(Json(AuditList {
        events: state
            .security
            .audit(200, true)
            .await
            .map_err(|_| internal_error())?,
    }))
}

pub(crate) async fn authorize(
    state: &AppState,
    principal: &Principal,
    meta: &RequestMeta,
    permission: Permission,
    object: &str,
) -> Result<(), Response> {
    if principal.allows(permission) {
        return Ok(());
    }
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(principal),
            &meta.source,
            "rbac.deny",
            object,
            "denied",
            Some(permission.as_str()),
        )
        .await;
    Err(api_error(
        StatusCode::FORBIDDEN,
        "permission_denied",
        "Недостаточно прав",
    ))
}

pub(crate) fn session_cookie(headers: &axum::http::HeaderMap, secure: bool) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name
                == if secure {
                    "__Host-lsg_session"
                } else {
                    "lsg_session"
                })
            .then(|| value.to_owned())
            .filter(|v| !v.is_empty() && v.len() <= 100)
        })
}

fn session_cookie_header(token: &str, secure: bool, max_age: Option<i64>) -> String {
    let name = if secure {
        "__Host-lsg_session"
    } else {
        "lsg_session"
    };
    let secure_attribute = if secure { "; Secure" } else { "" };
    let age = max_age
        .unwrap_or(lsg_security::SESSION_ABSOLUTE_TTL_SECS)
        .clamp(0, lsg_security::SESSION_ABSOLUTE_TTL_SECS);
    format!("{name}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure_attribute}")
}

fn clear_cookie(secure: bool) -> String {
    let name = if secure {
        "__Host-lsg_session"
    } else {
        "lsg_session"
    };
    let secure_attribute = if secure { "; Secure" } else { "" };
    format!("{name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure_attribute}")
}

fn safe_path_id(id: &str) -> Result<String, Response> {
    if id.is_empty()
        || id.len() > 80
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_object_id",
            "Идентификатор объекта некорректен",
        ));
    }
    Ok(id.to_owned())
}

fn unauthorized() -> Response {
    api_error(
        StatusCode::UNAUTHORIZED,
        "authentication_required",
        "Требуется вход в LSG",
    )
}
pub(crate) fn internal_error() -> Response {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "Внутренняя ошибка; чувствительные данные не раскрываются",
    )
}

pub(crate) fn api_error(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (status, Json(ApiError { code, message })).into_response()
}
