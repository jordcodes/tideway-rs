//! Admin impersonation for user support.
//!
//! Allows authorized administrators to temporarily act as another user
//! for debugging and support purposes, with full audit logging.
//!
//! # Features
//!
//! - Time-limited impersonation sessions
//! - Full audit trail of all impersonation activity
//! - Configurable restrictions (block destructive actions)
//! - User notification on impersonation
//! - Easy detection via token claims for UI indicators
//!
//! # Example
//!
//! ```rust,ignore
//! use tideway::auth::impersonation::{
//!     ImpersonationConfig, ImpersonationManager, ImpersonationRequestBody,
//! };
//!
//! let manager = ImpersonationManager::new(store, ImpersonationConfig::default());
//!
//! // Admin starts impersonating a user. The admin ID comes from the
//! // authenticated session, never from the request body.
//! let body: ImpersonationRequestBody = /* Json<ImpersonationRequestBody> */;
//! let session = manager.start_impersonation(body.into_request(admin.id)).await?;
//!
//! // Issue tokens with impersonation claims
//! // The access token will include impersonation info for UI detection
//!
//! // End impersonation
//! manager.end_impersonation(&session.session_id).await?;
//! ```

use crate::error::{Result, TidewayError};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};

/// Default maximum impersonation duration (1 hour).
const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(60 * 60);

/// Maximum length for impersonation reason (prevent DoS).
const MAX_REASON_LENGTH: usize = 500;

/// Configuration for impersonation behavior.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpersonationConfig {
    /// Maximum duration for an impersonation session.
    pub max_duration: Duration,
    /// Whether to notify the user when impersonation starts.
    pub notify_user: bool,
    /// Whether to notify the user when impersonation ends.
    pub notify_on_end: bool,
    /// Whether admins can impersonate other admins.
    ///
    /// Does not override [`ImpersonationStore::can_be_impersonated`]; users
    /// who opted out can never be impersonated.
    pub allow_admin_impersonation: bool,
    /// Actions blocked during impersonation.
    pub blocked_actions: Vec<BlockedAction>,
    /// Require a reason for impersonation.
    pub require_reason: bool,
}

impl Default for ImpersonationConfig {
    fn default() -> Self {
        Self {
            max_duration: DEFAULT_MAX_DURATION,
            notify_user: false,
            notify_on_end: false,
            allow_admin_impersonation: false,
            blocked_actions: vec![
                BlockedAction::DeleteAccount,
                BlockedAction::ChangePassword,
                BlockedAction::ChangeMfa,
                BlockedAction::ChangeEmail,
            ],
            require_reason: true,
        }
    }
}

impl ImpersonationConfig {
    /// Create a new config with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a strict config (notify user, all destructive actions blocked).
    #[must_use]
    pub fn strict() -> Self {
        Self {
            max_duration: Duration::from_secs(30 * 60), // 30 minutes
            notify_user: true,
            notify_on_end: true,
            allow_admin_impersonation: false,
            blocked_actions: vec![
                BlockedAction::DeleteAccount,
                BlockedAction::ChangePassword,
                BlockedAction::ChangeMfa,
                BlockedAction::ChangeEmail,
                BlockedAction::ModifyBilling,
                BlockedAction::ExportData,
            ],
            require_reason: true,
        }
    }

    /// Create a permissive config (for internal tools).
    #[must_use]
    pub fn permissive() -> Self {
        Self {
            max_duration: Duration::from_secs(4 * 60 * 60), // 4 hours
            notify_user: false,
            notify_on_end: false,
            allow_admin_impersonation: false,
            blocked_actions: vec![BlockedAction::DeleteAccount],
            require_reason: false,
        }
    }

    /// Set the maximum duration for impersonation sessions.
    #[must_use]
    pub fn max_duration(mut self, duration: Duration) -> Self {
        self.max_duration = duration;
        self
    }

    /// Set whether to notify the user when impersonation starts.
    #[must_use]
    pub fn notify_user(mut self, notify: bool) -> Self {
        self.notify_user = notify;
        self
    }

    /// Set whether to notify the user when impersonation ends.
    #[must_use]
    pub fn notify_on_end(mut self, notify: bool) -> Self {
        self.notify_on_end = notify;
        self
    }

    /// Set whether admins can impersonate other admins.
    #[must_use]
    pub fn allow_admin_impersonation(mut self, allow: bool) -> Self {
        self.allow_admin_impersonation = allow;
        self
    }

    /// Set actions blocked during impersonation.
    #[must_use]
    pub fn blocked_actions(mut self, actions: Vec<BlockedAction>) -> Self {
        self.blocked_actions = actions;
        self
    }

    /// Set whether a reason is required for impersonation.
    #[must_use]
    pub fn require_reason(mut self, require: bool) -> Self {
        self.require_reason = require;
        self
    }
}

/// Actions that can be blocked during impersonation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockedAction {
    /// Deleting the user's account.
    DeleteAccount,
    /// Changing the user's password.
    ChangePassword,
    /// Modifying MFA settings.
    ChangeMfa,
    /// Changing the user's email.
    ChangeEmail,
    /// Modifying billing/payment info.
    ModifyBilling,
    /// Exporting user data.
    ExportData,
    /// Making purchases.
    MakePurchase,
    /// Sending messages as the user.
    SendMessages,
    /// Custom blocked action.
    Custom(String),
}

impl BlockedAction {
    /// Check if an action string matches this blocked action.
    #[must_use]
    pub fn matches(&self, action: &str) -> bool {
        self.as_str() == action
    }

    /// Canonical action name used by session checks and token claims.
    fn as_str(&self) -> &str {
        match self {
            Self::DeleteAccount => "delete_account",
            Self::ChangePassword => "change_password",
            Self::ChangeMfa => "change_mfa",
            Self::ChangeEmail => "change_email",
            Self::ModifyBilling => "modify_billing",
            Self::ExportData => "export_data",
            Self::MakePurchase => "make_purchase",
            Self::SendMessages => "send_messages",
            Self::Custom(s) => s,
        }
    }
}

/// Request to start impersonation.
///
/// Intentionally not `Deserialize`: `admin_id` identifies the acting admin and
/// must come from the authenticated request context, never from client input.
/// Deserialize request bodies into [`ImpersonationRequestBody`] instead.
#[derive(Debug, Clone)]
pub struct ImpersonationRequest {
    /// The admin user ID.
    pub admin_id: String,
    /// The target user ID to impersonate.
    pub target_user_id: String,
    /// Reason for impersonation (e.g., support ticket).
    pub reason: Option<String>,
    /// Custom duration (if different from config default).
    pub duration: Option<Duration>,
}

/// Client-supplied body for starting impersonation.
///
/// Contains no actor ID; pair it with the authenticated admin's ID via
/// [`ImpersonationRequestBody::into_request`]. Unknown fields (such as a
/// smuggled `admin_id`) are rejected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImpersonationRequestBody {
    /// The target user ID to impersonate.
    pub target_user_id: String,
    /// Reason for impersonation (e.g., support ticket).
    pub reason: Option<String>,
    /// Custom duration in seconds (if different from config default).
    pub duration_secs: Option<u64>,
}

impl ImpersonationRequestBody {
    /// Build an [`ImpersonationRequest`] for the authenticated admin.
    #[must_use]
    pub fn into_request(self, admin_id: impl Into<String>) -> ImpersonationRequest {
        ImpersonationRequest {
            admin_id: admin_id.into(),
            target_user_id: self.target_user_id,
            reason: self.reason,
            duration: self.duration_secs.map(Duration::from_secs),
        }
    }
}

/// An active impersonation session.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ImpersonationSession {
    /// Unique session ID.
    pub session_id: String,
    /// The admin performing impersonation.
    pub admin_id: String,
    /// The user being impersonated.
    pub target_user_id: String,
    /// Reason for impersonation.
    pub reason: Option<String>,
    /// When impersonation started.
    pub started_at: u64,
    /// When impersonation expires.
    pub expires_at: u64,
    /// Actions blocked during this session.
    pub blocked_actions: Vec<BlockedAction>,
}

impl ImpersonationSession {
    /// Check if this session has expired.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        now >= self.expires_at
    }

    /// Check if an action is blocked in this session.
    #[must_use]
    pub fn is_action_blocked(&self, action: &str) -> bool {
        self.blocked_actions.iter().any(|b| b.matches(action))
    }

    /// Get remaining duration in seconds.
    #[must_use]
    pub fn remaining_seconds(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.expires_at.saturating_sub(now)
    }
}

/// Claims to include in tokens during impersonation.
///
/// Include these in your JWT to enable impersonation detection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImpersonationClaims {
    /// The impersonation session ID.
    pub imp_session: String,
    /// The admin performing impersonation.
    pub imp_admin: String,
    /// Actions blocked during impersonation.
    pub imp_blocked: Vec<String>,
}

impl ImpersonationClaims {
    /// Create claims from a session.
    #[must_use]
    pub fn from_session(session: &ImpersonationSession) -> Self {
        Self {
            imp_session: session.session_id.clone(),
            imp_admin: session.admin_id.clone(),
            imp_blocked: session
                .blocked_actions
                .iter()
                .map(|a| a.as_str().to_owned())
                .collect(),
        }
    }
}

/// Audit log entry for impersonation events.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ImpersonationAuditEntry {
    /// Event type.
    pub event: ImpersonationEvent,
    /// Session ID.
    pub session_id: String,
    /// Admin user ID.
    pub admin_id: String,
    /// Target user ID.
    pub target_user_id: String,
    /// Reason for impersonation.
    pub reason: Option<String>,
    /// Event timestamp.
    pub timestamp: u64,
    /// Additional metadata.
    pub metadata: Option<String>,
}

/// Types of impersonation events.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImpersonationEvent {
    /// Impersonation started.
    Started,
    /// Impersonation ended normally.
    Ended,
    /// Impersonation expired.
    Expired,
    /// Blocked action attempted.
    BlockedAttempt,
    /// Impersonation was extended.
    Extended,
}

/// Trait for impersonation storage operations.
#[async_trait]
pub trait ImpersonationStore: Send + Sync {
    /// Check if a user is an admin who can impersonate.
    async fn is_admin(&self, user_id: &str) -> Result<bool>;

    /// Check if a target user allows being impersonated (e.g. has not opted out).
    ///
    /// Always enforced, regardless of
    /// [`ImpersonationConfig::allow_admin_impersonation`]. Admin targets are
    /// checked separately via [`is_admin`](Self::is_admin), so do not return
    /// false here just because the user is an admin.
    async fn can_be_impersonated(&self, user_id: &str) -> Result<bool>;

    /// Get the target user's email for notifications.
    async fn get_user_email(&self, user_id: &str) -> Result<Option<String>>;

    /// Check if user exists.
    async fn user_exists(&self, user_id: &str) -> Result<bool>;

    /// Store a new impersonation session.
    async fn create_session(&self, session: &ImpersonationSession) -> Result<()>;

    /// Get an active impersonation session by ID.
    async fn get_session(&self, session_id: &str) -> Result<Option<ImpersonationSession>>;

    /// Get active impersonation session for a target user.
    async fn get_session_for_user(
        &self,
        target_user_id: &str,
    ) -> Result<Option<ImpersonationSession>>;

    /// Get all active sessions by an admin.
    async fn get_sessions_by_admin(&self, admin_id: &str) -> Result<Vec<ImpersonationSession>>;

    /// End an impersonation session.
    async fn end_session(&self, session_id: &str) -> Result<bool>;

    /// End all impersonation sessions for a target user.
    async fn end_sessions_for_user(&self, target_user_id: &str) -> Result<usize>;

    /// Record an audit log entry.
    async fn record_audit(&self, entry: &ImpersonationAuditEntry) -> Result<()>;

    /// Get audit log for a user (as target or admin).
    async fn get_audit_log(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ImpersonationAuditEntry>>;

    /// Send notification email to user about impersonation.
    async fn send_notification(
        &self,
        email: &str,
        admin_id: &str,
        event: &ImpersonationEvent,
    ) -> Result<()> {
        let _ = (email, admin_id, event);
        Ok(())
    }
}

/// Manager for impersonation operations.
pub struct ImpersonationManager<S: ImpersonationStore> {
    store: S,
    config: ImpersonationConfig,
}

impl<S: ImpersonationStore> ImpersonationManager<S> {
    /// Create a new impersonation manager.
    #[must_use]
    pub fn new(store: S, config: ImpersonationConfig) -> Self {
        Self { store, config }
    }

    /// Create with default configuration.
    #[must_use]
    pub fn with_defaults(store: S) -> Self {
        Self::new(store, ImpersonationConfig::default())
    }

    /// Start an impersonation session.
    pub async fn start_impersonation(
        &self,
        req: ImpersonationRequest,
    ) -> Result<ImpersonationSession> {
        // Validate reason requirement
        if self.config.require_reason && req.reason.is_none() {
            tracing::warn!(
                target: "auth.impersonation.rejected",
                admin_id = %req.admin_id,
                target_user_id = %req.target_user_id,
                reason = "no_reason_provided",
                "Impersonation rejected: reason required"
            );
            return Err(TidewayError::BadRequest(
                "Reason required for impersonation".into(),
            ));
        }

        // Check admin permissions
        if !self.store.is_admin(&req.admin_id).await? {
            tracing::warn!(
                target: "auth.impersonation.rejected",
                admin_id = %req.admin_id,
                target_user_id = %req.target_user_id,
                reason = "not_admin",
                "Impersonation rejected: user is not an admin"
            );
            return Err(TidewayError::Forbidden(
                "Only admins can impersonate users".into(),
            ));
        }

        // Check target user exists
        if !self.store.user_exists(&req.target_user_id).await? {
            tracing::warn!(
                target: "auth.impersonation.rejected",
                admin_id = %req.admin_id,
                target_user_id = %req.target_user_id,
                reason = "user_not_found",
                "Impersonation rejected: target user not found"
            );
            return Err(TidewayError::NotFound("Target user not found".into()));
        }

        // Check if target is an admin (only allowed when configured)
        if !self.config.allow_admin_impersonation
            && self.store.is_admin(&req.target_user_id).await?
        {
            tracing::warn!(
                target: "auth.impersonation.rejected",
                admin_id = %req.admin_id,
                target_user_id = %req.target_user_id,
                reason = "target_is_admin",
                "Impersonation rejected: cannot impersonate admin"
            );
            return Err(TidewayError::Forbidden(
                "Cannot impersonate admin users".into(),
            ));
        }

        // Per-user eligibility (e.g. opt-out) is always enforced
        if !self.store.can_be_impersonated(&req.target_user_id).await? {
            tracing::warn!(
                target: "auth.impersonation.rejected",
                admin_id = %req.admin_id,
                target_user_id = %req.target_user_id,
                reason = "target_opted_out",
                "Impersonation rejected: target has opted out"
            );
            return Err(TidewayError::Forbidden(
                "User has opted out of impersonation".into(),
            ));
        }

        // Cannot impersonate self
        if req.admin_id == req.target_user_id {
            tracing::warn!(
                target: "auth.impersonation.rejected",
                admin_id = %req.admin_id,
                reason = "self_impersonation",
                "Impersonation rejected: cannot impersonate self"
            );
            return Err(TidewayError::BadRequest(
                "Cannot impersonate yourself".into(),
            ));
        }

        // Check for existing session
        if let Some(existing) = self.store.get_session_for_user(&req.target_user_id).await?
            && !existing.is_expired()
        {
            tracing::warn!(
                target: "auth.impersonation.rejected",
                admin_id = %req.admin_id,
                target_user_id = %req.target_user_id,
                existing_admin = %existing.admin_id,
                reason = "already_impersonated",
                "Impersonation rejected: user already being impersonated"
            );
            return Err(TidewayError::BadRequest(
                "User is already being impersonated".into(),
            ));
        }

        // Calculate duration
        let duration = req.duration.unwrap_or(self.config.max_duration);
        let actual_duration = duration.min(self.config.max_duration);

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Truncate reason
        let reason = req.reason.map(|r| truncate_string(&r, MAX_REASON_LENGTH));

        // Create session
        let session = ImpersonationSession {
            session_id: generate_session_id(),
            admin_id: req.admin_id.clone(),
            target_user_id: req.target_user_id.clone(),
            reason: reason.clone(),
            started_at: now,
            expires_at: now + actual_duration.as_secs(),
            blocked_actions: self.config.blocked_actions.clone(),
        };

        self.store.create_session(&session).await?;

        // Record audit
        let audit = ImpersonationAuditEntry {
            event: ImpersonationEvent::Started,
            session_id: session.session_id.clone(),
            admin_id: req.admin_id.clone(),
            target_user_id: req.target_user_id.clone(),
            reason: reason.clone(),
            timestamp: now,
            metadata: None,
        };
        self.store.record_audit(&audit).await?;

        // Notify user if configured
        if self.config.notify_user
            && let Ok(Some(email)) = self.store.get_user_email(&req.target_user_id).await
        {
            let _ = self
                .store
                .send_notification(&email, &req.admin_id, &ImpersonationEvent::Started)
                .await;
        }

        tracing::info!(
            target: "auth.impersonation.started",
            session_id = %session.session_id,
            admin_id = %req.admin_id,
            target_user_id = %req.target_user_id,
            duration_secs = actual_duration.as_secs(),
            reason = reason.as_deref().unwrap_or("none"),
            "Impersonation session started"
        );

        Ok(session)
    }

    /// End an impersonation session.
    pub async fn end_impersonation(&self, session_id: &str) -> Result<()> {
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| TidewayError::NotFound("Impersonation session not found".into()))?;

        self.store.end_session(session_id).await?;

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Record audit
        let audit = ImpersonationAuditEntry {
            event: ImpersonationEvent::Ended,
            session_id: session_id.to_string(),
            admin_id: session.admin_id.clone(),
            target_user_id: session.target_user_id.clone(),
            reason: session.reason.clone(),
            timestamp: now,
            metadata: None,
        };
        self.store.record_audit(&audit).await?;

        // Notify user if configured
        if self.config.notify_on_end
            && let Ok(Some(email)) = self.store.get_user_email(&session.target_user_id).await
        {
            let _ = self
                .store
                .send_notification(&email, &session.admin_id, &ImpersonationEvent::Ended)
                .await;
        }

        tracing::info!(
            target: "auth.impersonation.ended",
            session_id = %session_id,
            admin_id = %session.admin_id,
            target_user_id = %session.target_user_id,
            "Impersonation session ended"
        );

        Ok(())
    }

    /// Validate an impersonation session and check if action is allowed.
    ///
    /// Run this on every request made with an impersonation token. It also re-checks that the
    /// session's admin still passes [`ImpersonationStore::is_admin`], ending the session if not,
    /// so a demoted or offboarded admin cannot keep acting as the target user.
    pub async fn validate_session(
        &self,
        session_id: &str,
        action: Option<&str>,
    ) -> Result<ImpersonationSession> {
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| TidewayError::NotFound("Impersonation session not found".into()))?;

        if session.is_expired() {
            // Clean up expired session
            self.store.end_session(session_id).await?;

            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let audit = ImpersonationAuditEntry {
                event: ImpersonationEvent::Expired,
                session_id: session_id.to_string(),
                admin_id: session.admin_id.clone(),
                target_user_id: session.target_user_id.clone(),
                reason: session.reason.clone(),
                timestamp: now,
                metadata: None,
            };
            self.store.record_audit(&audit).await?;

            tracing::info!(
                target: "auth.impersonation.expired",
                session_id = %session_id,
                admin_id = %session.admin_id,
                target_user_id = %session.target_user_id,
                "Impersonation session expired"
            );

            return Err(TidewayError::Unauthorized(
                "Impersonation session expired".into(),
            ));
        }

        // Admin authority is checked at start; re-check it so revocation ends the session.
        if !self.store.is_admin(&session.admin_id).await? {
            tracing::warn!(
                target: "auth.impersonation.admin_revoked",
                session_id = %session_id,
                admin_id = %session.admin_id,
                target_user_id = %session.target_user_id,
                "Impersonation session ended: admin is no longer authorized"
            );
            self.end_impersonation(session_id).await?;
            return Err(TidewayError::Unauthorized(
                "Impersonation session ended".into(),
            ));
        }

        // Likewise end the session once the target opts out or becomes an ineligible admin.
        let target_is_ineligible = !self
            .store
            .can_be_impersonated(&session.target_user_id)
            .await?
            || (!self.config.allow_admin_impersonation
                && self.store.is_admin(&session.target_user_id).await?);
        if target_is_ineligible {
            tracing::warn!(
                target: "auth.impersonation.target_ineligible",
                session_id = %session_id,
                admin_id = %session.admin_id,
                target_user_id = %session.target_user_id,
                "Impersonation session ended: target can no longer be impersonated"
            );
            self.end_impersonation(session_id).await?;
            return Err(TidewayError::Unauthorized(
                "Impersonation session ended".into(),
            ));
        }

        // Check if action is blocked
        if let Some(action) = action
            && session.is_action_blocked(action)
        {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let audit = ImpersonationAuditEntry {
                event: ImpersonationEvent::BlockedAttempt,
                session_id: session_id.to_string(),
                admin_id: session.admin_id.clone(),
                target_user_id: session.target_user_id.clone(),
                reason: session.reason.clone(),
                timestamp: now,
                metadata: Some(format!("Attempted action: {action}")),
            };
            self.store.record_audit(&audit).await?;

            tracing::warn!(
                target: "auth.impersonation.blocked",
                session_id = %session_id,
                admin_id = %session.admin_id,
                target_user_id = %session.target_user_id,
                action = %action,
                "Blocked action attempted during impersonation"
            );

            return Err(TidewayError::Forbidden(format!(
                "Action '{action}' is not allowed during impersonation"
            )));
        }

        Ok(session)
    }

    /// Get active session for a user (if being impersonated).
    pub async fn get_active_session(
        &self,
        target_user_id: &str,
    ) -> Result<Option<ImpersonationSession>> {
        let session = self.store.get_session_for_user(target_user_id).await?;

        // Filter out expired sessions
        Ok(session.filter(|s| !s.is_expired()))
    }

    /// Get all active sessions by an admin.
    pub async fn get_admin_sessions(&self, admin_id: &str) -> Result<Vec<ImpersonationSession>> {
        let sessions = self.store.get_sessions_by_admin(admin_id).await?;

        // Filter out expired sessions
        Ok(sessions.into_iter().filter(|s| !s.is_expired()).collect())
    }

    /// End every active impersonation session started by an admin.
    ///
    /// Call this when the admin logs out or loses admin access. Each session is ended through
    /// [`Self::end_impersonation`], so it is audited and the target is notified if configured.
    pub async fn end_all_for_admin(&self, admin_id: &str) -> Result<usize> {
        let mut count = 0;
        for session in self.store.get_sessions_by_admin(admin_id).await? {
            match self.end_impersonation(&session.session_id).await {
                Ok(()) => count += 1,
                // Already ended concurrently.
                Err(TidewayError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }

        if count > 0 {
            tracing::info!(
                target: "auth.impersonation.bulk_ended",
                admin_id = %admin_id,
                count = count,
                "Ended all impersonation sessions for admin"
            );
        }

        Ok(count)
    }

    /// End all impersonation sessions for a user.
    pub async fn end_all_for_user(&self, target_user_id: &str) -> Result<usize> {
        let count = self.store.end_sessions_for_user(target_user_id).await?;

        if count > 0 {
            tracing::info!(
                target: "auth.impersonation.bulk_ended",
                target_user_id = %target_user_id,
                count = count,
                "Ended all impersonation sessions for user"
            );
        }

        Ok(count)
    }

    /// Get audit log for a user.
    pub async fn get_audit_log(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ImpersonationAuditEntry>> {
        self.store.get_audit_log(user_id, limit).await
    }

    /// Get the current configuration.
    #[must_use]
    pub fn config(&self) -> &ImpersonationConfig {
        &self.config
    }

    /// Get a reference to the underlying store.
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }
}

/// Generate an unguessable session ID from 256 bits of OS randomness.
fn generate_session_id() -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use rand::RngCore;

    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("imp_{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Truncate a string to a maximum length (UTF-8 safe).
fn truncate_string(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        let mut end = max_len;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_string()
    }
}

/// In-memory store for testing.
#[cfg(any(test, feature = "test-auth-bypass-core"))]
pub mod test {
    use super::*;
    use std::collections::HashMap;
    use std::sync::RwLock;

    /// In-memory impersonation store for testing.
    #[derive(Default)]
    pub struct InMemoryImpersonationStore {
        admins: RwLock<Vec<String>>,
        users: RwLock<HashMap<String, UserData>>,
        sessions: RwLock<HashMap<String, ImpersonationSession>>,
        audit_log: RwLock<Vec<ImpersonationAuditEntry>>,
        notifications: RwLock<Vec<(String, String, ImpersonationEvent)>>,
    }

    #[derive(Clone)]
    struct UserData {
        email: String,
        opted_out: bool,
    }

    impl InMemoryImpersonationStore {
        /// Create a new in-memory store.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Add a regular user.
        pub fn add_user(&self, user_id: &str, email: &str) {
            self.users.write().unwrap().insert(
                user_id.to_string(),
                UserData {
                    email: email.to_string(),
                    opted_out: false,
                },
            );
        }

        /// Add an admin user.
        pub fn add_admin(&self, user_id: &str, email: &str) {
            self.users.write().unwrap().insert(
                user_id.to_string(),
                UserData {
                    email: email.to_string(),
                    opted_out: false,
                },
            );
            self.admins.write().unwrap().push(user_id.to_string());
        }

        /// Revoke a user's admin status.
        pub fn remove_admin(&self, user_id: &str) {
            self.admins
                .write()
                .unwrap()
                .retain(|admin| admin != user_id);
        }

        /// Mark a user as having opted out of impersonation.
        pub fn opt_out_user(&self, user_id: &str) {
            if let Some(user) = self.users.write().unwrap().get_mut(user_id) {
                user.opted_out = true;
            }
        }

        /// Get notifications sent.
        pub fn get_notifications(&self) -> Vec<(String, String, ImpersonationEvent)> {
            self.notifications.read().unwrap().clone()
        }

        /// Get all audit entries.
        pub fn get_all_audit(&self) -> Vec<ImpersonationAuditEntry> {
            self.audit_log.read().unwrap().clone()
        }
    }

    #[async_trait]
    impl ImpersonationStore for InMemoryImpersonationStore {
        async fn is_admin(&self, user_id: &str) -> Result<bool> {
            Ok(self.admins.read().unwrap().contains(&user_id.to_string()))
        }

        async fn can_be_impersonated(&self, user_id: &str) -> Result<bool> {
            // Admin targets are gated by the manager via `is_admin`
            Ok(self
                .users
                .read()
                .unwrap()
                .get(user_id)
                .map(|u| !u.opted_out)
                .unwrap_or(false))
        }

        async fn get_user_email(&self, user_id: &str) -> Result<Option<String>> {
            Ok(self
                .users
                .read()
                .unwrap()
                .get(user_id)
                .map(|u| u.email.clone()))
        }

        async fn user_exists(&self, user_id: &str) -> Result<bool> {
            Ok(self.users.read().unwrap().contains_key(user_id))
        }

        async fn create_session(&self, session: &ImpersonationSession) -> Result<()> {
            self.sessions
                .write()
                .unwrap()
                .insert(session.session_id.clone(), session.clone());
            Ok(())
        }

        async fn get_session(&self, session_id: &str) -> Result<Option<ImpersonationSession>> {
            Ok(self.sessions.read().unwrap().get(session_id).cloned())
        }

        async fn get_session_for_user(
            &self,
            target_user_id: &str,
        ) -> Result<Option<ImpersonationSession>> {
            Ok(self
                .sessions
                .read()
                .unwrap()
                .values()
                .find(|s| s.target_user_id == target_user_id)
                .cloned())
        }

        async fn get_sessions_by_admin(&self, admin_id: &str) -> Result<Vec<ImpersonationSession>> {
            Ok(self
                .sessions
                .read()
                .unwrap()
                .values()
                .filter(|s| s.admin_id == admin_id)
                .cloned()
                .collect())
        }

        async fn end_session(&self, session_id: &str) -> Result<bool> {
            Ok(self.sessions.write().unwrap().remove(session_id).is_some())
        }

        async fn end_sessions_for_user(&self, target_user_id: &str) -> Result<usize> {
            let mut sessions = self.sessions.write().unwrap();
            let to_remove: Vec<_> = sessions
                .iter()
                .filter(|(_, s)| s.target_user_id == target_user_id)
                .map(|(id, _)| id.clone())
                .collect();

            let count = to_remove.len();
            for id in to_remove {
                sessions.remove(&id);
            }
            Ok(count)
        }

        async fn record_audit(&self, entry: &ImpersonationAuditEntry) -> Result<()> {
            self.audit_log.write().unwrap().push(entry.clone());
            Ok(())
        }

        async fn get_audit_log(
            &self,
            user_id: &str,
            limit: usize,
        ) -> Result<Vec<ImpersonationAuditEntry>> {
            Ok(self
                .audit_log
                .read()
                .unwrap()
                .iter()
                .filter(|e| e.admin_id == user_id || e.target_user_id == user_id)
                .take(limit)
                .cloned()
                .collect())
        }

        async fn send_notification(
            &self,
            email: &str,
            admin_id: &str,
            event: &ImpersonationEvent,
        ) -> Result<()> {
            self.notifications.write().unwrap().push((
                email.to_string(),
                admin_id.to_string(),
                event.clone(),
            ));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test::InMemoryImpersonationStore;

    fn setup_store() -> InMemoryImpersonationStore {
        let store = InMemoryImpersonationStore::new();
        store.add_admin("admin-1", "admin@example.com");
        store.add_admin("admin-2", "admin2@example.com");
        store.add_user("user-1", "user1@example.com");
        store.add_user("user-2", "user2@example.com");
        store
    }

    #[test]
    fn test_session_id_is_256_bit_random_token() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use std::collections::HashSet;

        let mut seen = HashSet::new();
        for _ in 0..2_000 {
            let id = generate_session_id();
            let token = id
                .strip_prefix("imp_")
                .expect("session ID keeps imp_ prefix");
            let bytes = URL_SAFE_NO_PAD
                .decode(token)
                .expect("session ID token is base64url");
            assert_eq!(bytes.len(), 32, "session ID must carry 256 random bits");
            assert!(seen.insert(id), "session IDs must be unique");
        }
    }

    // Autoref probe: the inherent method wins only when `T: DeserializeOwned`.
    struct DeserializeProbe<T>(std::marker::PhantomData<T>);
    impl<T: serde::de::DeserializeOwned> DeserializeProbe<T> {
        // Only selected if `Deserialize` is reintroduced, which fails the test.
        #[allow(dead_code)]
        fn is_deserializable(&self) -> bool {
            true
        }
    }
    trait NotDeserializable {
        fn is_deserializable(&self) -> bool {
            false
        }
    }
    impl<T> NotDeserializable for DeserializeProbe<T> {}

    #[test]
    fn test_impersonation_request_is_not_deserializable() {
        // admin_id is the acting user and must come from authenticated context.
        assert!(
            !DeserializeProbe::<ImpersonationRequest>(std::marker::PhantomData).is_deserializable()
        );
    }

    #[test]
    fn test_request_body_rejects_client_admin_id() {
        let err = serde_json::from_str::<ImpersonationRequestBody>(
            r#"{"admin_id":"admin-1","target_user_id":"user-1","reason":"x"}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("admin_id"));
    }

    #[test]
    fn test_request_body_uses_authenticated_admin_id() {
        let body: ImpersonationRequestBody = serde_json::from_str(
            r#"{"target_user_id":"user-1","reason":"Ticket #1","duration_secs":600}"#,
        )
        .unwrap();
        let req = body.into_request("admin-1");
        assert_eq!(req.admin_id, "admin-1");
        assert_eq!(req.target_user_id, "user-1");
        assert_eq!(req.reason.as_deref(), Some("Ticket #1"));
        assert_eq!(req.duration, Some(Duration::from_secs(600)));
    }

    #[tokio::test]
    async fn test_request_body_cannot_borrow_another_admins_identity() {
        let manager = ImpersonationManager::new(setup_store(), ImpersonationConfig::default());
        // A non-admin caller sends a body; the handler passes their own ID.
        let body: ImpersonationRequestBody =
            serde_json::from_str(r#"{"target_user_id":"user-2","reason":"x"}"#).unwrap();
        let result = manager
            .start_impersonation(body.into_request("user-1"))
            .await;
        assert!(matches!(result, Err(TidewayError::Forbidden(_))));
    }

    #[tokio::test]
    async fn test_opted_out_user_rejected_even_with_admin_impersonation_allowed() {
        let store = setup_store();
        store.opt_out_user("user-1");
        let config = ImpersonationConfig::default().allow_admin_impersonation(true);
        let manager = ImpersonationManager::new(store, config);

        let result = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Support".to_string()),
                duration: None,
            })
            .await;
        assert!(matches!(result, Err(TidewayError::Forbidden(_))));
    }

    #[tokio::test]
    async fn test_opted_out_user_rejected_with_default_config() {
        let store = setup_store();
        store.opt_out_user("user-1");
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let result = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Support".to_string()),
                duration: None,
            })
            .await;
        assert!(matches!(result, Err(TidewayError::Forbidden(_))));
    }

    #[tokio::test]
    async fn test_admin_target_rejected_by_default() {
        let manager = ImpersonationManager::new(setup_store(), ImpersonationConfig::default());

        let result = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "admin-2".to_string(),
                reason: Some("Support".to_string()),
                duration: None,
            })
            .await;
        assert!(matches!(result, Err(TidewayError::Forbidden(_))));
    }

    #[tokio::test]
    async fn test_admin_target_allowed_when_configured() {
        let config = ImpersonationConfig::default().allow_admin_impersonation(true);
        let manager = ImpersonationManager::new(setup_store(), config);

        let session = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "admin-2".to_string(),
                reason: Some("Support".to_string()),
                duration: None,
            })
            .await
            .unwrap();
        assert_eq!(session.target_user_id, "admin-2");
    }

    #[test]
    fn test_config_defaults() {
        let config = ImpersonationConfig::new();
        assert_eq!(config.max_duration, DEFAULT_MAX_DURATION);
        assert!(!config.notify_user);
        assert!(!config.allow_admin_impersonation);
        assert!(config.require_reason);
        assert!(!config.blocked_actions.is_empty());
    }

    #[test]
    fn test_config_strict() {
        let config = ImpersonationConfig::strict();
        assert!(config.notify_user);
        assert!(config.notify_on_end);
        assert!(config.blocked_actions.len() > 4);
    }

    #[test]
    fn test_config_permissive() {
        let config = ImpersonationConfig::permissive();
        assert!(!config.notify_user);
        assert!(!config.require_reason);
        assert_eq!(config.blocked_actions.len(), 1);
    }

    #[test]
    fn test_blocked_action_matches() {
        assert!(BlockedAction::DeleteAccount.matches("delete_account"));
        assert!(BlockedAction::ChangePassword.matches("change_password"));
        assert!(!BlockedAction::DeleteAccount.matches("change_password"));

        let custom = BlockedAction::Custom("custom_action".to_string());
        assert!(custom.matches("custom_action"));
        assert!(!custom.matches("other_action"));
    }

    #[test]
    fn test_session_expiry() {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let expired_session = ImpersonationSession {
            session_id: "test".to_string(),
            admin_id: "admin".to_string(),
            target_user_id: "user".to_string(),
            reason: None,
            started_at: now - 7200,
            expires_at: now - 3600,
            blocked_actions: vec![],
        };
        assert!(expired_session.is_expired());

        let valid_session = ImpersonationSession {
            session_id: "test".to_string(),
            admin_id: "admin".to_string(),
            target_user_id: "user".to_string(),
            reason: None,
            started_at: now,
            expires_at: now + 3600,
            blocked_actions: vec![],
        };
        assert!(!valid_session.is_expired());
    }

    #[tokio::test]
    async fn test_start_impersonation_success() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let session = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Support ticket #123".to_string()),
                duration: None,
            })
            .await
            .unwrap();

        assert_eq!(session.admin_id, "admin-1");
        assert_eq!(session.target_user_id, "user-1");
        assert!(session.reason.is_some());
        assert!(!session.is_expired());
    }

    #[tokio::test]
    async fn test_start_impersonation_not_admin() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let result = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "user-1".to_string(), // Not an admin
                target_user_id: "user-2".to_string(),
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_start_impersonation_target_is_admin() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let result = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "admin-2".to_string(), // Admin
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_start_impersonation_self() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let result = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "admin-1".to_string(), // Self
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_start_impersonation_no_reason_when_required() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let result = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: None, // No reason
                duration: None,
            })
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_end_impersonation() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let session = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await
            .unwrap();

        manager
            .end_impersonation(&session.session_id)
            .await
            .unwrap();

        // Session should be gone
        let active = manager.get_active_session("user-1").await.unwrap();
        assert!(active.is_none());
    }

    #[tokio::test]
    async fn test_validate_session_blocked_action() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let session = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await
            .unwrap();

        // Allowed action should pass
        let result = manager
            .validate_session(&session.session_id, Some("view_profile"))
            .await;
        assert!(result.is_ok());

        // Blocked action should fail
        let result = manager
            .validate_session(&session.session_id, Some("delete_account"))
            .await;
        assert!(result.is_err());
    }

    fn start_request(admin_id: &str, target_user_id: &str) -> ImpersonationRequest {
        ImpersonationRequest {
            admin_id: admin_id.to_string(),
            target_user_id: target_user_id.to_string(),
            reason: Some("Support ticket".to_string()),
            duration: None,
        }
    }

    #[tokio::test]
    async fn test_validate_session_ends_session_when_admin_demoted() {
        let manager = ImpersonationManager::new(setup_store(), ImpersonationConfig::default());
        let session = manager
            .start_impersonation(start_request("admin-1", "user-1"))
            .await
            .unwrap();
        assert!(
            manager
                .validate_session(&session.session_id, None)
                .await
                .is_ok()
        );

        manager.store().remove_admin("admin-1");

        let result = manager.validate_session(&session.session_id, None).await;
        assert!(matches!(result, Err(TidewayError::Unauthorized(_))));
        // The session is ended, not just rejected once.
        assert!(
            manager
                .get_active_session("user-1")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_validate_session_ends_session_when_target_opts_out() {
        let manager = ImpersonationManager::new(setup_store(), ImpersonationConfig::default());
        let session = manager
            .start_impersonation(start_request("admin-1", "user-1"))
            .await
            .unwrap();

        manager.store().opt_out_user("user-1");

        let result = manager.validate_session(&session.session_id, None).await;
        assert!(matches!(result, Err(TidewayError::Unauthorized(_))));
        assert!(
            manager
                .get_active_session("user-1")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_end_all_for_admin() {
        let manager = ImpersonationManager::new(setup_store(), ImpersonationConfig::default());
        let first = manager
            .start_impersonation(start_request("admin-1", "user-1"))
            .await
            .unwrap();
        let second = manager
            .start_impersonation(start_request("admin-1", "user-2"))
            .await
            .unwrap();

        assert_eq!(manager.end_all_for_admin("admin-1").await.unwrap(), 2);

        for session in [first, second] {
            assert!(
                manager
                    .validate_session(&session.session_id, None)
                    .await
                    .is_err()
            );
        }
        assert_eq!(manager.end_all_for_admin("admin-1").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_notifications() {
        let store = setup_store();
        let config = ImpersonationConfig::strict(); // Notifications enabled
        let manager = ImpersonationManager::new(store, config);

        let session = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await
            .unwrap();

        manager
            .end_impersonation(&session.session_id)
            .await
            .unwrap();

        let notifications = manager.store.get_notifications();
        assert_eq!(notifications.len(), 2); // Started + Ended
    }

    #[tokio::test]
    async fn test_audit_log() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        let session = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await
            .unwrap();

        manager
            .end_impersonation(&session.session_id)
            .await
            .unwrap();

        let audit = manager.get_audit_log("admin-1", 10).await.unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[0].event, ImpersonationEvent::Started);
        assert_eq!(audit[1].event, ImpersonationEvent::Ended);
    }

    #[tokio::test]
    async fn test_already_impersonated() {
        let store = setup_store();
        let manager = ImpersonationManager::new(store, ImpersonationConfig::default());

        // First impersonation
        manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-1".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await
            .unwrap();

        // Second impersonation of same user should fail
        let result = manager
            .start_impersonation(ImpersonationRequest {
                admin_id: "admin-2".to_string(),
                target_user_id: "user-1".to_string(),
                reason: Some("Test".to_string()),
                duration: None,
            })
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_impersonation_claims() {
        let session = ImpersonationSession {
            session_id: "imp_123".to_string(),
            admin_id: "admin-1".to_string(),
            target_user_id: "user-1".to_string(),
            reason: Some("Test".to_string()),
            started_at: 0,
            expires_at: 0,
            blocked_actions: vec![BlockedAction::DeleteAccount, BlockedAction::ChangePassword],
        };

        let claims = ImpersonationClaims::from_session(&session);
        assert_eq!(claims.imp_session, "imp_123");
        assert_eq!(claims.imp_admin, "admin-1");
        assert_eq!(claims.imp_blocked, ["delete_account", "change_password"]);
    }

    #[test]
    fn test_claim_driven_action_checks() {
        let actions = [
            (BlockedAction::DeleteAccount, "delete_account"),
            (BlockedAction::ChangePassword, "change_password"),
            (BlockedAction::ChangeMfa, "change_mfa"),
            (BlockedAction::ChangeEmail, "change_email"),
            (BlockedAction::ModifyBilling, "modify_billing"),
            (BlockedAction::ExportData, "export_data"),
            (BlockedAction::MakePurchase, "make_purchase"),
            (BlockedAction::SendMessages, "send_messages"),
            (
                BlockedAction::Custom("Manage_API_keys".into()),
                "Manage_API_keys",
            ),
        ];
        for (blocked_action, action_name) in actions {
            let session = ImpersonationSession {
                session_id: "imp_123".into(),
                admin_id: "admin-1".into(),
                target_user_id: "user-1".into(),
                reason: None,
                started_at: 0,
                expires_at: 0,
                blocked_actions: vec![blocked_action],
            };
            let claims = ImpersonationClaims::from_session(&session);
            let json = serde_json::to_string(&claims).unwrap();
            let token: serde_json::Value = serde_json::from_str(&json).unwrap();

            // Equivalent to the frontend's decoded token.imp_blocked.includes(action).
            let blocked_buttons = token["imp_blocked"].as_array().unwrap();
            assert!(
                blocked_buttons.contains(&serde_json::json!(action_name)),
                "{action_name}"
            );
            assert!(!blocked_buttons.contains(&serde_json::json!("view_profile")));

            // Claim-driven authorization must agree with server-side session checks.
            let decoded: ImpersonationClaims = serde_json::from_str(&json).unwrap();
            for action in [action_name, "view_profile"] {
                assert_eq!(
                    decoded.imp_blocked.iter().any(|blocked| blocked == action),
                    session.is_action_blocked(action),
                    "{action}"
                );
            }
            assert_eq!(decoded.imp_blocked, [action_name]);
        }
    }
}
