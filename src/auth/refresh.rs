//! Token refresh flow with rotation.
//!
//! Handles refreshing access tokens using refresh tokens with automatic
//! rotation and reuse detection.
//!
//! This module emits tracing events for security monitoring:
//! - `auth.token.refresh` - Successful token refresh
//! - `auth.token.reuse_detected` - Token reuse attack detected (critical)
//! - `auth.token.revoked` - Token family revoked (logout)
//! - `auth.token.revoke_all` - All user tokens revoked (security event)
//! - `auth.token.invalid` - Invalid token presented

use crate::auth::jwt_issuer::{JwtIssuer, RefreshTokenClaims, TokenPair, TokenSubject, TokenType};
use crate::auth::storage::RefreshTokenStore;
use crate::error::{Result, TidewayError};
use async_trait::async_trait;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};

/// Trait for loading user data during token refresh.
#[async_trait]
pub trait UserLoader: Send + Sync {
    /// The user type.
    type User: Send + Sync;

    /// Load a user by their ID.
    ///
    /// Returns `None` if the user doesn't exist or has been disabled.
    async fn load_user(&self, user_id: &str) -> Result<Option<Self::User>>;

    /// Get the user's email (for token claims).
    fn user_email(&self, user: &Self::User) -> Option<String>;

    /// Get the user's name (for token claims).
    fn user_name(&self, user: &Self::User) -> Option<String>;

    /// Return the current user session version for access-token revocation.
    fn session_version(&self, _user: &Self::User) -> u64 {
        0
    }

    /// Get custom claims to include in the access token.
    ///
    /// Override this to include app-specific claims like `org_id`, `roles`,
    /// `tenant_id`, etc. These claims are re-fetched on each refresh to ensure
    /// they reflect the current state (e.g., if a user was removed from an
    /// organization, the new token won't include that org_id).
    ///
    /// Returns `None` by default (no custom claims).
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// async fn custom_claims(&self, user: &Self::User) -> Option<serde_json::Value> {
    ///     let org_id = lookup_org_id(user.id).await;
    ///     Some(serde_json::json!({
    ///         "org_id": org_id,
    ///         "role": user.role,
    ///     }))
    /// }
    /// ```
    async fn custom_claims(&self, _user: &Self::User) -> Option<serde_json::Value> {
        None
    }
}

/// Handles token refresh with rotation and reuse detection.
///
/// # Token Rotation
///
/// Each time a refresh token is used, a new refresh token is issued with an
/// incremented generation number. The old token becomes invalid.
///
/// # Reuse Detection
///
/// If an old-generation token is presented (indicating it was stolen and used
/// by an attacker), the entire token family is revoked, invalidating both
/// the attacker's and legitimate user's tokens.
///
/// # Example
///
/// ```rust,ignore
/// use tideway::auth::{TokenRefreshFlow, JwtIssuer, JwtIssuerConfig};
///
/// let flow = TokenRefreshFlow::new(
///     JwtIssuer::new(JwtIssuerConfig::with_secure_secret(secret, "my-app")?)?,
///     my_token_store,
///     my_user_loader,
///     b"secret",
/// );
///
/// let new_tokens = flow.refresh(&old_refresh_token).await?;
/// ```
pub struct TokenRefreshFlow<S, L>
where
    S: RefreshTokenStore,
    L: UserLoader,
{
    issuer: JwtIssuer,
    store: S,
    user_loader: L,
    decoding_key: DecodingKey,
    validation: Validation,
}

impl<S, L> TokenRefreshFlow<S, L>
where
    S: RefreshTokenStore,
    L: UserLoader,
{
    /// Create a new token refresh flow.
    pub fn new(issuer: JwtIssuer, store: S, user_loader: L, secret: &[u8]) -> Self {
        crate::auth::jwt::ensure_jwt_crypto_provider();
        let mut validation = Validation::new(issuer.algorithm());
        validation.validate_nbf = true;
        validation.set_issuer(&[issuer.issuer()]);
        if let Some(aud) = issuer.audience() {
            validation.set_audience(&[aud]);
        }

        Self {
            decoding_key: DecodingKey::from_secret(secret),
            issuer,
            store,
            user_loader,
            validation,
        }
    }

    /// Create a new token refresh flow with RS256.
    pub fn with_rsa_public_key(
        issuer: JwtIssuer,
        store: S,
        user_loader: L,
        public_key_pem: &[u8],
    ) -> Result<Self> {
        crate::auth::jwt::ensure_jwt_crypto_provider();
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_nbf = true;
        validation.set_issuer(&[issuer.issuer()]);
        if let Some(aud) = issuer.audience() {
            validation.set_audience(&[aud]);
        }

        let decoding_key = DecodingKey::from_rsa_pem(public_key_pem)
            .map_err(|e| TidewayError::Internal(format!("Invalid RSA public key: {}", e)))?;
        crate::auth::jwt::validate_rsa_decoding_key_bits(&decoding_key)?;

        Ok(Self {
            issuer,
            store,
            user_loader,
            decoding_key,
            validation,
        })
    }

    /// Refresh tokens using a refresh token.
    ///
    /// Returns a new token pair with a rotated refresh token.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenPair> {
        // Decode refresh token
        let claims =
            decode::<RefreshTokenClaims>(refresh_token, &self.decoding_key, &self.validation)
                .map_err(|e| {
                    tracing::warn!(
                        target: "auth.token.invalid",
                        error = %e,
                        "Invalid refresh token presented"
                    );
                    TidewayError::Unauthorized(format!("Invalid refresh token: {}", e))
                })?
                .claims;

        let user_id = &claims.standard.sub;
        let family = &claims.family;

        // Verify it's a refresh token
        if claims.token_type != TokenType::Refresh {
            tracing::warn!(
                target: "auth.token.invalid",
                user_id = %user_id,
                token_type = ?claims.token_type,
                "Wrong token type used for refresh"
            );
            return Err(TidewayError::Unauthorized("Invalid token type".into()));
        }

        // Check if family is revoked
        if self.store.is_family_revoked(family).await? {
            tracing::warn!(
                target: "auth.token.invalid",
                user_id = %user_id,
                family = %family,
                "Attempted use of revoked token family"
            );
            return Err(TidewayError::Unauthorized("Token has been revoked".into()));
        }

        // Load user (verify still exists/active)
        let user = match self.user_loader.load_user(user_id).await? {
            Some(u) => u,
            None => {
                tracing::warn!(
                    target: "auth.token.invalid",
                    user_id = %user_id,
                    family = %family,
                    "Token refresh failed: user not found or disabled"
                );
                return Err(TidewayError::Unauthorized("User not found".into()));
            }
        };

        // A family created by a login that raced a revocation (password reset, lock, MFA
        // change) carries the old session version; it must not outlive that revocation.
        if let Some(issued_version) = claims.session_version
            && issued_version != self.user_loader.session_version(&user)
        {
            tracing::warn!(
                target: "auth.token.invalid",
                user_id = %user_id,
                family = %family,
                "Refresh token predates a session revocation"
            );
            self.store.revoke_family(family).await?;
            return Err(TidewayError::Unauthorized("Token has been revoked".into()));
        }

        // Atomically advance generation.
        // This prevents concurrent refresh requests from both succeeding.
        let new_generation = claims
            .generation
            .checked_add(1)
            .ok_or_else(|| TidewayError::Unauthorized("Invalid refresh token generation".into()))?;
        let advanced = self
            .store
            .compare_and_swap_family_generation(family, claims.generation, new_generation)
            .await?;

        if !advanced {
            // Family may have been revoked concurrently.
            if self.store.is_family_revoked(family).await? {
                tracing::warn!(
                    target: "auth.token.invalid",
                    user_id = %user_id,
                    family = %family,
                    "Attempted use of revoked token family"
                );
                return Err(TidewayError::Unauthorized("Token has been revoked".into()));
            }

            let stored_gen = self.store.get_family_generation(family).await?.unwrap_or(0);
            if claims.generation < stored_gen {
                // Token reuse detected! Revoke entire family
                tracing::error!(
                    target: "auth.token.reuse_detected",
                    user_id = %user_id,
                    family = %family,
                    presented_generation = claims.generation,
                    expected_generation = stored_gen,
                    "SECURITY: Refresh token reuse detected - possible token theft"
                );
                self.store.revoke_family(family).await?;
                return Err(TidewayError::Unauthorized("Token reuse detected".into()));
            }

            tracing::warn!(
                target: "auth.token.invalid",
                user_id = %user_id,
                family = %family,
                presented_generation = claims.generation,
                stored_generation = stored_gen,
                "Refresh token generation mismatch"
            );
            return Err(TidewayError::Unauthorized(
                "Refresh token already used".into(),
            ));
        }

        // Issue new access token
        let email = self.user_loader.user_email(&user);
        let name = self.user_loader.user_name(&user);
        let custom_claims = self.user_loader.custom_claims(&user).await;

        let (access_token, expires_in) = {
            let mut subject = TokenSubject::new(user_id)
                .with_session_version(self.user_loader.session_version(&user));
            if let Some(ref e) = email {
                subject = subject.with_email(e);
            }
            if let Some(ref n) = name {
                subject = subject.with_name(n);
            }

            if let Some(custom) = custom_claims {
                self.issuer
                    .issue_access_token(subject.with_custom(custom))?
            } else {
                self.issuer.issue_access_token(subject)?
            }
        };

        // Rotate refresh token (keeps same family)
        let family = claims.family.clone();
        let new_refresh_token = self.issuer.rotate_refresh_token(&claims)?;

        tracing::info!(
            target: "auth.token.refresh",
            user_id = %user_id,
            family = %family,
            generation = new_generation,
            "Token refreshed successfully"
        );

        Ok(TokenPair {
            access_token,
            refresh_token: new_refresh_token,
            expires_in,
            token_type: "Bearer",
            family,
        })
    }

    /// Revoke a specific refresh token (logout).
    pub async fn revoke(&self, refresh_token: &str) -> Result<()> {
        let claims =
            decode::<RefreshTokenClaims>(refresh_token, &self.decoding_key, &self.validation)
                .map_err(|e| TidewayError::Unauthorized(format!("Invalid refresh token: {}", e)))?
                .claims;

        // An access token whose custom claims carry `family` and `generation` would otherwise
        // decode here and revoke that family.
        if claims.token_type != TokenType::Refresh {
            return Err(TidewayError::Unauthorized("Invalid token type".into()));
        }

        self.store.revoke_family(&claims.family).await?;

        tracing::info!(
            target: "auth.token.revoked",
            user_id = %claims.standard.sub,
            family = %claims.family,
            "Token family revoked (logout)"
        );

        Ok(())
    }

    /// Revoke all tokens for a user (password change, security event).
    pub async fn revoke_all(&self, user_id: &str) -> Result<()> {
        self.store.revoke_all_for_user(user_id).await?;

        tracing::warn!(
            target: "auth.token.revoke_all",
            user_id = %user_id,
            "All tokens revoked for user (security event)"
        );

        Ok(())
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use crate::auth::jwt_issuer::JwtIssuerConfig;
    use crate::auth::storage::token::test::InMemoryRefreshTokenStore;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestUserLoader;

    struct TestUser {
        email: String,
        name: String,
    }

    #[async_trait]
    impl UserLoader for TestUserLoader {
        type User = TestUser;

        async fn load_user(&self, _user_id: &str) -> Result<Option<Self::User>> {
            Ok(Some(TestUser {
                email: "test@example.com".to_string(),
                name: "Test User".to_string(),
            }))
        }

        fn user_email(&self, user: &Self::User) -> Option<String> {
            Some(user.email.clone())
        }

        fn user_name(&self, user: &Self::User) -> Option<String> {
            Some(user.name.clone())
        }
    }

    #[tokio::test]
    async fn test_refresh_flow() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        let flow = TokenRefreshFlow::new(issuer.clone(), store, user_loader, secret);

        // Issue initial tokens
        let subject = TokenSubject::new("user-123");
        let initial = issuer.issue(subject, false).unwrap();

        // Refresh
        let refreshed = flow.refresh(&initial.refresh_token).await.unwrap();

        assert!(!refreshed.access_token.is_empty());
        assert!(!refreshed.refresh_token.is_empty());
        assert_ne!(refreshed.refresh_token, initial.refresh_token);
    }

    /// Reports a session version that tests can bump, like a password reset would.
    struct VersionedUserLoader(Arc<AtomicU64>);

    #[async_trait]
    impl UserLoader for VersionedUserLoader {
        type User = u64;

        async fn load_user(&self, _user_id: &str) -> Result<Option<Self::User>> {
            Ok(Some(self.0.load(Ordering::SeqCst)))
        }

        fn user_email(&self, _user: &Self::User) -> Option<String> {
            None
        }

        fn user_name(&self, _user: &Self::User) -> Option<String> {
            None
        }

        fn session_version(&self, user: &Self::User) -> u64 {
            *user
        }
    }

    #[tokio::test]
    async fn test_refresh_rejects_family_issued_before_session_revocation() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();
        let version = Arc::new(AtomicU64::new(3));
        let store = InMemoryRefreshTokenStore::new();
        let flow = TokenRefreshFlow::new(
            issuer.clone(),
            store,
            VersionedUserLoader(version.clone()),
            secret,
        );

        // Issued from a login snapshot at version 3, as if the login was in flight...
        let initial = issuer
            .issue(TokenSubject::new("user-123").with_session_version(3), false)
            .unwrap();
        let refreshed = flow.refresh(&initial.refresh_token).await.unwrap();

        // ...when a password reset or lock bumped the version.
        version.store(4, Ordering::SeqCst);
        let error = flow.refresh(&refreshed.refresh_token).await.unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error}");
        assert!(flow.store.is_family_revoked(&initial.family).await.unwrap());

        // Tokens issued after the change keep working.
        let current = issuer
            .issue(TokenSubject::new("user-123").with_session_version(4), false)
            .unwrap();
        flow.refresh(&current.refresh_token).await.unwrap();
    }

    #[tokio::test]
    async fn test_reuse_detection() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        let flow = TokenRefreshFlow::new(issuer.clone(), store, user_loader, secret);

        // Issue initial tokens
        let subject = TokenSubject::new("user-123");
        let initial = issuer.issue(subject, false).unwrap();

        // First refresh should work
        let _refreshed = flow.refresh(&initial.refresh_token).await.unwrap();

        // Using the old token again should fail (reuse detection)
        let result = flow.refresh(&initial.refresh_token).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_revoke_token() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        let flow = TokenRefreshFlow::new(issuer.clone(), store, user_loader, secret);

        // Issue tokens and store family
        let subject = TokenSubject::new("user-123");
        let initial = issuer.issue(subject, false).unwrap();

        // First refresh works (also stores the family)
        let refreshed = flow.refresh(&initial.refresh_token).await.unwrap();

        // Revoke the token
        flow.revoke(&refreshed.refresh_token).await.unwrap();

        // Now refresh should fail
        let result = flow.refresh(&refreshed.refresh_token).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("revoked"));
    }

    #[tokio::test]
    async fn test_revoke_rejects_access_token() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();
        let flow = TokenRefreshFlow::new(
            issuer.clone(),
            InMemoryRefreshTokenStore::new(),
            TestUserLoader,
            secret,
        );
        let initial = issuer.issue(TokenSubject::new("user-123"), false).unwrap();
        let refreshed = flow.refresh(&initial.refresh_token).await.unwrap();

        // Custom claims that happen to match the refresh-token family fields.
        let subject = TokenSubject::new("user-123").with_custom(serde_json::json!({
            "family": refreshed.family,
            "generation": 1,
        }));
        let (access_token, _) = issuer.issue_access_token(subject).unwrap();

        assert!(flow.revoke(&access_token).await.is_err());
        assert!(flow.refresh(&refreshed.refresh_token).await.is_ok());
    }

    #[test]
    fn test_refresh_validation_checks_not_before() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();
        let flow = TokenRefreshFlow::new(
            issuer,
            InMemoryRefreshTokenStore::new(),
            TestUserLoader,
            secret,
        );

        assert!(flow.validation.validate_nbf);
    }

    #[tokio::test]
    async fn test_revoke_all_for_user() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        // Associate family with user
        let subject = TokenSubject::new("user-123");
        let initial = issuer.issue(subject, false).unwrap();
        store
            .associate_family_with_user(&initial.family, "user-123")
            .await
            .unwrap();

        let flow = TokenRefreshFlow::new(issuer.clone(), store, user_loader, secret);

        // First refresh works
        let refreshed = flow.refresh(&initial.refresh_token).await.unwrap();

        // Revoke all for user
        flow.revoke_all("user-123").await.unwrap();

        // Now refresh should fail
        let result = flow.refresh(&refreshed.refresh_token).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_invalid_token_rejected() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        let flow = TokenRefreshFlow::new(issuer, store, user_loader, secret);

        // Invalid token should fail
        let result = flow.refresh("not-a-valid-token").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_access_token_rejected_for_refresh() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        let flow = TokenRefreshFlow::new(issuer.clone(), store, user_loader, secret);

        // Issue tokens
        let subject = TokenSubject::new("user-123");
        let tokens = issuer.issue(subject, false).unwrap();

        // Using access token for refresh should fail
        let result = flow.refresh(&tokens.access_token).await;
        assert!(result.is_err());
        // Access tokens don't have the refresh claims structure, so decoding fails
    }

    #[tokio::test]
    async fn test_wrong_secret_rejected() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let wrong_secret = b"wrong-secret-key-32-bytes-long!";

        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        // Flow created with wrong secret
        let flow = TokenRefreshFlow::new(issuer.clone(), store, user_loader, wrong_secret);

        // Issue tokens with correct secret
        let subject = TokenSubject::new("user-123");
        let tokens = issuer.issue(subject, false).unwrap();

        // Refresh should fail due to signature mismatch
        let result = flow.refresh(&tokens.refresh_token).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_chained_refresh() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        let flow = TokenRefreshFlow::new(issuer.clone(), store, user_loader, secret);

        // Issue initial tokens
        let subject = TokenSubject::new("user-123");
        let initial = issuer.issue(subject, false).unwrap();

        // Chain multiple refreshes
        let refresh1 = flow.refresh(&initial.refresh_token).await.unwrap();
        let refresh2 = flow.refresh(&refresh1.refresh_token).await.unwrap();
        let refresh3 = flow.refresh(&refresh2.refresh_token).await.unwrap();

        // Each should produce a new token
        assert_ne!(initial.refresh_token, refresh1.refresh_token);
        assert_ne!(refresh1.refresh_token, refresh2.refresh_token);
        assert_ne!(refresh2.refresh_token, refresh3.refresh_token);

        // All should have same family
        assert_eq!(initial.family, refresh1.family);
        assert_eq!(refresh1.family, refresh2.family);
        assert_eq!(refresh2.family, refresh3.family);
    }

    #[tokio::test]
    async fn test_concurrent_refresh_same_token_only_one_succeeds() {
        let secret = b"test-secret-key-32-bytes-long!!";
        let issuer = JwtIssuer::new(JwtIssuerConfig::with_secret(
            String::from_utf8_lossy(secret).to_string(),
            "test-app",
        ))
        .unwrap();

        let store = InMemoryRefreshTokenStore::new();
        let user_loader = TestUserLoader;

        let flow = TokenRefreshFlow::new(issuer.clone(), store, user_loader, secret);

        let subject = TokenSubject::new("user-123");
        let initial = issuer.issue(subject, false).unwrap();

        let (r1, r2) = tokio::join!(
            flow.refresh(&initial.refresh_token),
            flow.refresh(&initial.refresh_token)
        );

        let success_count = [r1.is_ok(), r2.is_ok()]
            .into_iter()
            .filter(|ok| *ok)
            .count();
        assert_eq!(
            success_count, 1,
            "exactly one concurrent refresh should succeed"
        );
    }
}
