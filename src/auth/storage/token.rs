//! Refresh token storage trait.

use crate::error::{Result, TidewayError};
use async_trait::async_trait;

/// Trait for tracking refresh token families.
///
/// This is used for refresh token rotation and detecting token reuse attacks.
/// When a refresh token is used, the generation is incremented. If an old
/// generation token is presented, it indicates the token was stolen and the
/// entire family should be revoked.
///
/// # Example
///
/// ```rust,ignore
/// use tideway::auth::storage::RefreshTokenStore;
/// use async_trait::async_trait;
///
/// struct RedisTokenStore {
///     client: redis::Client,
/// }
///
/// #[async_trait]
/// impl RefreshTokenStore for RedisTokenStore {
///     async fn is_family_revoked(&self, family: &str) -> Result<bool> {
///         let key = format!("token_family:{}:revoked", family);
///         Ok(self.client.exists(&key).await?)
///     }
///
///     // ... implement other methods
/// }
/// ```
#[async_trait]
pub trait RefreshTokenStore: Send + Sync {
    /// Check if a token family has been revoked.
    async fn is_family_revoked(&self, family: &str) -> Result<bool>;

    /// Get the last valid generation for a token family.
    ///
    /// Returns `None` if the family doesn't exist yet.
    async fn get_family_generation(&self, family: &str) -> Result<Option<u32>>;

    /// Set the current generation for a token family.
    async fn set_family_generation(&self, family: &str, generation: u32) -> Result<()>;

    /// Atomically advance a token family's generation.
    ///
    /// Returns `Ok(true)` if generation was advanced from `expected_generation`
    /// to `new_generation`, or `Ok(false)` when the expected generation didn't match.
    ///
    /// # Important
    ///
    /// Production implementations must override this with a true compare-and-swap
    /// operation in the backing store.
    ///
    /// The default implementation fails closed to prevent accidental non-atomic
    /// implementations in security-sensitive refresh flows.
    async fn compare_and_swap_family_generation(
        &self,
        _family: &str,
        _expected_generation: u32,
        _new_generation: u32,
    ) -> Result<bool> {
        Err(TidewayError::internal(
            "RefreshTokenStore::compare_and_swap_family_generation must be implemented atomically",
        ))
    }

    /// Revoke an entire token family.
    ///
    /// This should be called when token reuse is detected to invalidate
    /// all tokens in the family (both the attacker's and legitimate user's).
    async fn revoke_family(&self, family: &str) -> Result<()>;

    /// Revoke all token families for a user.
    ///
    /// This should be called on password change, account compromise, or
    /// explicit logout-all-devices request.
    async fn revoke_all_for_user(&self, user_id: &str) -> Result<()>;

    /// Associate a token family with a user (for revoke_all_for_user).
    async fn associate_family_with_user(&self, family: &str, user_id: &str) -> Result<()>;
}

/// Allows one store to be shared, e.g. between `TokenRefreshFlow` and `SessionManager`.
#[async_trait]
impl<T: RefreshTokenStore + ?Sized> RefreshTokenStore for std::sync::Arc<T> {
    async fn is_family_revoked(&self, family: &str) -> Result<bool> {
        (**self).is_family_revoked(family).await
    }

    async fn get_family_generation(&self, family: &str) -> Result<Option<u32>> {
        (**self).get_family_generation(family).await
    }

    async fn set_family_generation(&self, family: &str, generation: u32) -> Result<()> {
        (**self).set_family_generation(family, generation).await
    }

    async fn compare_and_swap_family_generation(
        &self,
        family: &str,
        expected_generation: u32,
        new_generation: u32,
    ) -> Result<bool> {
        (**self)
            .compare_and_swap_family_generation(family, expected_generation, new_generation)
            .await
    }

    async fn revoke_family(&self, family: &str) -> Result<()> {
        (**self).revoke_family(family).await
    }

    async fn revoke_all_for_user(&self, user_id: &str) -> Result<()> {
        (**self).revoke_all_for_user(user_id).await
    }

    async fn associate_family_with_user(&self, family: &str, user_id: &str) -> Result<()> {
        (**self).associate_family_with_user(family, user_id).await
    }
}

/// Trait for temporary MFA token storage.
///
/// MFA tokens are short-lived tokens issued after password verification
/// but before MFA verification. They allow the user to complete MFA
/// without re-entering their password.
#[async_trait]
pub trait MfaTokenStore: Send + Sync {
    /// Store an MFA token with the associated user ID.
    ///
    /// The token provided by the flow is already hashed; store it as-is.
    ///
    /// The token should expire after a short time (e.g., 5 minutes).
    async fn store(&self, token: &str, user_id: &str, ttl: std::time::Duration) -> Result<()>;

    /// Consume an MFA token, returning the user ID if valid.
    ///
    /// This should delete the token after retrieval (one-time use).
    async fn consume(&self, token: &str) -> Result<Option<String>>;
}

/// Simple in-memory implementation for testing.
#[cfg(any(test, feature = "test-auth-bypass-core"))]
pub mod test {
    use super::*;
    use std::collections::HashMap;
    use std::sync::RwLock;
    use std::time::{Duration, Instant};

    /// In-memory refresh token store for testing.
    #[derive(Default)]
    pub struct InMemoryRefreshTokenStore {
        families: RwLock<HashMap<String, FamilyState>>,
        user_families: RwLock<HashMap<String, Vec<String>>>,
    }

    struct FamilyState {
        generation: u32,
        revoked: bool,
    }

    impl InMemoryRefreshTokenStore {
        pub fn new() -> Self {
            Self::default()
        }
    }

    #[async_trait]
    impl RefreshTokenStore for InMemoryRefreshTokenStore {
        async fn is_family_revoked(&self, family: &str) -> Result<bool> {
            let families = self.families.read().unwrap();
            Ok(families.get(family).map(|s| s.revoked).unwrap_or(false))
        }

        async fn get_family_generation(&self, family: &str) -> Result<Option<u32>> {
            let families = self.families.read().unwrap();
            Ok(families.get(family).map(|s| s.generation))
        }

        async fn set_family_generation(&self, family: &str, generation: u32) -> Result<()> {
            let mut families = self.families.write().unwrap();
            families.insert(
                family.to_string(),
                FamilyState {
                    generation,
                    revoked: false,
                },
            );
            Ok(())
        }

        async fn compare_and_swap_family_generation(
            &self,
            family: &str,
            expected_generation: u32,
            new_generation: u32,
        ) -> Result<bool> {
            let mut families = self.families.write().unwrap();
            match families.get_mut(family) {
                Some(state) => {
                    if state.revoked || state.generation != expected_generation {
                        return Ok(false);
                    }
                    state.generation = new_generation;
                    Ok(true)
                }
                None if expected_generation == 0 => {
                    families.insert(
                        family.to_string(),
                        FamilyState {
                            generation: new_generation,
                            revoked: false,
                        },
                    );
                    Ok(true)
                }
                None => Ok(false),
            }
        }

        async fn revoke_family(&self, family: &str) -> Result<()> {
            // Record unseen families too, so a never-refreshed token can't be used after revocation.
            let mut families = self.families.write().unwrap();
            families
                .entry(family.to_string())
                .or_insert(FamilyState {
                    generation: 0,
                    revoked: true,
                })
                .revoked = true;
            Ok(())
        }

        async fn revoke_all_for_user(&self, user_id: &str) -> Result<()> {
            let user_families = self.user_families.read().unwrap();
            if let Some(families_list) = user_families.get(user_id) {
                let mut families = self.families.write().unwrap();
                for family in families_list {
                    if let Some(state) = families.get_mut(family) {
                        state.revoked = true;
                    }
                }
            }
            Ok(())
        }

        async fn associate_family_with_user(&self, family: &str, user_id: &str) -> Result<()> {
            let mut user_families = self.user_families.write().unwrap();
            user_families
                .entry(user_id.to_string())
                .or_default()
                .push(family.to_string());
            Ok(())
        }
    }

    /// In-memory MFA token store for testing.
    #[derive(Default)]
    pub struct InMemoryMfaTokenStore {
        tokens: RwLock<HashMap<String, (String, Instant)>>,
    }

    impl InMemoryMfaTokenStore {
        pub fn new() -> Self {
            Self::default()
        }
    }

    #[async_trait]
    impl MfaTokenStore for InMemoryMfaTokenStore {
        async fn store(&self, token: &str, user_id: &str, ttl: Duration) -> Result<()> {
            let mut tokens = self.tokens.write().unwrap();
            tokens.insert(
                token.to_string(),
                (user_id.to_string(), Instant::now() + ttl),
            );
            Ok(())
        }

        async fn consume(&self, token: &str) -> Result<Option<String>> {
            let mut tokens = self.tokens.write().unwrap();
            if let Some((user_id, expires)) = tokens.remove(token)
                && Instant::now() < expires
            {
                return Ok(Some(user_id));
            }
            Ok(None)
        }
    }

    #[cfg(test)]
    struct NonAtomicDefaultStore;

    #[cfg(test)]
    #[async_trait]
    impl RefreshTokenStore for NonAtomicDefaultStore {
        async fn is_family_revoked(&self, _family: &str) -> Result<bool> {
            Ok(false)
        }

        async fn get_family_generation(&self, _family: &str) -> Result<Option<u32>> {
            Ok(None)
        }

        async fn set_family_generation(&self, _family: &str, _generation: u32) -> Result<()> {
            Ok(())
        }

        async fn revoke_family(&self, _family: &str) -> Result<()> {
            Ok(())
        }

        async fn revoke_all_for_user(&self, _user_id: &str) -> Result<()> {
            Ok(())
        }

        async fn associate_family_with_user(&self, _family: &str, _user_id: &str) -> Result<()> {
            Ok(())
        }
    }

    #[cfg(test)]
    #[tokio::test]
    async fn test_default_compare_and_swap_fails_closed() {
        let store = NonAtomicDefaultStore;
        let result = store
            .compare_and_swap_family_generation("family-1", 0, 1)
            .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("must be implemented atomically")
        );
    }
}
