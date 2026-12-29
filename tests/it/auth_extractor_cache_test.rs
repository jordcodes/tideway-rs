#![cfg(feature = "auth-core")]

use axum::body::Body;
use axum::extract::FromRequestParts;
use axum::http::Request;
use serde::Deserialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tideway::Result;
use tideway::auth::{
    AdminUser, AuthProvider, AuthUser, Claims, ClaimsRef, OptionalAuth, RequireAdmin,
};

#[derive(Clone, Default)]
struct TestProvider;

#[derive(Clone, Deserialize)]
struct TestClaims;

#[derive(Clone)]
struct TestUser {
    admin: bool,
}

impl AdminUser for TestUser {
    fn is_admin(&self) -> bool {
        self.admin
    }
}

#[async_trait::async_trait]
impl AuthProvider for TestProvider {
    type Claims = TestClaims;
    type User = TestUser;

    async fn verify_token(&self, _token: &str) -> Result<TestClaims> {
        panic!("verify_token should not be called when user is cached");
    }

    async fn load_user(&self, _claims: &TestClaims) -> Result<TestUser> {
        panic!("load_user should not be called when user is cached");
    }

    async fn validate_user(&self, _user: &Self::User) -> Result<()> {
        panic!("validate_user should not be called when user is cached");
    }
}

#[derive(Clone, Default)]
struct ClaimsProvider;

#[async_trait::async_trait]
impl AuthProvider for ClaimsProvider {
    type Claims = TestClaims;
    type User = TestUser;

    async fn verify_token(&self, _token: &str) -> Result<TestClaims> {
        Ok(TestClaims)
    }

    async fn load_user(&self, _claims: &TestClaims) -> Result<TestUser> {
        Ok(TestUser { admin: false })
    }
}

#[derive(Clone, Default)]
struct RejectingUserProvider;

#[async_trait::async_trait]
impl AuthProvider for RejectingUserProvider {
    type Claims = TestClaims;
    type User = TestUser;

    async fn verify_token(&self, _token: &str) -> Result<TestClaims> {
        Ok(TestClaims)
    }

    async fn load_user(&self, _claims: &TestClaims) -> Result<TestUser> {
        Ok(TestUser { admin: false })
    }

    async fn validate_user(&self, _user: &Self::User) -> Result<()> {
        Err(tideway::TidewayError::unauthorized("Invalid user"))
    }
}

#[derive(Clone, Default)]
struct CountingAdminProvider {
    loads: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl AuthProvider for CountingAdminProvider {
    type Claims = TestClaims;
    type User = TestUser;

    async fn verify_token(&self, _token: &str) -> Result<TestClaims> {
        Ok(TestClaims)
    }

    async fn load_user(&self, _claims: &TestClaims) -> Result<TestUser> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        Ok(TestUser { admin: true })
    }
}

#[tokio::test]
async fn require_admin_caches_loaded_user_for_later_extractors() {
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (mut parts, _) = request.into_parts();
    let provider = CountingAdminProvider::default();

    parts.extensions.insert(provider.clone());
    parts
        .headers
        .insert("authorization", "Bearer test-token".parse().unwrap());

    let RequireAdmin(admin) =
        RequireAdmin::<CountingAdminProvider>::from_request_parts(&mut parts, &())
            .await
            .unwrap();
    let AuthUser(user) = AuthUser::<CountingAdminProvider>::from_request_parts(&mut parts, &())
        .await
        .unwrap();

    assert!(admin.admin);
    assert!(user.admin);
    assert!(parts.extensions.get::<TestUser>().is_some());
    assert!(parts.extensions.get::<Arc<TestClaims>>().is_some());
    assert_eq!(provider.loads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn auth_user_reuses_cached_user() {
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (mut parts, _) = request.into_parts();

    parts.extensions.insert(TestProvider);
    parts.extensions.insert(TestUser { admin: false });

    let AuthUser(user) = AuthUser::<TestProvider>::from_request_parts(&mut parts, &())
        .await
        .unwrap();
    assert!(!user.admin);
}

#[tokio::test]
async fn optional_auth_reuses_cached_user() {
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (mut parts, _) = request.into_parts();

    parts.extensions.insert(TestProvider);
    parts.extensions.insert(TestUser { admin: true });

    let OptionalAuth(user) = OptionalAuth::<TestProvider>::from_request_parts(&mut parts, &())
        .await
        .unwrap();
    assert!(user.is_some());
    assert!(user.unwrap().admin);
}

#[tokio::test]
async fn require_admin_reuses_cached_user() {
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (mut parts, _) = request.into_parts();

    parts.extensions.insert(TestProvider);
    parts.extensions.insert(TestUser { admin: true });

    let RequireAdmin(user) = RequireAdmin::<TestProvider>::from_request_parts(&mut parts, &())
        .await
        .unwrap();
    assert!(user.admin);
}

#[tokio::test]
async fn require_admin_rejects_cached_non_admin() {
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (mut parts, _) = request.into_parts();

    parts.extensions.insert(TestProvider);
    parts.extensions.insert(TestUser { admin: false });

    let result = RequireAdmin::<TestProvider>::from_request_parts(&mut parts, &()).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn claims_ref_reuses_cached_claims() {
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (mut parts, _) = request.into_parts();

    parts.extensions.insert(ClaimsProvider);
    let cached = Arc::new(TestClaims);
    parts.extensions.insert(Arc::clone(&cached));

    let ClaimsRef(claims) = ClaimsRef::<ClaimsProvider>::from_request_parts(&mut parts, &())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&claims, &cached));
}

#[tokio::test]
async fn claims_ref_inserts_claims_when_missing() {
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (mut parts, _) = request.into_parts();

    parts.extensions.insert(ClaimsProvider);
    parts
        .headers
        .insert("authorization", "Bearer test-token".parse().unwrap());

    let ClaimsRef(claims) = ClaimsRef::<ClaimsProvider>::from_request_parts(&mut parts, &())
        .await
        .unwrap();
    let cached = parts.extensions.get::<Arc<TestClaims>>().cloned().unwrap();
    assert!(Arc::ptr_eq(&claims, &cached));
}

#[tokio::test]
async fn optional_auth_does_not_cache_claims_on_validation_error() {
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (mut parts, _) = request.into_parts();

    parts.extensions.insert(RejectingUserProvider);
    parts
        .headers
        .insert("authorization", "Bearer test-token".parse().unwrap());

    let OptionalAuth(user) =
        OptionalAuth::<RejectingUserProvider>::from_request_parts(&mut parts, &())
            .await
            .unwrap();
    assert!(user.is_none());
    assert!(parts.extensions.get::<Arc<TestClaims>>().is_none());
}

#[tokio::test]
async fn claims_extractors_reject_tokens_the_provider_revoked() {
    for claims_ref in [false, true] {
        let request = Request::builder().uri("/").body(Body::empty()).unwrap();
        let (mut parts, _) = request.into_parts();
        parts.extensions.insert(RejectingUserProvider);
        parts
            .headers
            .insert("authorization", "Bearer revoked-token".parse().unwrap());

        let rejected = if claims_ref {
            ClaimsRef::<RejectingUserProvider>::from_request_parts(&mut parts, &())
                .await
                .is_err()
        } else {
            Claims::<RejectingUserProvider>::from_request_parts(&mut parts, &())
                .await
                .is_err()
        };
        assert!(rejected, "claims_ref={claims_ref}");
        assert!(parts.extensions.get::<Arc<TestClaims>>().is_none());
    }
}
