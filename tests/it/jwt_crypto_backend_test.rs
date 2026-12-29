#![cfg(feature = "auth-core")]
#![cfg(any(feature = "jwt-aws-lc-rs", feature = "jwt-rust-crypto"))]

//! Verifies JWT signing and verification across HS256, RS256, ES256, JWKS,
//! RFC 7518 RSA minimum key-size enforcement, and `CryptoProvider` initialization
//! under whichever JWT crypto backend feature is enabled (`jwt-aws-lc-rs`,
//! `jwt-rust-crypto`, or both under `--all-features`).

use crate::support;
use axum::{Json, Router, routing::get};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tideway::auth::{
    AccessTokenClaims, JwtAuth, JwtAuthConfig, JwtIssuer, JwtIssuerConfig, JwtVerifier,
    RefreshTokenStore, TokenRefreshFlow, TokenSubject, UserLoader,
};

// Ephemeral test-only P-256 keypair (not used anywhere outside this test).
const TEST_ES256_PRIVATE_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgci3hbyxJvmbNqayI\n\
f7fQVO6kAie6vo2QA0HUy1r4G1ahRANCAAQSpFI29h9K7VZ6xaU+eOEavs4evYhc\n\
NIvPfxTpEWJiuWb9rZzYtAC51VBBfCRqKUBcugw+2K1AFgp4P48mWhxN\n\
-----END PRIVATE KEY-----\n";

const TEST_ES256_PUBLIC_PEM: &[u8] = b"\
-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEqRSNvYfSu1WesWlPnjhGr7OHr2I\n\
XDSLz38U6RFiYrlm/a2c2LQAudVQQXwkailAXLoMPtitQBYKeD+PJlocTQ==\n\
-----END PUBLIC KEY-----\n";

// Ephemeral test-only 2048-bit RSA keypair with an X.509 CERTIFICATE public PEM
// (not used anywhere outside this test).
const TEST_RSA2048_PRIVATE_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDHRXdJOFnj57bi\n\
RIat91Lgtmv+hgt80udsrXY66jXnRi4TGrDZdk5x778kPH+tSqLagOztqa/BKA9K\n\
rUNGxHUrK4wC47ENzShLeyUvC7qG1wzoddVgB2nxoY/HmwOwkxFPCTG3WgQd/+lO\n\
OygdjTyNXYYlLhuv+hw60es1PXFYs5GpzwSu1jJMWb7DbM+P8kYIXD8jzyHsTzvN\n\
4PPPVZb+OiGPDLOPtxHkKuNsb1nDrZC4z8qS0GJeTeJxxevuwDmhr3WTh6vhD0T4\n\
Iv/LZ3twJvOswp2lN1Y5f8ykinmu1P54qn7mAnaBbTB1e2lXy8PMv+dxaZIaU6Kq\n\
c5l1QY5HAgMBAAECggEAOi+yB6rRMKep8sMAso6b4CrUOPNqKk4pLkYuVkCqcbg/\n\
3us1xaHygPl5DjsuKus2x2fLBxC71cJ9SJh0IxddgTgLf5J90iJcSEISlvytQA9O\n\
YRh7MDmp+VjsM2QzvR0MelAceMXrmtjthp7mdU6W5k5vS679fbKiCJjgPeENllEA\n\
YAz/JH+puzgjMUSwxBDItZlzi+5KufnpW4v7nqRi/w7bt2otQYK6eHMLX+rTL/+q\n\
fN1sqcs1AmswMmaIf9wO6vSiyZRYGHJfg4FMblI59+h9v25jMTxbzupFuNH6EDJt\n\
D3WRGXX7gNB2VfWrW++syNuV7tijEEvBMJpJvGzrjQKBgQD3NwNKWy10VICX5U++\n\
kkWyLFWAbEq9A4OiqNffGOi/5hrlbuWSFoh3TvuN82K6IOpoTeRDzcHb8sPNx+ZN\n\
FzB3UpoX4s7T7iQvbwNz1AqnzYoVdvr2FwoQX9xzoDAzqtA+rfko2i/iXcfqIYgd\n\
DXI1j1AVDAQIxRnp+6zYhGJETQKBgQDOWkvnCpmhBwAHOx2zi4yiiv1Ri0Xipfc8\n\
9CLIoD67h8zKuGCy6XCwd1G64BnOR3E4bGtjkgea1SOqyRmzWDg5z4VW+M4r+DWl\n\
AwP59jd6tLn+31otbglafPNRKcKnUmXd8I5mWKz31OfYogIra5luO9OYOX9Gr80A\n\
ha/8uPH24wKBgDdQj+PrUthcsAlMvfMeN4oOcXMyx+ZTCvkyXlsE789AZXRAxA1U\n\
DWTkv1SbyNNs2gZMp26kc2QLhdRdjiJhte59BQ2jKjQxbNdQN62LHHc/fk4fOTgn\n\
H5FaYbFdfmuRJNdhhgamC2DTKxAwQIx/nbZuQrTy41QzBgFc1uf7dyFhAoGACR8i\n\
tc7ZJa4aiTdKw9IKYHEGa6FdcHxnpnEgTIAQ5ddF7TwjQiVhjttnaHxZh63OynC4\n\
eolM/sInNnh3Q19F9QBAY6zR6E2riWTNuzHwF+N/SU30PYfcr/xQASl4ak8RI7Nr\n\
iAipdLcbnI7ky6iQ+rd4TgVUo/pHdJt0QRan04MCgYEAnfTPIzly0RwakHFvBk4u\n\
jIN8jBwsHEV9J6JhSniBaf9WY1U1rLcngbKPjvDYCVfsKQXXxGERhhKSyyranXfT\n\
eTMXrLnB3Wzt/P3iJO+26YQySZ7joQasQP+YypxfdWxyCrftyDa5psilyFOQiOxS\n\
sfcNFYDjm7eyux4Iq2lOSXs=\n\
-----END PRIVATE KEY-----\n";

const TEST_RSA2048_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIC6DCCAdCgAwIBAgIUOsmVk5QmPdv+lkdqgYgbutycJO8wDQYJKoZIhvcNAQEL\n\
BQAwFDESMBAGA1UEAwwJdGVzdC0yMDQ4MB4XDTI2MTIyOTAyMjkwM1oXDTI2MTIz\n\
MDAyMjkwM1owFDESMBAGA1UEAwwJdGVzdC0yMDQ4MIIBIjANBgkqhkiG9w0BAQEF\n\
AAOCAQ8AMIIBCgKCAQEAx0V3SThZ4+e24kSGrfdS4LZr/oYLfNLnbK12Ouo150Yu\n\
Exqw2XZOce+/JDx/rUqi2oDs7amvwSgPSq1DRsR1KyuMAuOxDc0oS3slLwu6htcM\n\
6HXVYAdp8aGPx5sDsJMRTwkxt1oEHf/pTjsoHY08jV2GJS4br/ocOtHrNT1xWLOR\n\
qc8ErtYyTFm+w2zPj/JGCFw/I88h7E87zeDzz1WW/johjwyzj7cR5CrjbG9Zw62Q\n\
uM/KktBiXk3iccXr7sA5oa91k4er4Q9E+CL/y2d7cCbzrMKdpTdWOX/MpIp5rtT+\n\
eKp+5gJ2gW0wdXtpV8vDzL/ncWmSGlOiqnOZdUGORwIDAQABozIwMDAdBgNVHQ4E\n\
FgQU4wo+nJXw6aUICWk1WfUI2C52w9EwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG\n\
9w0BAQsFAAOCAQEAjOMr0QThjPr6LO4pqyTJ3mTaSyP3jguq8GicEOyMp05NljXr\n\
YprkWV620d0OCCPbbKkRYliA766tRNOSU3RPAifAYI2nUCvG1JOeYmM1aVW4Cm4G\n\
OdYlUrrS5cf/UMpwC+CHbSUcVccjJNFGuPWqnAloJSUVNV/rE8Xd3Cws7qzbhBCc\n\
qGyVaJw5NYsSG+hPz+x/FMeoDLBXe73vuXU/BOHLHqNqzc9qqWUk8yulkaYhnmZS\n\
sBu/8QjR9ms85pjmmySGP/+Docx7SPwQvLt91AUAT8kvGooMlSVN22GPIGcgUigP\n\
O5FCrWbCS0StWGgIm2tugiCQN7XiCyJAulVMXQ==\n\
-----END CERTIFICATE-----\n";

const TEST_RSA1024_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIB4zCCAUygAwIBAgIUfJBI+Rkwu7MkowRYI+JbYz7o2OQwDQYJKoZIhvcNAQEL\n\
BQAwFDESMBAGA1UEAwwJdGVzdC0xMDI0MB4XDTI2MTIyOTAyMjkwM1oXDTI2MTIz\n\
MDAyMjkwM1owFDESMBAGA1UEAwwJdGVzdC0xMDI0MIGfMA0GCSqGSIb3DQEBAQUA\n\
A4GNADCBiQKBgQDJ9fZbpHJojvXf8pme9eT6GW7065xZa67Hl30KwCruWNc79Fdc\n\
29DELDxjCffof6q1yFZwUDrAnxmRHpfI5DUnbO6Aq/iq00MAbyVEFBTjoE8ZIbKR\n\
S1NKI/yLKBIzVrPOI2KgJTIfy5TjIlxjfC/+OgvJaKSt4n9UdJnT4z5aPwIDAQAB\n\
ozIwMDAdBgNVHQ4EFgQUrjISUp5n+h14GM7bhET4nTZYYT8wDwYDVR0TAQH/BAUw\n\
AwEB/zANBgkqhkiG9w0BAQsFAAOBgQCumAnOawffCIRf9+iMbIVqx2dvy1aNtyNf\n\
vFRyAOXCk7oe1HCdLa0Ivid7oswXogljEiIzTZT3cVJoGGTH0tUYJvCV28NngkVJ\n\
P09yyekWE6EIdiAwDyhxKqHMBYx1U//KibRSyQA3H33c7BSJsNS8EH5YScsje6DM\n\
zMtz6uOAJg==\n\
-----END CERTIFICATE-----\n";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SimpleClaims {
    sub: String,
    iss: String,
    aud: String,
    exp: usize,
}

fn future_exp() -> usize {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as usize
        + 3600
}

#[tokio::test]
async fn hs256_issue_verify_and_reject_tampered() {
    let config =
        JwtAuthConfig::with_secure_secret("super-secret-key-at-least-32-bytes-long", "tideway-it")
            .unwrap()
            .audience("tideway-api");
    let auth = JwtAuth::new(config).unwrap();
    let issuer = auth.issuer();
    let verifier = auth.verifier::<AccessTokenClaims>().unwrap();

    let pair = issuer
        .issue(TokenSubject::new("user-hs256"), false)
        .unwrap();
    let verified = verifier
        .verify_access_token(&pair.access_token)
        .await
        .expect("HS256 token should verify");
    assert_eq!(verified.claims.standard.sub, "user-hs256");

    // Wrong secret must be rejected
    let other_verifier =
        JwtVerifier::<AccessTokenClaims>::from_secret_checked(b"another-secret-key-32-bytes-long")
            .unwrap()
            .with_issuer("tideway-it")
            .with_audience("tideway-api");
    assert!(
        other_verifier
            .verify_access_token(&pair.access_token)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rs256_pem_and_jwks_roundtrip() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use rsa::traits::PublicKeyParts;

    let private = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let private_pem = private.to_pkcs8_pem(LineEnding::LF).unwrap();
    let public_pem = private
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();

    // 1. Paired RS256 PEM issuance & verification via JwtAuth
    let auth = JwtAuth::new(
        JwtAuthConfig::with_rsa_key_pair(private_pem.as_bytes(), public_pem.as_bytes(), "issuer")
            .unwrap()
            .audience("aud-1")
            .key_id("kid-rs256"),
    )
    .unwrap();
    let pair = auth
        .issuer()
        .issue(TokenSubject::new("user-rs256"), false)
        .unwrap();
    let verified = auth
        .verifier::<AccessTokenClaims>()
        .unwrap()
        .verify_access_token(&pair.access_token)
        .await
        .expect("RS256 PEM token should verify");
    assert_eq!(verified.claims.standard.sub, "user-rs256");

    // 2. JWKS verification (Apple/Google OIDC style: RSA n/e components + kid)
    let jwks_payload = json!({
        "keys": [{
            "kty": "RSA",
            "kid": "kid-rs256",
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(private.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(private.e().to_bytes_be()),
        }]
    });

    let app = Router::new().route(
        "/jwks",
        get(move || {
            let body = jwks_payload.clone();
            async move { Json(body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let jwks_verifier = JwtVerifier::<AccessTokenClaims>::from_jwks_url(
        format!("http://{addr}/jwks"),
        Algorithm::RS256,
    )
    .await
    .expect("JWKS fetch should succeed")
    .with_issuer("issuer")
    .with_audience("aud-1");

    let jwks_verified = jwks_verifier
        .verify_access_token(&pair.access_token)
        .await
        .expect("RS256 token should verify against JWKS");
    assert_eq!(jwks_verified.claims.standard.sub, "user-rs256");

    // Tampered payload must be rejected
    let mut parts: Vec<&str> = pair.access_token.split('.').collect();
    assert_eq!(parts.len(), 3);
    parts[1] = "eyJzdWIiOiJhdHRhY2tlciJ9";
    let tampered = parts.join(".");
    assert!(jwks_verifier.verify_access_token(&tampered).await.is_err());

    server.abort();
}

#[tokio::test]
async fn rsa_keys_below_2048_bits_are_rejected_across_all_paths() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use rsa::traits::PublicKeyParts;

    let weak_private = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
    let weak_priv_pkcs8 = weak_private.to_pkcs8_pem(LineEnding::LF).unwrap();
    let weak_priv_pkcs1 = weak_private.to_pkcs1_pem(LineEnding::LF).unwrap();
    let weak_pub_spki = weak_private
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let weak_pub_pkcs1 = weak_private
        .to_public_key()
        .to_pkcs1_pem(LineEnding::LF)
        .unwrap();

    // 1. JwtIssuer::new rejects both PKCS#8 and PKCS#1 < 2048-bit private keys
    assert!(
        JwtIssuer::new(JwtIssuerConfig::with_rsa_private_key(
            weak_priv_pkcs8.as_bytes().to_vec(),
            "issuer",
        ))
        .is_err()
    );
    assert!(
        JwtIssuer::new(JwtIssuerConfig::with_rsa_private_key(
            weak_priv_pkcs1.as_bytes().to_vec(),
            "issuer",
        ))
        .is_err()
    );

    // 2. JwtVerifier::from_rsa_pem rejects both SPKI and PKCS#1 < 2048-bit public keys
    assert!(JwtVerifier::<SimpleClaims>::from_rsa_pem(weak_pub_spki.as_bytes()).is_err());
    assert!(JwtVerifier::<SimpleClaims>::from_rsa_pem(weak_pub_pkcs1.as_bytes()).is_err());

    // 3. JwtAuthConfig::with_rsa_key_pair rejects < 2048-bit keypair
    assert!(
        JwtAuthConfig::with_rsa_key_pair(
            weak_priv_pkcs8.as_bytes(),
            weak_pub_spki.as_bytes(),
            "issuer",
        )
        .is_err()
    );

    // 4. TokenRefreshFlow::with_rsa_public_key rejects < 2048-bit public key
    struct DummyStore;
    #[async_trait::async_trait]
    impl RefreshTokenStore for DummyStore {
        async fn is_family_revoked(&self, _family: &str) -> tideway::Result<bool> {
            Ok(false)
        }
        async fn revoke_family(&self, _family: &str) -> tideway::Result<()> {
            Ok(())
        }
        async fn revoke_all_for_user(&self, _user_id: &str) -> tideway::Result<()> {
            Ok(())
        }
        async fn get_family_generation(&self, _family: &str) -> tideway::Result<Option<u32>> {
            Ok(None)
        }
        async fn set_family_generation(
            &self,
            _family: &str,
            _generation: u32,
        ) -> tideway::Result<()> {
            Ok(())
        }
        async fn associate_family_with_user(
            &self,
            _family: &str,
            _user_id: &str,
        ) -> tideway::Result<()> {
            Ok(())
        }
    }
    struct DummyLoader;
    #[async_trait::async_trait]
    impl UserLoader for DummyLoader {
        type User = ();
        async fn load_user(&self, _user_id: &str) -> tideway::Result<Option<Self::User>> {
            Ok(None)
        }
        fn user_email(&self, _user: &Self::User) -> Option<String> {
            None
        }
        fn user_name(&self, _user: &Self::User) -> Option<String> {
            None
        }
    }
    let hs_issuer = JwtIssuer::new(
        JwtIssuerConfig::with_secure_secret("super-secret-key-at-least-32-bytes-long", "issuer")
            .unwrap(),
    )
    .unwrap();
    assert!(
        TokenRefreshFlow::with_rsa_public_key(
            hs_issuer,
            DummyStore,
            DummyLoader,
            weak_pub_spki.as_bytes(),
        )
        .is_err()
    );

    // 5. JWKS rejects < 2048-bit RSA modulus
    let weak_jwks = json!({
        "keys": [{
            "kty": "RSA",
            "kid": "weak-1024",
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(weak_private.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(weak_private.e().to_bytes_be()),
        }]
    });
    let app = Router::new().route(
        "/jwks",
        get(move || {
            let body = weak_jwks.clone();
            async move { Json(body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let jwks_result =
        JwtVerifier::<SimpleClaims>::from_jwks_url(format!("http://{addr}/jwks"), Algorithm::RS256)
            .await;
    assert!(
        jwks_result.is_err(),
        "JWKS with only a 1024-bit RSA key must be rejected"
    );

    server.abort();

    // 6. Valid 2048-bit X.509 CERTIFICATE PEM is accepted; 1024-bit CERTIFICATE PEM is rejected
    let cert_auth = JwtAuth::new(
        JwtAuthConfig::with_rsa_key_pair(
            TEST_RSA2048_PRIVATE_PEM,
            TEST_RSA2048_CERT_PEM,
            "cert-issuer",
        )
        .expect("2048-bit X.509 RSA certificate should be accepted")
        .audience("cert-aud"),
    )
    .unwrap();
    let cert_pair = cert_auth
        .issuer()
        .issue(TokenSubject::new("user-cert"), false)
        .unwrap();
    let cert_verified = cert_auth
        .verifier::<AccessTokenClaims>()
        .unwrap()
        .verify_access_token(&cert_pair.access_token)
        .await
        .expect("RS256 token should verify against 2048-bit X.509 certificate");
    assert_eq!(cert_verified.claims.standard.sub, "user-cert");

    assert!(
        JwtVerifier::<SimpleClaims>::from_rsa_pem(TEST_RSA1024_CERT_PEM).is_err(),
        "1024-bit X.509 RSA certificate must be rejected"
    );
}

#[test]
fn es256_sign_and_verify_roundtrip() {
    // Constructing JwtIssuer ensures Tideway installs a CryptoProvider when both
    // `jwt-aws-lc-rs` and `jwt-rust-crypto` are unified (e.g., `--all-features`).
    let _ = JwtIssuer::new(
        JwtIssuerConfig::with_secure_secret("super-secret-key-at-least-32-bytes-long", "tideway")
            .unwrap(),
    )
    .unwrap();

    let encoding_key = EncodingKey::from_ec_pem(TEST_ES256_PRIVATE_PEM).unwrap();
    let decoding_key = DecodingKey::from_ec_pem(TEST_ES256_PUBLIC_PEM).unwrap();

    let claims = SimpleClaims {
        sub: "apple-client-id".to_string(),
        iss: "apple-team-id".to_string(),
        aud: "https://appleid.apple.com".to_string(),
        exp: future_exp(),
    };

    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("apple-key-id".to_string());

    let token = encode(&header, &claims, &encoding_key).expect("ES256 signing should succeed");

    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["apple-team-id"]);
    validation.set_audience(&["https://appleid.apple.com"]);

    let decoded = decode::<SimpleClaims>(&token, &decoding_key, &validation)
        .expect("ES256 verification should succeed");
    assert_eq!(decoded.claims, claims);

    // Algorithm mismatch must be rejected
    let wrong_alg = Validation::new(Algorithm::RS256);
    assert!(decode::<SimpleClaims>(&token, &decoding_key, &wrong_alg).is_err());

    // Tampered signature must be rejected (flip first byte of the raw signature)
    let mut parts: Vec<String> = token.split('.').map(ToOwned::to_owned).collect();
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
    sig_bytes[0] ^= 0x01;
    parts[2] = URL_SAFE_NO_PAD.encode(sig_bytes);
    let tampered = parts.join(".");
    assert!(decode::<SimpleClaims>(&tampered, &decoding_key, &validation).is_err());
}

#[test]
fn custom_crypto_provider_installed_first_is_preserved_in_isolated_process() {
    if support::isolated(
        module_path!(),
        "custom_crypto_provider_installed_first_is_preserved_in_isolated_process",
        |_| {},
    ) {
        return;
    }

    static CUSTOM_CALLED: AtomicBool = AtomicBool::new(false);

    fn active_builtin_provider() -> &'static jsonwebtoken::crypto::CryptoProvider {
        #[cfg(feature = "jwt-aws-lc-rs")]
        {
            &jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER
        }
        #[cfg(all(feature = "jwt-rust-crypto", not(feature = "jwt-aws-lc-rs")))]
        {
            &jsonwebtoken::crypto::rust_crypto::DEFAULT_PROVIDER
        }
    }

    fn custom_signer(
        alg: &Algorithm,
        key: &EncodingKey,
    ) -> jsonwebtoken::errors::Result<Box<dyn jsonwebtoken::crypto::JwtSigner>> {
        CUSTOM_CALLED.store(true, Ordering::SeqCst);
        (active_builtin_provider().signer_factory)(alg, key)
    }

    fn custom_verifier(
        alg: &Algorithm,
        key: &DecodingKey,
    ) -> jsonwebtoken::errors::Result<Box<dyn jsonwebtoken::crypto::JwtVerifier>> {
        (active_builtin_provider().verifier_factory)(alg, key)
    }

    static CUSTOM_PROVIDER: jsonwebtoken::crypto::CryptoProvider =
        jsonwebtoken::crypto::CryptoProvider {
            signer_factory: custom_signer,
            verifier_factory: custom_verifier,
            jwk_utils: jsonwebtoken::crypto::JwkUtils::new_unimplemented(),
        };

    CUSTOM_PROVIDER
        .install_default()
        .expect("fresh child process should allow installing custom CryptoProvider");

    let issuer = JwtIssuer::new(
        JwtIssuerConfig::with_secure_secret("super-secret-key-at-least-32-bytes-long", "tideway")
            .unwrap(),
    )
    .unwrap();
    let _pair = issuer
        .issue(TokenSubject::new("user-custom"), false)
        .unwrap();

    assert!(
        CUSTOM_CALLED.load(Ordering::SeqCst),
        "Tideway must preserve a caller-installed CryptoProvider"
    );
}
