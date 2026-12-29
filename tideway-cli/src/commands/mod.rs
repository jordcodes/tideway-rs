//! CLI commands

pub mod add;
pub mod app_builder;
pub mod backend;
pub mod client;
pub mod dev;
pub mod doctor;
pub mod file_ops;
pub mod generate;
pub mod init;
pub mod messaging;
pub mod migrate;
pub(crate) mod migration_naming;
pub(crate) mod naming;
pub mod new;
pub mod resource;
pub mod seed;
pub mod setup;
pub mod templates;

/// Returns true if an enabled Tideway Cargo feature satisfies a canonical capability
/// (including granular `*-core` and driver-specific variants).
pub(crate) fn tideway_feature_satisfies(enabled: &str, canonical: &str) -> bool {
    if enabled == canonical {
        return true;
    }
    match canonical {
        "database" => matches!(
            enabled,
            "database-core"
                | "database-postgres"
                | "database-sqlite"
                | "database-sqlx"
                | "billing-seaorm"
                | "billing-seaorm-core"
                | "credits-seaorm"
                | "credits-seaorm-core"
                | "organizations-seaorm"
                | "organizations-seaorm-core"
                | "api-keys-seaorm"
                | "api-keys-seaorm-core"
        ),
        "auth" => matches!(
            enabled,
            "auth-core"
                | "auth-mfa"
                | "auth-mfa-core"
                | "auth-oauth"
                | "auth-oauth-core"
                | "test-auth-bypass"
                | "test-auth-bypass-core"
                | "api-keys-seaorm"
                | "api-keys-seaorm-core"
                | "organizations"
                | "organizations-core"
                | "organizations-seaorm"
                | "organizations-seaorm-core"
                | "organizations-billing"
                | "organizations-billing-core"
                | "test-organizations"
                | "test-organizations-core"
        ),
        "auth-mfa" => enabled == "auth-mfa-core",
        "auth-oauth" => enabled == "auth-oauth-core",
        "billing" => matches!(
            enabled,
            "billing-seaorm"
                | "billing-seaorm-core"
                | "credits-stripe"
                | "organizations-billing"
                | "organizations-billing-core"
        ),
        "billing-seaorm" => enabled == "billing-seaorm-core",
        "credits" => matches!(
            enabled,
            "credits-seaorm" | "credits-seaorm-core" | "credits-stripe"
        ),
        "credits-seaorm" => enabled == "credits-seaorm-core",
        "api-keys-seaorm" => enabled == "api-keys-seaorm-core",
        "organizations" => matches!(
            enabled,
            "organizations-core"
                | "organizations-seaorm"
                | "organizations-seaorm-core"
                | "organizations-billing"
                | "organizations-billing-core"
                | "test-organizations"
                | "test-organizations-core"
        ),
        "organizations-seaorm" => enabled == "organizations-seaorm-core",
        "openapi" => matches!(enabled, "openapi-core" | "openapi-swagger-ui"),
        "openapi-swagger-ui" => enabled == "openapi",
        _ => false,
    }
}

#[cfg(test)]
mod feature_alias_tests {
    use super::tideway_feature_satisfies;

    #[test]
    fn granular_features_satisfy_canonical_capabilities() {
        assert!(tideway_feature_satisfies("database-postgres", "database"));
        assert!(tideway_feature_satisfies("database-sqlite", "database"));
        assert!(tideway_feature_satisfies("database-core", "database"));
        assert!(tideway_feature_satisfies("billing-seaorm-core", "database"));
        assert!(tideway_feature_satisfies("billing-seaorm-core", "billing"));
        assert!(tideway_feature_satisfies(
            "billing-seaorm-core",
            "billing-seaorm"
        ));
        assert!(tideway_feature_satisfies(
            "credits-seaorm-core",
            "credits-seaorm"
        ));
        assert!(tideway_feature_satisfies(
            "api-keys-seaorm-core",
            "api-keys-seaorm"
        ));
        assert!(tideway_feature_satisfies("auth-core", "auth"));
        assert!(tideway_feature_satisfies("auth-mfa-core", "auth"));
        assert!(tideway_feature_satisfies("auth-mfa-core", "auth-mfa"));
        assert!(tideway_feature_satisfies("auth-oauth-core", "auth-oauth"));
        assert!(tideway_feature_satisfies(
            "organizations-core",
            "organizations"
        ));
        assert!(tideway_feature_satisfies(
            "organizations-seaorm-core",
            "organizations"
        ));
        assert!(tideway_feature_satisfies("openapi-core", "openapi"));
        assert!(tideway_feature_satisfies("openapi-swagger-ui", "openapi"));
        assert!(tideway_feature_satisfies("openapi", "openapi-swagger-ui"));
        assert!(!tideway_feature_satisfies(
            "openapi-core",
            "openapi-swagger-ui"
        ));
        assert!(!tideway_feature_satisfies("macros", "openapi"));
        assert!(!tideway_feature_satisfies("database-postgres", "auth"));
        assert!(!tideway_feature_satisfies("auth-core", "database"));
    }
}
