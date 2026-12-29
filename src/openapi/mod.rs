//! OpenAPI/Swagger documentation support.
//!
//! Provides automatic API documentation generation using utoipa
//! and Swagger UI for interactive API exploration.

pub mod config;

pub use config::{OpenApiConfig, OpenApiVisibility};

#[cfg(feature = "openapi-core")]
use axum::{Json, Router, routing::get};
#[cfg(feature = "openapi-swagger-ui")]
use utoipa_swagger_ui::SwaggerUi;

/// Tag that marks an operation as internal for [`OpenApiVisibility`] filtering.
pub const INTERNAL_TAG: &str = "internal";

/// Create a router with Swagger UI and OpenAPI spec endpoints
///
/// The served document is filtered by `config.visibility` first.
#[cfg(feature = "openapi-core")]
pub fn create_openapi_router(openapi: utoipa::openapi::OpenApi, config: &OpenApiConfig) -> Router {
    let openapi = filter_openapi(openapi, &config.visibility);
    let mut router = Router::new();

    #[cfg(feature = "openapi-swagger-ui")]
    let mount_swagger_ui = config.swagger_ui;
    #[cfg(not(feature = "openapi-swagger-ui"))]
    let mount_swagger_ui = {
        if config.swagger_ui {
            tracing::warn!(
                path = config.swagger_ui_path,
                "Swagger UI requested in OpenApiConfig, but the `openapi-swagger-ui` feature is not enabled"
            );
        }
        false
    };

    // Swagger UI already serves the configured spec URL via `.url(...)`, so only
    // mount a separate JSON route when the spec is requested without Swagger UI.
    if config.serve_spec && !mount_swagger_ui {
        let openapi_clone = openapi.clone();
        let spec_path = config.spec_path.clone();

        router = router.route(
            &spec_path,
            get(move || async move { Json(openapi_clone.clone()) }),
        );

        tracing::info!(path = spec_path, "OpenAPI spec endpoint enabled");
    }

    // Add Swagger UI if enabled
    #[cfg(feature = "openapi-swagger-ui")]
    if mount_swagger_ui {
        let swagger_ui =
            SwaggerUi::new(config.swagger_ui_path.clone()).url(config.spec_path.clone(), openapi);

        router = router.merge(swagger_ui);

        tracing::info!(path = config.swagger_ui_path, "Swagger UI enabled");
    }

    router
}

/// Remove operations that `visibility` excludes.
///
/// [`OpenApiVisibility::PublicOnly`] drops operations tagged [`INTERNAL_TAG`] (case-insensitive),
/// [`OpenApiVisibility::InternalOnly`] keeps only those, and [`OpenApiVisibility::All`] returns the
/// document unchanged. Paths left without operations are removed.
#[cfg(feature = "openapi-core")]
#[must_use]
pub fn filter_openapi(
    mut openapi: utoipa::openapi::OpenApi,
    visibility: &OpenApiVisibility,
) -> utoipa::openapi::OpenApi {
    let keep_internal = match visibility {
        OpenApiVisibility::All => return openapi,
        OpenApiVisibility::PublicOnly => false,
        OpenApiVisibility::InternalOnly => true,
    };
    let is_internal = |op: &utoipa::openapi::path::Operation| {
        op.tags
            .iter()
            .flatten()
            .any(|tag| tag.eq_ignore_ascii_case(INTERNAL_TAG))
    };

    openapi.paths.paths.retain(|_, item| {
        for op in [
            &mut item.get,
            &mut item.put,
            &mut item.post,
            &mut item.delete,
            &mut item.options,
            &mut item.head,
            &mut item.patch,
            &mut item.trace,
        ] {
            if op
                .as_ref()
                .is_some_and(|op| is_internal(op) != keep_internal)
            {
                *op = None;
            }
        }
        [
            &item.get,
            &item.put,
            &item.post,
            &item.delete,
            &item.options,
            &item.head,
            &item.patch,
            &item.trace,
        ]
        .iter()
        .any(|op| op.is_some())
    });

    if !keep_internal && let Some(tags) = &mut openapi.tags {
        tags.retain(|tag| !tag.name.eq_ignore_ascii_case(INTERNAL_TAG));
    }

    openapi
}

/// Merge multiple OpenAPI specs into one.
///
/// This is useful when you define smaller `#[derive(OpenApi)]` docs per module.
#[cfg(feature = "openapi-core")]
pub fn merge_openapi(mut docs: Vec<utoipa::openapi::OpenApi>) -> utoipa::openapi::OpenApi {
    let mut iter = docs.drain(..);
    let Some(mut openapi) = iter.next() else {
        let info = utoipa::openapi::Info::new("tideway", "0.0.0");
        return utoipa::openapi::OpenApi::new(info, utoipa::openapi::Paths::new());
    };

    for doc in iter {
        openapi.merge(doc);
    }

    openapi
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::*;
    use utoipa::OpenApi;

    mod merge_docs {
        use utoipa::OpenApi;

        #[derive(OpenApi)]
        #[openapi(paths())]
        pub struct DocOne;

        #[derive(OpenApi)]
        #[openapi(paths())]
        pub struct DocTwo;
    }

    #[derive(utoipa::ToSchema)]
    struct DummySchema;

    crate::openapi_components!(ComponentsDoc, schemas(DummySchema));

    #[derive(OpenApi)]
    #[openapi(paths())]
    struct ADoc;

    #[derive(OpenApi)]
    #[openapi(paths())]
    struct BDoc;

    #[test]
    fn test_openapi_merge_macro() {
        let openapi = crate::openapi_merge!(ADoc, BDoc);
        let title = openapi.info.title;
        assert!(!title.is_empty());
    }

    #[test]
    fn test_openapi_merge_macro_single_doc() {
        let openapi = crate::openapi_merge!(ADoc);
        let title = openapi.info.title;
        assert!(!title.is_empty());
    }

    #[test]
    fn test_merge_openapi_empty() {
        let openapi = merge_openapi(Vec::new());
        assert_eq!(openapi.info.title, "tideway");
    }

    #[test]
    fn test_openapi_doc_macro() {
        crate::openapi_doc!(DocOne, paths());
        crate::openapi_doc!(pub(crate) DocTwo, paths());

        let openapi = crate::openapi_merge!(DocOne, DocTwo);
        assert!(!openapi.info.title.is_empty());
    }

    #[test]
    fn test_openapi_components_macro() {
        let openapi = ComponentsDoc::openapi();
        assert!(!openapi.info.title.is_empty());
    }

    #[test]
    fn test_create_openapi_router_with_swagger_and_spec_enabled() {
        let config = OpenApiConfig {
            enabled: true,
            swagger_ui: true,
            serve_spec: true,
            ..Default::default()
        };

        let router = create_openapi_router(ADoc::openapi(), &config);
        let _ = router;
    }

    fn visibility_fixture() -> utoipa::openapi::OpenApi {
        use utoipa::openapi::path::{HttpMethod, OperationBuilder, PathItem};
        use utoipa::openapi::{OpenApiBuilder, PathsBuilder, tag::TagBuilder};

        let op = |tag: &str| OperationBuilder::new().tag(tag).build();
        let mut mixed = PathItem::new(HttpMethod::Get, op("customers"));
        mixed.delete = Some(op("Internal"));
        OpenApiBuilder::new()
            .paths(PathsBuilder::new().path("/customers", mixed).path(
                "/admin/jobs",
                PathItem::new(HttpMethod::Post, op("internal")),
            ))
            .tags(Some([
                TagBuilder::new().name("customers").build(),
                TagBuilder::new().name("internal").build(),
            ]))
            .build()
    }

    #[test]
    fn test_filter_openapi_public_only_drops_internal_operations() {
        let openapi = filter_openapi(visibility_fixture(), &OpenApiVisibility::PublicOnly);
        let json = serde_json::to_value(&openapi).unwrap();

        assert!(json["paths"].get("/admin/jobs").is_none());
        assert!(json["paths"]["/customers"].get("get").is_some());
        assert!(json["paths"]["/customers"].get("delete").is_none());
        assert!(!json.to_string().to_lowercase().contains("internal"));
    }

    #[test]
    fn test_filter_openapi_internal_only_and_all() {
        let internal = filter_openapi(visibility_fixture(), &OpenApiVisibility::InternalOnly);
        let json = serde_json::to_value(&internal).unwrap();
        assert!(json["paths"]["/admin/jobs"].get("post").is_some());
        assert!(json["paths"]["/customers"].get("get").is_none());
        assert!(json["paths"]["/customers"].get("delete").is_some());

        let all = filter_openapi(visibility_fixture(), &OpenApiVisibility::All);
        assert_eq!(
            serde_json::to_value(&all).unwrap(),
            serde_json::to_value(visibility_fixture()).unwrap()
        );
    }

    #[tokio::test]
    async fn test_served_spec_respects_visibility() {
        use tower::ServiceExt;

        for swagger_ui in [false, true] {
            let config = OpenApiConfig {
                enabled: true,
                swagger_ui,
                serve_spec: true,
                visibility: OpenApiVisibility::PublicOnly,
                ..Default::default()
            };
            let response = create_openapi_router(visibility_fixture(), &config)
                .oneshot(
                    axum::http::Request::get(&config.spec_path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(body.contains("/customers"), "swagger_ui={swagger_ui}");
            assert!(!body.contains("/admin/jobs"), "swagger_ui={swagger_ui}");
        }
    }

    #[test]
    fn test_openapi_merge_module_macro() {
        let openapi = crate::openapi_merge_module!(merge_docs, DocOne, DocTwo);
        assert!(!openapi.info.title.is_empty());
    }
}

/// Helper macro to reduce boilerplate for common response patterns
#[cfg(feature = "openapi-core")]
#[macro_export]
macro_rules! openapi_path {
    (
        $method:ident,
        path = $path:expr,
        tag = $tag:expr,
        summary = $summary:expr,
        request_body = $request:ty,
        response = $response:ty
    ) => {
        #[utoipa::path(
            $method,
            path = $path,
            tag = $tag,
            summary = $summary,
            request_body = $request,
            responses(
                (status = 200, description = "Success", body = $response),
                (status = 401, description = "Unauthorized"),
                (status = 500, description = "Internal server error")
            ),
            security(("bearer_auth" = []))
        )]
    };
}

/// Define a lightweight `OpenApi` doc struct with less boilerplate.
///
/// # Example
/// ```ignore
/// tideway::openapi_doc!(pub(crate) UsersDoc, paths(crate::routes::users::list_users));
/// ```
#[cfg(feature = "openapi-core")]
#[macro_export]
macro_rules! openapi_doc {
    ($vis:vis $name:ident, $($openapi:tt)+) => {
        #[derive(utoipa::OpenApi)]
        #[openapi($($openapi)+)]
        $vis struct $name;
    };
    ($name:ident, $($openapi:tt)+) => {
        #[derive(utoipa::OpenApi)]
        #[openapi($($openapi)+)]
        struct $name;
    };
}

/// Define an OpenAPI components-only doc struct.
///
/// # Example
/// ```ignore
/// tideway::openapi_components!(pub(crate) ComponentsDoc, schemas(Foo, Bar));
/// ```
#[cfg(feature = "openapi-core")]
#[macro_export]
macro_rules! openapi_components {
    ($vis:vis $name:ident, schemas($($schema:ty),+ $(,)?), modifiers($($modifier:tt)+)) => {
        #[derive(utoipa::OpenApi)]
        #[openapi(components(schemas($($schema),+)), modifiers($($modifier)+))]
        $vis struct $name;
    };
    ($vis:vis $name:ident, schemas($($schema:ty),+ $(,)?)) => {
        #[derive(utoipa::OpenApi)]
        #[openapi(components(schemas($($schema),+)))]
        $vis struct $name;
    };
    ($name:ident, schemas($($schema:ty),+ $(,)?), modifiers($($modifier:tt)+)) => {
        #[derive(utoipa::OpenApi)]
        #[openapi(components(schemas($($schema),+)), modifiers($($modifier)+))]
        struct $name;
    };
    ($name:ident, schemas($($schema:ty),+ $(,)?)) => {
        #[derive(utoipa::OpenApi)]
        #[openapi(components(schemas($($schema),+)))]
        struct $name;
    };
}

/// Merge multiple `OpenApi` derives into a single spec.
///
/// # Example
/// ```ignore
/// let openapi = tideway::openapi_merge!(AuthDoc, BillingDoc, AdminDoc);
/// ```
#[cfg(feature = "openapi-core")]
#[macro_export]
macro_rules! openapi_merge {
    ($first:ty $(, $rest:ty)* $(,)?) => {{
        $crate::openapi::merge_openapi(vec![
            <$first as utoipa::OpenApi>::openapi()
            $(, <$rest as utoipa::OpenApi>::openapi())*
        ])
    }};
}

/// Merge multiple docs from the same module without repeating the module path.
///
/// # Example
/// ```ignore
/// let openapi = tideway::openapi_merge_module!(openapi_docs, UsersDoc, BillingDoc);
/// ```
#[cfg(feature = "openapi-core")]
#[macro_export]
macro_rules! openapi_merge_module {
    ($module:ident, $first:ident $(, $rest:ident)* $(,)?) => {
        $crate::openapi_merge!(
            $module::$first
            $(, $module::$rest)*
        )
    };
}
