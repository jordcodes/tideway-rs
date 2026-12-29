use std::sync::Arc;

use crate::observability::ErrorReporter;

#[cfg(feature = "metrics")]
use crate::metrics::MetricsCollector;
#[cfg(feature = "cache")]
use crate::traits::cache::Cache;
#[cfg(feature = "database-core")]
use crate::traits::database::DatabasePool;
#[cfg(feature = "jobs")]
use crate::traits::job::JobQueue;
#[cfg(feature = "email")]
use crate::traits::mailer::Mailer;
#[cfg(feature = "sessions")]
use crate::traits::session::SessionStore;
#[cfg(feature = "storage")]
use crate::traits::storage::FileStorage;
#[cfg(feature = "websocket")]
use crate::websocket::ConnectionManager;

/// Application context for dependency injection and shared state
///
/// This struct holds references to application-wide dependencies like
/// database connections, cache, and session stores. All dependencies
/// are optional and can be accessed via trait objects.
#[derive(Clone)]
pub struct AppContext {
    #[cfg(feature = "database-core")]
    pub(crate) database: Option<Arc<dyn DatabasePool>>,

    #[cfg(feature = "cache")]
    pub(crate) cache: Option<Arc<dyn Cache>>,

    #[cfg(feature = "sessions")]
    pub(crate) sessions: Option<Arc<dyn SessionStore>>,

    #[cfg(feature = "jobs")]
    pub(crate) jobs: Option<Arc<dyn JobQueue>>,

    #[cfg(feature = "websocket")]
    pub(crate) websocket_manager: Option<Arc<ConnectionManager>>,

    #[cfg(feature = "metrics")]
    pub(crate) metrics: Option<Arc<MetricsCollector>>,

    #[cfg(feature = "email")]
    pub(crate) mailer: Option<Arc<dyn Mailer>>,

    #[cfg(feature = "storage")]
    pub(crate) storage: Option<Arc<dyn FileStorage>>,

    /// Authentication provider (application-specific)
    ///
    /// Note: Stored as `Arc<dyn Any>` due to AuthProvider's associated types.
    /// Applications should downcast to their concrete auth provider type when needed.
    pub(crate) auth_provider: Option<Arc<dyn std::any::Any + Send + Sync>>,

    /// Error tracker hook for 5xx responses, panics and failed jobs
    pub(crate) error_reporter: Option<Arc<dyn ErrorReporter>>,
}

/// Internal request-extension wrapper for typed auth-provider lookup.
#[cfg(feature = "auth-core")]
#[derive(Clone)]
pub(crate) struct AuthProviderExtension(pub Arc<dyn std::any::Any + Send + Sync>);

impl AppContext {
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "database-core")]
            database: None,
            #[cfg(feature = "cache")]
            cache: None,
            #[cfg(feature = "sessions")]
            sessions: None,
            #[cfg(feature = "jobs")]
            jobs: None,
            #[cfg(feature = "websocket")]
            websocket_manager: None,
            #[cfg(feature = "metrics")]
            metrics: None,
            #[cfg(feature = "email")]
            mailer: None,
            #[cfg(feature = "storage")]
            storage: None,
            auth_provider: None,
            error_reporter: None,
        }
    }

    /// Builder pattern for constructing AppContext
    pub fn builder() -> AppContextBuilder {
        AppContextBuilder::new()
    }

    /// Create a builder pre-populated with the current context values.
    pub fn to_builder(&self) -> AppContextBuilder {
        AppContextBuilder {
            #[cfg(feature = "database-core")]
            database: self.database.clone(),
            #[cfg(feature = "cache")]
            cache: self.cache.clone(),
            #[cfg(feature = "sessions")]
            sessions: self.sessions.clone(),
            #[cfg(feature = "jobs")]
            jobs: self.jobs.clone(),
            #[cfg(feature = "websocket")]
            websocket_manager: self.websocket_manager.clone(),
            #[cfg(feature = "metrics")]
            metrics: self.metrics.clone(),
            #[cfg(feature = "email")]
            mailer: self.mailer.clone(),
            #[cfg(feature = "storage")]
            storage: self.storage.clone(),
            auth_provider: self.auth_provider.clone(),
            error_reporter: self.error_reporter.clone(),
        }
    }

    /// Get the database pool, returning an error if not configured
    #[cfg(feature = "database-core")]
    pub fn database(&self) -> crate::error::Result<&Arc<dyn DatabasePool>> {
        self.database
            .as_ref()
            .ok_or_else(|| crate::error::TidewayError::internal("Database pool not configured"))
    }

    /// Get the database pool as an Option
    #[cfg(feature = "database-core")]
    pub fn database_opt(&self) -> Option<&Arc<dyn DatabasePool>> {
        self.database.as_ref()
    }

    /// Get the cache, returning an error if not configured
    #[cfg(feature = "cache")]
    pub fn cache(&self) -> crate::error::Result<&Arc<dyn Cache>> {
        self.cache
            .as_ref()
            .ok_or_else(|| crate::error::TidewayError::internal("Cache not configured"))
    }

    /// Get the cache as an Option
    #[cfg(feature = "cache")]
    pub fn cache_opt(&self) -> Option<&Arc<dyn Cache>> {
        self.cache.as_ref()
    }

    /// Get the session store, returning an error if not configured
    #[cfg(feature = "sessions")]
    pub fn sessions(&self) -> crate::error::Result<&Arc<dyn SessionStore>> {
        self.sessions
            .as_ref()
            .ok_or_else(|| crate::error::TidewayError::internal("Session store not configured"))
    }

    /// Get the session store as an Option
    #[cfg(feature = "sessions")]
    pub fn sessions_opt(&self) -> Option<&Arc<dyn SessionStore>> {
        self.sessions.as_ref()
    }

    /// Get the job queue, returning an error if not configured
    #[cfg(feature = "jobs")]
    pub fn jobs(&self) -> crate::error::Result<&Arc<dyn JobQueue>> {
        self.jobs
            .as_ref()
            .ok_or_else(|| crate::error::TidewayError::internal("Job queue not configured"))
    }

    /// Get the job queue as an Option
    #[cfg(feature = "jobs")]
    pub fn jobs_opt(&self) -> Option<&Arc<dyn JobQueue>> {
        self.jobs.as_ref()
    }

    /// Get the WebSocket manager, returning an error if not configured
    #[cfg(feature = "websocket")]
    pub fn websocket_manager(&self) -> crate::error::Result<Arc<ConnectionManager>> {
        self.websocket_manager
            .clone()
            .ok_or_else(|| crate::error::TidewayError::internal("WebSocket manager not configured"))
    }

    /// Get the WebSocket manager as an Option
    #[cfg(feature = "websocket")]
    pub fn websocket_manager_opt(&self) -> Option<Arc<ConnectionManager>> {
        self.websocket_manager.clone()
    }

    /// Get the metrics collector, returning an error if not configured
    #[cfg(feature = "metrics")]
    pub fn metrics(&self) -> crate::error::Result<&Arc<MetricsCollector>> {
        self.metrics
            .as_ref()
            .ok_or_else(|| crate::error::TidewayError::internal("Metrics collector not configured"))
    }

    /// Get the metrics collector as an Option
    #[cfg(feature = "metrics")]
    pub fn metrics_opt(&self) -> Option<&Arc<MetricsCollector>> {
        self.metrics.as_ref()
    }

    /// Get the mailer, returning an error if not configured
    #[cfg(feature = "email")]
    pub fn mailer(&self) -> crate::error::Result<&Arc<dyn Mailer>> {
        self.mailer
            .as_ref()
            .ok_or_else(|| crate::error::TidewayError::internal("Mailer not configured"))
    }

    /// Get the mailer as an Option
    #[cfg(feature = "email")]
    pub fn mailer_opt(&self) -> Option<&Arc<dyn Mailer>> {
        self.mailer.as_ref()
    }

    /// Get the file storage, returning an error if not configured
    #[cfg(feature = "storage")]
    pub fn storage(&self) -> crate::error::Result<&Arc<dyn FileStorage>> {
        self.storage
            .as_ref()
            .ok_or_else(|| crate::error::TidewayError::internal("File storage not configured"))
    }

    /// Get the file storage as an Option
    #[cfg(feature = "storage")]
    pub fn storage_opt(&self) -> Option<&Arc<dyn FileStorage>> {
        self.storage.as_ref()
    }

    /// Get the error reporter as an Option
    pub fn error_reporter_opt(&self) -> Option<&Arc<dyn ErrorReporter>> {
        self.error_reporter.as_ref()
    }

    /// Get the auth provider, downcast to the concrete type
    ///
    /// # Example
    /// ```ignore
    /// if let Some(provider) = ctx.auth_provider_opt::<OutsetaAuthProvider>() {
    ///     // Use provider
    /// }
    /// ```
    pub fn auth_provider_opt<T: 'static>(&self) -> Option<&T> {
        self.auth_provider
            .as_ref()
            .and_then(|p| p.downcast_ref::<T>())
    }

    /// Get the auth provider, returning an error if not configured or wrong type
    pub fn auth_provider<T: 'static>(&self) -> crate::error::Result<&T> {
        self.auth_provider_opt::<T>().ok_or_else(|| {
            crate::error::TidewayError::internal("Auth provider not configured or wrong type")
        })
    }

    /// Internal helper to expose the configured auth provider for middleware injection.
    #[cfg(feature = "auth-core")]
    pub(crate) fn auth_provider_extension(&self) -> Option<AuthProviderExtension> {
        self.auth_provider
            .as_ref()
            .map(Arc::clone)
            .map(AuthProviderExtension)
    }

    /// Get SeaORM connection from the database pool
    ///
    /// This is a convenience method for applications using SeaORM.
    /// Returns an error if the database pool is not SeaOrmPool.
    #[cfg(feature = "database-core")]
    pub fn sea_orm_connection(&self) -> crate::error::Result<sea_orm::DatabaseConnection> {
        use crate::database::SeaOrmPool;
        let pool = self.database()?;
        // Downcast to SeaOrmPool
        let sea_orm_pool = pool.as_any().downcast_ref::<SeaOrmPool>().ok_or_else(|| {
            crate::error::TidewayError::internal("Database pool is not SeaOrmPool")
        })?;
        Ok(sea_orm_pool.inner().clone())
    }
}

impl Default for AppContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Builder for AppContext with fluent API
#[must_use = "builder does nothing until you call build()"]
pub struct AppContextBuilder {
    #[cfg(feature = "database-core")]
    database: Option<Arc<dyn DatabasePool>>,
    #[cfg(feature = "cache")]
    cache: Option<Arc<dyn Cache>>,
    #[cfg(feature = "sessions")]
    sessions: Option<Arc<dyn SessionStore>>,

    #[cfg(feature = "jobs")]
    jobs: Option<Arc<dyn JobQueue>>,

    #[cfg(feature = "websocket")]
    websocket_manager: Option<Arc<ConnectionManager>>,

    #[cfg(feature = "metrics")]
    metrics: Option<Arc<MetricsCollector>>,

    #[cfg(feature = "email")]
    mailer: Option<Arc<dyn Mailer>>,

    #[cfg(feature = "storage")]
    storage: Option<Arc<dyn FileStorage>>,

    auth_provider: Option<Arc<dyn std::any::Any + Send + Sync>>,

    error_reporter: Option<Arc<dyn ErrorReporter>>,
}

impl AppContextBuilder {
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "database-core")]
            database: None,
            #[cfg(feature = "cache")]
            cache: None,
            #[cfg(feature = "sessions")]
            sessions: None,
            #[cfg(feature = "jobs")]
            jobs: None,
            #[cfg(feature = "websocket")]
            websocket_manager: None,
            #[cfg(feature = "metrics")]
            metrics: None,
            #[cfg(feature = "email")]
            mailer: None,
            #[cfg(feature = "storage")]
            storage: None,
            auth_provider: None,
            error_reporter: None,
        }
    }

    /// Set the database pool
    #[cfg(feature = "database-core")]
    pub fn with_database(mut self, pool: Arc<dyn DatabasePool>) -> Self {
        self.database = Some(pool);
        self
    }

    /// Set the database pool if provided.
    #[cfg(feature = "database-core")]
    pub fn with_optional_database(self, pool: Option<Arc<dyn DatabasePool>>) -> Self {
        if let Some(pool) = pool {
            self.with_database(pool)
        } else {
            self
        }
    }

    /// Set the cache
    #[cfg(feature = "cache")]
    pub fn with_cache(mut self, cache: Arc<dyn Cache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Set the session store
    #[cfg(feature = "sessions")]
    pub fn with_sessions(mut self, sessions: Arc<dyn SessionStore>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// Set the job queue
    #[cfg(feature = "jobs")]
    pub fn with_job_queue(mut self, queue: Arc<dyn JobQueue>) -> Self {
        self.jobs = Some(queue);
        self
    }

    /// Set the job queue if provided.
    #[cfg(feature = "jobs")]
    pub fn with_optional_job_queue(self, queue: Option<Arc<dyn JobQueue>>) -> Self {
        if let Some(queue) = queue {
            self.with_job_queue(queue)
        } else {
            self
        }
    }

    /// Set the WebSocket manager
    #[cfg(feature = "websocket")]
    pub fn with_websocket_manager(mut self, manager: Arc<ConnectionManager>) -> Self {
        self.websocket_manager = Some(manager);
        self
    }

    /// Set the metrics collector
    #[cfg(feature = "metrics")]
    pub fn with_metrics(mut self, collector: Arc<MetricsCollector>) -> Self {
        self.metrics = Some(collector);
        self
    }

    /// Set the mailer
    ///
    /// # Example
    /// ```ignore
    /// use tideway::{ConsoleMailer, SmtpMailer, SmtpConfig};
    ///
    /// // For development
    /// let mailer = Arc::new(ConsoleMailer::new());
    ///
    /// // For production
    /// let mailer = Arc::new(SmtpMailer::new(SmtpConfig::from_env()?)?);
    ///
    /// let context = AppContext::builder()
    ///     .with_mailer(mailer)
    ///     .build();
    /// ```
    #[cfg(feature = "email")]
    pub fn with_mailer(mut self, mailer: Arc<dyn Mailer>) -> Self {
        self.mailer = Some(mailer);
        self
    }

    /// Set the file storage backend
    ///
    /// # Example
    /// ```ignore
    /// use tideway::storage::{LocalStorage, ObjectStorage, R2Config};
    ///
    /// // For development
    /// let storage = Arc::new(LocalStorage::new("./uploads", "http://localhost:8000/files", secret)?);
    ///
    /// // For production (requires `storage-s3`)
    /// let storage = Arc::new(ObjectStorage::r2(R2Config::from_env()?)?);
    ///
    /// let context = AppContext::builder()
    ///     .with_storage(storage)
    ///     .build();
    /// ```
    #[cfg(feature = "storage")]
    pub fn with_storage(mut self, storage: Arc<dyn FileStorage>) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Set the auth provider
    ///
    /// # Example
    /// ```ignore
    /// let auth_provider = Arc::new(OutsetaAuthProvider::new(config).await?);
    /// let context = AppContext::builder()
    ///     .with_auth_provider(auth_provider)
    ///     .build();
    /// ```
    pub fn with_auth_provider<T: Send + Sync + 'static>(mut self, provider: Arc<T>) -> Self {
        self.auth_provider = Some(provider as Arc<dyn std::any::Any + Send + Sync>);
        self
    }

    /// Set the auth provider if provided.
    pub fn with_optional_auth_provider<T: Send + Sync + 'static>(
        self,
        provider: Option<Arc<T>>,
    ) -> Self {
        if let Some(provider) = provider {
            self.with_auth_provider(provider)
        } else {
            self
        }
    }

    /// Set the error reporter that receives 5xx responses, handler panics and
    /// failed jobs.
    ///
    /// # Example
    /// ```ignore
    /// let context = AppContext::builder()
    ///     .with_error_reporter(Arc::new(|event: &tideway::ErrorEvent| {
    ///         sentry::capture_message(&event.message, sentry::Level::Error);
    ///     }))
    ///     .build();
    /// ```
    pub fn with_error_reporter(mut self, reporter: Arc<dyn ErrorReporter>) -> Self {
        self.error_reporter = Some(reporter);
        self
    }

    pub fn build(self) -> AppContext {
        AppContext {
            #[cfg(feature = "database-core")]
            database: self.database,
            #[cfg(feature = "cache")]
            cache: self.cache,
            #[cfg(feature = "sessions")]
            sessions: self.sessions,
            #[cfg(feature = "jobs")]
            jobs: self.jobs,
            #[cfg(feature = "websocket")]
            websocket_manager: self.websocket_manager,
            #[cfg(feature = "metrics")]
            metrics: self.metrics,
            #[cfg(feature = "email")]
            mailer: self.mailer,
            #[cfg(feature = "storage")]
            storage: self.storage,
            auth_provider: self.auth_provider,
            error_reporter: self.error_reporter,
        }
    }
}

impl Default for AppContextBuilder {
    fn default() -> Self {
        Self::new()
    }
}
