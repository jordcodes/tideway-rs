//! Database connection pooling and management.
//!
//! Provides abstractions for database connections with support for
//! SeaORM (default) and SQLx backends.
//!
//! Connections created from configuration enable SQL statement logging only in
//! builds with debug assertions. Standard release builds disable SQL logging.

#[cfg(feature = "database-core")]
pub mod config;
#[cfg(feature = "database-core")]
pub mod connection;
#[cfg(feature = "database-core")]
pub mod migration;
#[cfg(feature = "database-core")]
pub mod sea_orm_pool;
#[cfg(feature = "database-sqlx")]
pub mod sqlx_pool;

#[cfg(feature = "database-core")]
pub use config::{DatabaseConfig, redact_database_url};
#[cfg(feature = "database-core")]
pub use connection::DatabaseConnection;
#[cfg(feature = "database-core")]
pub use migration::{migration_status, reset_database, rollback_migration, run_migrations};
#[cfg(feature = "database-core")]
pub use sea_orm;
#[cfg(feature = "database-core")]
pub use sea_orm_pool::SeaOrmPool;
