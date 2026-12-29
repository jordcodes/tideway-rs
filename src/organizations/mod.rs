//! Organizations module for multi-tenant B2B SaaS applications.
//!
//! This module provides flexible organization management with:
//! - **Generic types** - Users define their own Organization, Membership, and Role types
//! - **Trait-based storage** - Implement traits for your database layer
//! - **Optional billing integration** - Connect with billing module for seat limits
//! - **Auth integration** - JWT claims and extractors for org context
//!
//! # Features
//!
//! - `organizations` - Core organization functionality
//! - `test-organizations` - In-memory stores for testing
//!
//! # Example
//!
//! ```rust,ignore
//! use tideway::organizations::{
//!     OrganizationStore, MembershipStore, OrganizationManager,
//!     OrganizationConfig, UnlimitedSeats, DefaultOrgRole,
//! };
//!
//! // Define your types
//! struct MyOrganization { /* ... */ }
//! struct MyMembership { /* ... */ }
//!
//! // Implement storage traits for your database
//! impl OrganizationStore for MyStore {
//!     type Organization = MyOrganization;
//!     // ...
//! }
//!
//! // Create manager with your store
//! let manager = OrganizationManager::new(store, membership_store, UnlimitedSeats, config);
//! ```

mod audit;
mod config;
mod error;
mod invitation_manager;
mod manager;
mod membership_manager;
mod rate_limit;
mod seats;
pub mod storage;
mod types;
mod utils;

#[cfg(feature = "billing")]
mod billing;

#[cfg(feature = "organizations-seaorm-core")]
mod sea_orm_store;

pub mod auth;

#[cfg(any(test, feature = "test-organizations-core"))]
pub mod test;

// Configuration exports
pub use config::{InvitationConfig, OrganizationConfig};

// Error exports
pub use error::OrganizationError;

// Manager exports
pub use invitation_manager::{InvitationCreateParams, InvitationManager};
pub use manager::{
    EmailVerificationChecker, MembershipCreateParams, OrgCreateParams, OrganizationManager,
};
pub use membership_manager::MembershipManager;

// Seat checker exports
pub use seats::{SeatChecker, UnlimitedSeats};

// Storage trait exports
pub use storage::{InvitationStore, MembershipStore, OrganizationStore};

// Audit exports
pub use audit::{OrgAuditEntry, OrgAuditEvent};
pub use storage::{OptionalAuditStore, OrgAuditStore, WithAuditStore};

// Rate limiting exports
pub use rate_limit::{
    InvitationRateLimitConfig, InvitationRateLimitExceeded, InvitationRateLimitProvider,
    InvitationRateLimitScope, InvitationRateLimiter, OptionalInvitationRateLimiter,
    WithInvitationRateLimiter,
};

// Type exports
pub use types::{DefaultOrgRole, OrgRolePermissions, ParseRoleError};

// Billing exports (when billing feature enabled)
#[cfg(feature = "billing")]
pub use billing::{BillableOrganization, BillingSeatChecker};

// SeaORM exports (when organizations-seaorm feature enabled)
#[cfg(feature = "organizations-seaorm-core")]
pub use sea_orm_store::{
    InvitationStatus, SeaOrmInvitation, SeaOrmMembership, SeaOrmOrgStore, SeaOrmOrganization,
};

// Auth integration exports
pub use auth::{
    AuthenticatedUserId, CurrentMembership, CurrentOrg, OrgClaims, OrgStoreLayer,
    RequireOrgMembership, RequirePermission, create_org_token_subject,
};

// Test exports
#[cfg(any(test, feature = "test-organizations-core"))]
pub use test::{InMemoryOrgStore, TestInvitation, TestMembership, TestOrganization};
