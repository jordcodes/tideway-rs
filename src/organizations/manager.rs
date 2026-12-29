//! Organization manager.
//!
//! Handles organization CRUD operations with business logic and tracing.

use super::audit::{OrgAuditEntry, OrgAuditEvent};
use super::config::OrganizationConfig;
use super::error::{OrganizationError, Result};
use super::seats::{SeatChecker, UnlimitedSeats};
use super::storage::{
    MembershipStore, OptionalAuditStore, OrgAuditStore, OrganizationStore, WithAuditStore,
};
use super::utils::current_timestamp;
use async_trait::async_trait;
use std::sync::Arc;
use tracing::{debug, info, instrument};
use uuid::Uuid;

/// Reports whether a user's email is verified, for
/// [`OrganizationConfig::require_verified_email`].
///
/// Attach one with [`OrganizationManager::with_email_verification_checker`].
#[async_trait]
pub trait EmailVerificationChecker: Send + Sync {
    /// Whether `user_id` has a verified email address.
    async fn is_email_verified(&self, user_id: &str) -> crate::error::Result<bool>;
}

/// Parameters passed to the organization factory function.
///
/// Users receive these parameters and construct their own Organization type.
#[derive(Debug, Clone)]
pub struct OrgCreateParams {
    /// Generated unique ID.
    pub id: String,
    /// Organization name.
    pub name: String,
    /// URL-safe slug.
    pub slug: String,
    /// User ID of the owner.
    pub owner_id: String,
    /// Contact/billing email.
    pub contact_email: String,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
}

/// Parameters passed to the membership factory function.
///
/// Users receive these parameters and construct their own Membership type.
#[derive(Debug, Clone)]
pub struct MembershipCreateParams {
    /// Organization ID.
    pub org_id: String,
    /// User ID.
    pub user_id: String,
    /// Whether this is the owner membership.
    pub is_owner: bool,
    /// Join timestamp (Unix seconds).
    pub joined_at: u64,
}

/// Organization manager - generic over store implementations.
///
/// Works with whatever Organization/Membership types the user defines.
///
/// # Example
///
/// ```rust,ignore
/// use tideway::organizations::{
///     OrganizationManager, OrganizationConfig, UnlimitedSeats,
/// };
///
/// let manager = OrganizationManager::new(
///     org_store,
///     membership_store,
///     UnlimitedSeats,
///     OrganizationConfig::default(),
/// );
///
/// let org = manager.create(
///     "user_123",
///     "My Organization",
///     Some("my-org"),
///     "contact@example.com",
///     |params| MyOrganization {
///         id: params.id,
///         name: params.name,
///         // ... your fields
///     },
///     |params| MyMembership {
///         org_id: params.org_id,
///         user_id: params.user_id,
///         role: MyRole::Owner,
///         // ... your fields
///     },
/// ).await?;
/// ```
///
/// # Audit Logging
///
/// Enable audit logging with `with_audit_store`:
///
/// ```rust,ignore
/// let manager = OrganizationManager::new(...)
///     .with_audit_store(my_audit_store);
/// ```
pub struct OrganizationManager<O, M, S = UnlimitedSeats, A = ()>
where
    O: OrganizationStore,
    M: MembershipStore,
    S: SeatChecker,
    A: OptionalAuditStore,
{
    org_store: O,
    membership_store: M,
    seat_checker: S,
    audit_store: A,
    config: OrganizationConfig,
    email_verification: Option<Arc<dyn EmailVerificationChecker>>,
}

impl<O, M> OrganizationManager<O, M, UnlimitedSeats, ()>
where
    O: OrganizationStore,
    M: MembershipStore,
{
    /// Create a manager without seat checking.
    #[must_use]
    pub fn new_without_seats(
        org_store: O,
        membership_store: M,
        config: OrganizationConfig,
    ) -> Self {
        Self {
            org_store,
            membership_store,
            seat_checker: UnlimitedSeats,
            audit_store: (),
            config,
            email_verification: None,
        }
    }
}

impl<O, M, S> OrganizationManager<O, M, S, ()>
where
    O: OrganizationStore,
    M: MembershipStore,
    S: SeatChecker,
{
    /// Create a new organization manager.
    #[must_use]
    pub fn new(
        org_store: O,
        membership_store: M,
        seat_checker: S,
        config: OrganizationConfig,
    ) -> Self {
        Self {
            org_store,
            membership_store,
            seat_checker,
            audit_store: (),
            config,
            email_verification: None,
        }
    }

    /// Enable audit logging with the given store.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let manager = OrganizationManager::new(...)
    ///     .with_audit_store(my_audit_store);
    /// ```
    pub fn with_audit_store<AuditStore: OrgAuditStore + Clone + 'static>(
        self,
        audit_store: AuditStore,
    ) -> OrganizationManager<O, M, S, WithAuditStore<AuditStore>> {
        OrganizationManager {
            org_store: self.org_store,
            membership_store: self.membership_store,
            seat_checker: self.seat_checker,
            audit_store: WithAuditStore(audit_store),
            config: self.config,
            email_verification: self.email_verification,
        }
    }
}

impl<O, M, S, A> OrganizationManager<O, M, S, A>
where
    O: OrganizationStore,
    M: MembershipStore,
    S: SeatChecker,
    A: OptionalAuditStore,
{
    /// Get a reference to the organization store.
    pub fn org_store(&self) -> &O {
        &self.org_store
    }

    /// Get a reference to the membership store.
    pub fn membership_store(&self) -> &M {
        &self.membership_store
    }

    /// Get a reference to the seat checker.
    pub fn seat_checker(&self) -> &S {
        &self.seat_checker
    }

    /// Check email verification before users create organizations.
    ///
    /// Required when [`OrganizationConfig::require_verified_email`] is set; without a checker,
    /// creation then fails closed.
    #[must_use]
    pub fn with_email_verification_checker(
        mut self,
        checker: impl EmailVerificationChecker + 'static,
    ) -> Self {
        self.email_verification = Some(Arc::new(checker));
        self
    }

    /// Get a reference to the configuration.
    pub fn config(&self) -> &OrganizationConfig {
        &self.config
    }

    /// Enforce `require_verified_email`, failing closed when no checker is configured.
    async fn check_email_verified(&self, user_id: &str) -> Result<()> {
        if !self.config.require_verified_email {
            return Ok(());
        }
        let Some(checker) = &self.email_verification else {
            return Err(OrganizationError::Storage(
                crate::error::TidewayError::internal(
                    "OrganizationConfig::require_verified_email is set but no \
                 EmailVerificationChecker is configured; call \
                 OrganizationManager::with_email_verification_checker",
                ),
            ));
        };
        if !checker.is_email_verified(user_id).await? {
            debug!(user_id, "Organization creation requires a verified email");
            return Err(OrganizationError::EmailNotVerified);
        }
        Ok(())
    }

    /// Check the user is below the `max_orgs_per_user` limit.
    async fn check_can_own_another_org(&self, user_id: &str) -> Result<()> {
        if let Some(max) = self.config.max_orgs_per_user {
            let count = self.org_store.count_owned_by_user(user_id).await?;
            if count >= max {
                debug!(user_id, count, max, "Max organizations reached");
                return Err(OrganizationError::max_orgs_reached(max));
            }
        }
        Ok(())
    }

    /// Create a new organization with the user as owner.
    ///
    /// Returns the store's Organization type.
    ///
    /// `max_orgs_per_user` is checked before the insert, so concurrent creates by one user can
    /// exceed it with stores that offer no atomic primitive. With the SeaORM store, use
    /// [`Self::create_atomic`], which enforces the limit inside its transaction.
    #[instrument(skip(self, org_factory, membership_factory), fields(org.name = %name))]
    pub async fn create<F, G>(
        &self,
        user_id: &str,
        name: &str,
        slug: Option<&str>,
        contact_email: &str,
        org_factory: F,
        membership_factory: G,
    ) -> Result<O::Organization>
    where
        F: FnOnce(OrgCreateParams) -> O::Organization,
        G: FnOnce(MembershipCreateParams) -> M::Membership,
    {
        // Check if user can create organizations
        if !self.config.allow_user_creation {
            debug!(user_id, "Organization creation not allowed");
            return Err(OrganizationError::InsufficientPermission {
                required: "organization_creation".to_string(),
            });
        }

        self.check_email_verified(user_id).await?;
        self.check_can_own_another_org(user_id).await?;

        // Generate or validate slug
        let slug = slug.map(|s| s.to_string()).unwrap_or_else(|| slugify(name));

        // Check slug availability
        if !self.org_store.is_slug_available(&slug).await? {
            debug!(slug, "Slug already taken");
            return Err(OrganizationError::slug_taken(&slug));
        }

        let now = current_timestamp();
        let org_id = Uuid::new_v4().to_string();

        // Create organization using user's factory
        let org = org_factory(OrgCreateParams {
            id: org_id.clone(),
            name: name.to_string(),
            slug: slug.clone(),
            owner_id: user_id.to_string(),
            contact_email: contact_email.to_string(),
            created_at: now,
        });

        // Create owner membership using user's factory
        let membership = membership_factory(MembershipCreateParams {
            org_id: org_id.clone(),
            user_id: user_id.to_string(),
            is_owner: true,
            joined_at: now,
        });

        // Persist organization and membership with compensating rollback.
        // Stores that need strict database atomicity should override
        // OrganizationStore::create_with_rollback.
        let membership_store = &self.membership_store;
        self.org_store
            .create_with_rollback(&org, || async {
                membership_store.add_member(&membership).await
            })
            .await?;

        info!(
            org_id,
            org_slug = %slug,
            owner_id = user_id,
            "Organization created"
        );

        // Record audit event
        self.audit_store
            .record(
                OrgAuditEntry::new(OrgAuditEvent::OrgCreated, &org_id, user_id)
                    .with_details(format!("name={name}, slug={slug}")),
            )
            .await;

        Ok(org)
    }

    /// Get organization by ID.
    #[instrument(skip(self))]
    pub async fn get(&self, org_id: &str) -> Result<Option<O::Organization>> {
        self.org_store.find_by_id(org_id).await.map_err(Into::into)
    }

    /// Get organization by ID, returning error if not found.
    #[instrument(skip(self))]
    pub async fn get_or_error(&self, org_id: &str) -> Result<O::Organization> {
        self.org_store
            .find_by_id(org_id)
            .await?
            .ok_or_else(|| OrganizationError::not_found(org_id))
    }

    /// Get organization by slug.
    #[instrument(skip(self))]
    pub async fn get_by_slug(&self, slug: &str) -> Result<Option<O::Organization>> {
        self.org_store.find_by_slug(slug).await.map_err(Into::into)
    }

    /// Update an organization.
    ///
    /// Requires `can_manage_settings` permission. The updater function receives
    /// the current organization and returns the updated version.
    ///
    /// # Note on Slug Changes
    ///
    /// If the updater changes the slug, this method will check availability.
    /// However, due to race conditions, the database should still enforce
    /// a unique constraint on the slug column.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// manager.update(
    ///     "org_123",
    ///     "actor_user_id",
    ///     |org| MyOrganization {
    ///         name: "New Name".to_string(),
    ///         updated_at: current_timestamp(),
    ///         ..org
    ///     },
    /// ).await?;
    /// ```
    #[instrument(skip(self, updater))]
    pub async fn update<F>(
        &self,
        org_id: &str,
        actor_id: &str,
        updater: F,
    ) -> Result<O::Organization>
    where
        F: FnOnce(O::Organization) -> O::Organization,
    {
        // Check actor has permission
        let membership = self
            .membership_store
            .get_membership(org_id, actor_id)
            .await?
            .ok_or(OrganizationError::NotMember)?;

        let role = self.membership_store.membership_role(&membership);
        if !self.membership_store.can_manage_settings(&role) {
            return Err(OrganizationError::insufficient_permission(
                "can_manage_settings",
            ));
        }

        // Get current organization
        let current = self
            .org_store
            .find_by_id(org_id)
            .await?
            .ok_or_else(|| OrganizationError::not_found(org_id))?;

        let current_slug = self.org_store.org_slug(&current);
        let current_owner_id = self.org_store.owner_id(&current);

        // Apply update
        let updated = updater(current);

        // The store writes by ID, so a changed ID would update another organization, and a
        // changed owner would skip transfer_ownership's membership changes.
        if self.org_store.org_id(&updated) != org_id
            || self.org_store.owner_id(&updated) != current_owner_id
        {
            return Err(OrganizationError::insufficient_permission(
                "cannot change organization id or owner via update, use transfer_ownership instead",
            ));
        }

        // Check if slug changed and is available
        let new_slug = self.org_store.org_slug(&updated);
        if new_slug != current_slug && !self.org_store.is_slug_available(&new_slug).await? {
            return Err(OrganizationError::slug_taken(&new_slug));
        }

        // Persist update
        self.org_store.update(&updated).await?;

        debug!(org_id, "Organization updated");

        // Record audit event
        self.audit_store
            .record(OrgAuditEntry::new(
                OrgAuditEvent::OrgUpdated,
                org_id,
                actor_id,
            ))
            .await;

        Ok(updated)
    }

    /// Delete organization (requires owner permission).
    #[instrument(skip(self))]
    pub async fn delete(&self, org_id: &str, actor_id: &str) -> Result<()> {
        // Check actor has permission
        let membership = self
            .membership_store
            .get_membership(org_id, actor_id)
            .await?
            .ok_or(OrganizationError::NotMember)?;

        let role = self.membership_store.membership_role(&membership);
        if !self.membership_store.can_delete_org(&role) {
            return Err(OrganizationError::insufficient_permission("can_delete_org"));
        }

        // Delete organization (should cascade to memberships)
        self.org_store.delete(org_id).await?;

        info!(org_id, actor_id, "Organization deleted");

        // Record audit event
        self.audit_store
            .record(OrgAuditEntry::new(
                OrgAuditEvent::OrgDeleted,
                org_id,
                actor_id,
            ))
            .await;

        Ok(())
    }

    /// Transfer ownership to another member.
    ///
    /// Promotes `new_owner_id`, demotes the current owner (`actor_id`), and sets the
    /// organization's owner to `new_owner_id` so `max_orgs_per_user` counts the new owner.
    /// Returns [`OrganizationError::MaxOrgsReached`] if the new owner is already at that limit.
    /// The limit is checked before the update, so two transfers to the same user that run at
    /// the same time can both pass and leave that user one organization over the limit.
    /// `set_owner` receives the organization and the new owner's user ID and must return the
    /// organization with its owner updated.
    ///
    /// The organization is updated first, then both memberships via
    /// [`MembershipStore::update_memberships_atomic`]. If the membership update fails, the
    /// organization update is reverted (a compensating write, not a database transaction).
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// manager.transfer_ownership(
    ///     "org_123",
    ///     "new_owner_id",
    ///     "current_owner_id",
    ///     |m| MyMembership { role: MyRole::Owner, ..m.clone() },
    ///     |m| MyMembership { role: MyRole::Admin, ..m.clone() },
    ///     |org, owner_id| MyOrganization { owner_id: owner_id.to_string(), ..org },
    /// ).await?;
    /// ```
    #[instrument(skip(self, make_owner, demote_owner, set_owner))]
    pub async fn transfer_ownership<F, G, H>(
        &self,
        org_id: &str,
        new_owner_id: &str,
        actor_id: &str,
        make_owner: F,
        demote_owner: G,
        set_owner: H,
    ) -> Result<O::Organization>
    where
        F: FnOnce(&M::Membership) -> M::Membership,
        G: FnOnce(&M::Membership) -> M::Membership,
        H: FnOnce(O::Organization, &str) -> O::Organization,
    {
        // Check actor has permission
        let actor_membership = self
            .membership_store
            .get_membership(org_id, actor_id)
            .await?
            .ok_or(OrganizationError::NotMember)?;

        let actor_role = self.membership_store.membership_role(&actor_membership);
        if !self.membership_store.can_transfer_ownership(&actor_role) {
            return Err(OrganizationError::insufficient_permission(
                "can_transfer_ownership",
            ));
        }

        // Check new owner is a member
        let new_owner_membership = self
            .membership_store
            .get_membership(org_id, new_owner_id)
            .await?
            .ok_or(OrganizationError::NotMember)?;

        let current = self
            .org_store
            .find_by_id(org_id)
            .await?
            .ok_or_else(|| OrganizationError::not_found(org_id))?;

        if self.org_store.owner_id(&current) != new_owner_id {
            self.check_can_own_another_org(new_owner_id).await?;
        }

        let updated = set_owner(current.clone(), new_owner_id);
        if self.org_store.owner_id(&updated) != new_owner_id {
            return Err(crate::error::TidewayError::internal(
                "set_owner must set the organization's owner to the new owner",
            )
            .into());
        }

        // Prepare both membership updates
        let demoted = demote_owner(&actor_membership);
        let promoted = make_owner(&new_owner_membership);

        self.org_store.update(&updated).await?;
        if let Err(e) = self
            .membership_store
            .update_memberships_atomic(&[demoted, promoted])
            .await
        {
            if let Err(revert_error) = self.org_store.update(&current).await {
                return Err(crate::error::TidewayError::internal(format!(
                    "Ownership transfer failed ({e}); reverting organization owner also failed ({revert_error})"
                ))
                .into());
            }
            return Err(e.into());
        }

        info!(
            org_id,
            new_owner_id,
            former_owner = actor_id,
            "Ownership transferred"
        );

        // Record audit event
        self.audit_store
            .record(
                OrgAuditEntry::new(OrgAuditEvent::OwnershipTransferred, org_id, actor_id)
                    .with_target(new_owner_id),
            )
            .await;

        Ok(updated)
    }

    /// List organizations for a user.
    #[instrument(skip(self))]
    pub async fn list_for_user(&self, user_id: &str) -> Result<Vec<O::Organization>> {
        self.org_store
            .list_for_user(user_id)
            .await
            .map_err(Into::into)
    }

    /// Check if a user is a member of an organization.
    pub async fn is_member(&self, org_id: &str, user_id: &str) -> Result<bool> {
        self.membership_store
            .is_member(org_id, user_id)
            .await
            .map_err(Into::into)
    }
}

#[cfg(feature = "organizations-seaorm-core")]
impl<S, A>
    OrganizationManager<
        super::sea_orm_store::SeaOrmOrgStore,
        super::sea_orm_store::SeaOrmOrgStore,
        S,
        A,
    >
where
    S: SeatChecker,
    A: OptionalAuditStore,
{
    /// Create an organization and owner membership in one SeaORM transaction.
    ///
    /// Prefer this over [`OrganizationManager::create`] when using the built-in
    /// SeaORM store and strict atomicity is required.
    pub async fn create_atomic(
        &self,
        user_id: &str,
        name: &str,
        slug: Option<&str>,
        contact_email: &str,
    ) -> Result<super::sea_orm_store::SeaOrmOrganization> {
        use super::sea_orm_store::{SeaOrmMembership, SeaOrmOrganization};
        use super::types::DefaultOrgRole;

        if !self.config.allow_user_creation {
            return Err(OrganizationError::InsufficientPermission {
                required: "organization_creation".to_string(),
            });
        }
        self.check_email_verified(user_id).await?;
        self.check_can_own_another_org(user_id).await?;

        let slug = slug.map(str::to_string).unwrap_or_else(|| slugify(name));
        if !self.org_store.is_slug_available(&slug).await? {
            return Err(OrganizationError::slug_taken(&slug));
        }

        let now = current_timestamp();
        let org = SeaOrmOrganization {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            slug: slug.clone(),
            owner_id: user_id.to_string(),
            contact_email: contact_email.to_string(),
            created_at: now,
            updated_at: now,
        };
        let membership = SeaOrmMembership {
            org_id: org.id.clone(),
            user_id: user_id.to_string(),
            role: DefaultOrgRole::Owner,
            joined_at: now,
        };

        // The pre-check above fails fast; this enforces the limit against concurrent creates.
        if !self
            .org_store
            .create_org_and_member_within_limit(&org, &membership, self.config.max_orgs_per_user)
            .await?
        {
            let limit = self.config.max_orgs_per_user.unwrap_or_default();
            return Err(OrganizationError::max_orgs_reached(limit));
        }
        self.audit_store
            .record(
                OrgAuditEntry::new(OrgAuditEvent::OrgCreated, &org.id, user_id)
                    .with_details(format!("name={name}, slug={slug}")),
            )
            .await;
        Ok(org)
    }

    /// Transfer ownership in one SeaORM transaction.
    ///
    /// Same checks as [`OrganizationManager::transfer_ownership`], but the organization's
    /// owner and both memberships are updated together or not at all. The
    /// `max_orgs_per_user` check still runs before the transaction, so concurrent transfers
    /// to the same user can exceed it by one. The current owner
    /// (`actor_id`) is given `former_owner_role`, which must not be `Owner`.
    pub async fn transfer_ownership_atomic(
        &self,
        org_id: &str,
        new_owner_id: &str,
        actor_id: &str,
        former_owner_role: super::types::DefaultOrgRole,
    ) -> Result<super::sea_orm_store::SeaOrmOrganization> {
        let actor_membership = self
            .membership_store
            .get_membership(org_id, actor_id)
            .await?
            .ok_or(OrganizationError::NotMember)?;
        if !self
            .membership_store
            .can_transfer_ownership(&actor_membership.role)
        {
            return Err(OrganizationError::insufficient_permission(
                "can_transfer_ownership",
            ));
        }
        if !self
            .membership_store
            .is_member(org_id, new_owner_id)
            .await?
        {
            return Err(OrganizationError::NotMember);
        }

        let current = self.get_or_error(org_id).await?;
        if current.owner_id != new_owner_id {
            self.check_can_own_another_org(new_owner_id).await?;
        }

        self.org_store
            .transfer_ownership_atomic(org_id, actor_id, new_owner_id, former_owner_role)
            .await?;

        info!(
            org_id,
            new_owner_id,
            former_owner = actor_id,
            "Ownership transferred"
        );
        self.audit_store
            .record(
                OrgAuditEntry::new(OrgAuditEvent::OwnershipTransferred, org_id, actor_id)
                    .with_target(new_owner_id),
            )
            .await;

        self.get_or_error(org_id).await
    }
}

/// Generate a URL-safe slug from a name.
fn slugify(name: &str) -> String {
    name.to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slugify() {
        assert_eq!(slugify("My Organization"), "my-organization");
        assert_eq!(slugify("Acme Inc."), "acme-inc");
        assert_eq!(slugify("Test  --  Company"), "test-company");
        assert_eq!(slugify("123 ABC"), "123-abc");
    }
}
