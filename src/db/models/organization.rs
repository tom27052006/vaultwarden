use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

use chrono::{NaiveDateTime, Utc};
use derive_more::{AsRef, Deref, Display, From};
use diesel::prelude::*;
use num_traits::FromPrimitive;
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    db::{
        DbConn,
        schema::{
            ciphers_collections, collections, collections_groups, groups, groups_users, org_policies,
            organization_api_key, organizations, users, users_collections, users_organizations,
        },
    },
    error::{Error, MapResult},
};
use macros::UuidFromParam;

use super::{
    AuthRequest, Cipher, CipherId, Collection, CollectionCipher, CollectionId, CollectionUser, Group, GroupId,
    GroupUser, KeyId, OrgPolicy, OrgPolicyType, TwoFactor, User, UserId,
};

/// A membership whose account recovery key still wraps the member's V1 user key: an upgrade to V2 encryption can't
/// re-wrap it (that needs the member to trust the organization's key), so it left the token the admin re-wraps it from.
#[derive(Queryable)]
pub struct PendingV2Upgrade {
    pub member_id: MembershipId,
    /// The member's current user key id, which the re-wrapped key must be sent back with
    pub user_key_id: KeyId,
    /// The V1 user key, wrapped with the organization's public key
    pub account_recovery_key: String,
    pub v2_upgrade_token: String,
}

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = organizations)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct Organization {
    pub uuid: OrganizationId,
    pub name: String,
    pub billing_email: String,
    pub private_key: Option<String>,
    pub public_key: Option<String>,
}

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = users_organizations)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
#[expect(clippy::struct_excessive_bools, reason = "Each Custom role permission is a column of its own")]
pub struct Membership {
    pub uuid: MembershipId,
    pub user_uuid: UserId,
    pub org_uuid: OrganizationId,

    pub invited_by_email: Option<String>,

    pub access_all: bool,
    pub akey: String,
    pub status: i32,
    pub atype: i32,
    pub reset_password_key: Option<String>,
    pub external_id: Option<String>,

    // The permissions of a Custom role, only accessed through `CustomPermission`.
    manage_users: bool,
    manage_groups: bool,
    manage_policies: bool,
    create_new_collections: bool,
    edit_any_collection: bool,
    delete_any_collection: bool,
    access_event_logs: bool,
    access_import_export: bool,
    access_reports: bool,
    manage_reset_password: bool,

    /// The user's v2 upgrade token, for the org to unwrap the v2 user key after an upgrade. Opaque to us.
    pub v2_upgrade_token: Option<String>,
}

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = organization_api_key)]
#[diesel(primary_key(uuid, org_uuid))]
pub struct OrganizationApiKey {
    pub uuid: OrgApiKeyId,
    pub org_uuid: OrganizationId,
    pub atype: i32,
    pub api_key: String,
    pub revision_date: NaiveDateTime,
}

// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Enums/OrganizationUserStatusType.cs
#[derive(PartialEq)]
pub enum MembershipStatus {
    Revoked = -1,
    Invited = 0,
    Accepted = 1,
    Confirmed = 2,
}

impl MembershipStatus {
    pub fn from_i32(status: i32) -> Option<Self> {
        match status {
            0 => Some(Self::Invited),
            1 => Some(Self::Accepted),
            2 => Some(Self::Confirmed),
            // NOTE: we don't care about revoked members where this is used
            // if this ever changes also adapt the OrgHeaders check.
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, num_derive::FromPrimitive)]
pub enum MembershipType {
    Owner = 0,
    Admin = 1,
    User = 2,
    // The legacy Manager role. The Bitwarden clients no longer know it and are shown a Custom role instead.
    Manager = 3,
    // Only granted while EXPERIMENTAL_CUSTOM_ROLES is enabled.
    Custom = 4,
}

impl MembershipType {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "0" | "Owner" => Some(Self::Owner),
            "1" | "Admin" => Some(Self::Admin),
            "2" | "User" => Some(Self::User),
            "3" | "Manager" => Some(Self::Manager),
            "4" | "Custom" => Some(Self::Custom),
            _ => None,
        }
    }

    /// The role a member invite or edit from the Bitwarden clients asks for, given the member's current
    /// role (`None` for an invite).
    ///
    /// The clients no longer know the legacy Manager role and are shown a Custom role in its place, so a
    /// requested Custom role is the legacy Manager unless EXPERIMENTAL_CUSTOM_ROLES is enabled, in which case
    /// `custom_permissions` are the permissions requested along with it. An existing Manager or Custom member
    /// keeps their role when the request repeats it, so an unrelated edit never turns one into the other. A
    /// Manager only becomes a Custom member when the permissions they are shown with are changed.
    pub fn requested(
        requested: Self,
        current: Option<&Membership>,
        custom_permissions: Option<&HashSet<CustomPermission>>,
    ) -> Self {
        if requested != Self::Custom {
            return requested;
        }
        match (current, custom_permissions) {
            (Some(member), _) if member.has_type(Self::Custom) => Self::Custom,
            (Some(member), Some(permissions))
                if member.has_type(Self::Manager) && *permissions != member.legacy_manager_permissions() =>
            {
                Self::Custom
            }
            (Some(member), _) if member.has_type(Self::Manager) => Self::Manager,
            (_, Some(_)) => Self::Custom,
            (_, None) => Self::Manager,
        }
    }

    /// The authority of a role, which is what roles are compared by. A Custom member gets its authority from
    /// its permissions, never from its role, so the role itself ranks right above User and below Manager.
    const fn rank(self) -> u8 {
        match self {
            Self::User => 0,
            Self::Custom => 1,
            Self::Manager => 2,
            Self::Admin => 3,
            Self::Owner => 4,
        }
    }
}

impl Ord for MembershipType {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for MembershipType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq<i32> for MembershipType {
    fn eq(&self, other: &i32) -> bool {
        *other == *self as i32
    }
}

impl PartialOrd<i32> for MembershipType {
    fn partial_cmp(&self, other: &i32) -> Option<Ordering> {
        if let Some(other) = Self::from_i32(*other) {
            return Some(self.cmp(&other));
        }
        None
    }

    fn gt(&self, other: &i32) -> bool {
        self.partial_cmp(other).is_some_and(Ordering::is_gt)
    }

    fn ge(&self, other: &i32) -> bool {
        self.partial_cmp(other).is_some_and(Ordering::is_ge)
    }
}

impl PartialEq<MembershipType> for i32 {
    fn eq(&self, other: &MembershipType) -> bool {
        *self == *other as Self
    }
}

impl PartialOrd<MembershipType> for i32 {
    fn partial_cmp(&self, other: &MembershipType) -> Option<Ordering> {
        if let Some(self_type) = MembershipType::from_i32(*self) {
            return Some(self_type.cmp(other));
        }
        None
    }

    fn lt(&self, other: &MembershipType) -> bool {
        self.partial_cmp(other).is_none_or(Ordering::is_lt)
    }

    fn le(&self, other: &MembershipType) -> bool {
        self.partial_cmp(other).is_none_or(Ordering::is_le)
    }
}

/// The granular permissions of the Custom role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CustomPermission {
    ManageUsers,
    ManageGroups,
    ManagePolicies,
    CreateNewCollections,
    EditAnyCollection,
    DeleteAnyCollection,
    AccessEventLogs,
    AccessImportExport,
    AccessReports,
    ManageResetPassword,
}

/// The permissions this version enforces on every endpoint they open. Only these can be granted, a stored
/// grant of any other one grants nothing. Every stored permission is enforced now, a permission added later only
/// belongs here once every endpoint it opens enforces it.
const SUPPORTED_CUSTOM_PERMISSIONS: &[CustomPermission] = &[
    CustomPermission::ManageUsers,
    CustomPermission::ManageGroups,
    CustomPermission::ManagePolicies,
    CustomPermission::CreateNewCollections,
    CustomPermission::EditAnyCollection,
    CustomPermission::DeleteAnyCollection,
    CustomPermission::AccessEventLogs,
    CustomPermission::AccessImportExport,
    CustomPermission::AccessReports,
    CustomPermission::ManageResetPassword,
];

impl CustomPermission {
    pub const ALL: [Self; 10] = [
        Self::ManageUsers,
        Self::ManageGroups,
        Self::ManagePolicies,
        Self::CreateNewCollections,
        Self::EditAnyCollection,
        Self::DeleteAnyCollection,
        Self::AccessEventLogs,
        Self::AccessImportExport,
        Self::AccessReports,
        Self::ManageResetPassword,
    ];

    /// The key of the permission in the `permissions` object of the Bitwarden clients.
    pub const fn json_key(self) -> &'static str {
        match self {
            Self::ManageUsers => "manageUsers",
            Self::ManageGroups => "manageGroups",
            Self::ManagePolicies => "managePolicies",
            Self::CreateNewCollections => "createNewCollections",
            Self::EditAnyCollection => "editAnyCollection",
            Self::DeleteAnyCollection => "deleteAnyCollection",
            Self::AccessEventLogs => "accessEventLogs",
            Self::AccessImportExport => "accessImportExport",
            Self::AccessReports => "accessReports",
            Self::ManageResetPassword => "manageResetPassword",
        }
    }

    pub fn is_supported(self) -> bool {
        SUPPORTED_CUSTOM_PERMISSIONS.contains(&self)
    }

    /// The permissions a member invite or edit grants a Custom role.
    ///
    /// A permission is only granted when it is set to `true`, and anything but a boolean is rejected: this
    /// replaces the member's permissions, so a malformed value must not silently remove one. Granting a
    /// permission this version does not enforce is rejected as well. The clients also send permissions
    /// Vaultwarden does not know at all, like `manageSso`, those are ignored.
    pub fn requested(permissions: &HashMap<String, Value>) -> Result<HashSet<Self>, Error> {
        let mut granted = HashSet::new();
        for permission in Self::ALL {
            match permissions.get(permission.json_key()) {
                None | Some(Value::Bool(false)) => {}
                Some(Value::Bool(true)) if permission.is_supported() => {
                    granted.insert(permission);
                }
                Some(Value::Bool(true)) => {
                    err!(format!("The Custom role permission '{}' is not supported yet", permission.json_key()))
                }
                Some(_) => {
                    err!(format!("The Custom role permission '{}' must be true or false", permission.json_key()))
                }
            }
        }
        Ok(granted)
    }
}

/// The stored roles with authority over the whole organization. Queries match them by value, comparing
/// `atype <= Admin` would also match any unknown value below it.
pub(super) const ORG_ADMIN_ATYPES: [i32; 2] = [MembershipType::Owner as i32, MembershipType::Admin as i32];

/// Whether the experimental Custom role is enabled. Nothing is ever granted through a Custom role otherwise.
pub fn custom_roles_enabled() -> bool {
    #[cfg(test)]
    if let Some(enabled) = test_flag::CUSTOM_ROLES_ENABLED.get() {
        return enabled;
    }
    CONFIG.experimental_custom_roles()
}

type CustomEditAnyCollection = diesel::dsl::And<
    diesel::dsl::And<
        diesel::dsl::Eq<users_organizations::atype, i32>,
        diesel::dsl::Eq<users_organizations::edit_any_collection, bool>,
    >,
    bool,
    diesel::sql_types::Bool,
>;

/// SQL: a Custom member with Edit any collection, while Custom roles are enabled.
pub(super) fn custom_edit_any_collection() -> CustomEditAnyCollection {
    users_organizations::atype
        .eq(MembershipType::Custom as i32)
        .and(users_organizations::edit_any_collection.eq(true))
        .and::<_, diesel::sql_types::Bool>(custom_roles_enabled())
}

#[cfg(test)]
pub mod test_flag {
    thread_local! {
        /// Overrides EXPERIMENTAL_CUSTOM_ROLES for the tests running on this thread.
        pub static CUSTOM_ROLES_ENABLED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    }
}

/// Local methods
impl Organization {
    pub fn new(name: String, billing_email: &str, private_key: Option<String>, public_key: Option<String>) -> Self {
        let billing_email = billing_email.to_lowercase();
        Self {
            uuid: OrganizationId(crate::util::get_uuid()),
            name,
            billing_email,
            private_key,
            public_key,
        }
    }
    // https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Models/Response/Organizations/OrganizationResponseModel.cs
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "name": self.name,
            "seats": null,
            "maxCollections": null,
            "maxStorageGb": i16::MAX, // The value doesn't matter, we don't check server-side
            "use2fa": true,
            "useCustomPermissions": true,
            "useDirectory": false, // Is supported, but this value isn't checked anywhere (yet)
            "useEvents": CONFIG.org_events_enabled(),
            "useGroups": CONFIG.org_groups_enabled(),
            "useTotp": true,
            "usePolicies": true,
            "useScim": false, // Not supported (Not AGPLv3 Licensed)
            "useSso": false, // Not supported
            "useKeyConnector": false, // Not supported
            "usePasswordManager": true,
            "useSecretsManager": false, // Not supported (Not AGPLv3 Licensed)
            "selfHost": true,
            "useApi": true,
            "useDisableSMAdsForUsers": true, // Hide Secrets Manager ads
            "useInviteLinks": false, // Not (yet) supported
            "useMyItems": true,
            "useOrganizationDomains": false, // Not supported (Linked to SSO)
            "usePam": false, // Not supported
            "usePhishingBlocker": false,
            "hasPublicAndPrivateKeys": self.private_key.is_some() && self.public_key.is_some(),
            "useResetPassword": CONFIG.mail_enabled(),
            "allowAdminAccessToAllCollectionItems": true,
            "limitCollectionCreation": true,
            "limitCollectionDeletion": true,
            "limitItemDeletion": false,

            "businessName": self.name,
            "businessAddress1": null,
            "businessAddress2": null,
            "businessAddress3": null,
            "businessCountry": null,
            "businessTaxNumber": null,

            "maxAutoscaleSeats": null,
            "maxAutoscaleSmSeats": null,
            "maxAutoscaleSmServiceAccounts": null,

            "secretsManagerPlan": null,
            "smSeats": null,
            "smServiceAccounts": null,

            "billingEmail": self.billing_email,
            "planType": 6, // Custom plan
            "usersGetPremium": true,
            "object": "organization",
        })
    }
}

// Used to either subtract or add to the current status
// The number 128 should be fine, it is well within the range of an i32
// The same goes for the database where we only use INTEGER (the same as an i32)
// It should also provide enough room for 100+ types, which i doubt will ever happen.
const ACTIVATE_REVOKE_DIFF: i32 = 128;

impl Membership {
    pub fn new(user_uuid: UserId, org_uuid: OrganizationId, invited_by_email: Option<String>) -> Self {
        Self {
            uuid: MembershipId(crate::util::get_uuid()),

            user_uuid,
            org_uuid,
            invited_by_email,

            access_all: false,
            akey: String::new(),
            status: MembershipStatus::Accepted as i32,
            atype: MembershipType::User as i32,
            reset_password_key: None,
            external_id: None,

            manage_users: false,
            manage_groups: false,
            manage_policies: false,
            create_new_collections: false,
            edit_any_collection: false,
            delete_any_collection: false,
            access_event_logs: false,
            access_import_export: false,
            access_reports: false,
            manage_reset_password: false,

            v2_upgrade_token: None,
        }
    }

    /// Revoking moves the status out of the range `MembershipStatus::from_i32` knows.
    pub fn is_not_revoked(&self) -> bool {
        MembershipStatus::from_i32(self.status).is_some()
    }

    /// Owners and Admins hold the account recovery permission by their role, Custom members when granted. Unlike
    /// `ManageResetPasswordHeaders`, any status counts.
    pub fn has_manage_reset_password_role(&self) -> bool {
        self.atype >= MembershipType::Admin || self.grants_custom_permission(CustomPermission::ManageResetPassword)
    }

    /// Like upstream's `IsEnrolledInAccountRecovery`
    pub fn is_enrolled_in_account_recovery(&self) -> bool {
        self.reset_password_key.as_ref().is_some_and(|key| !key.trim().is_empty())
    }

    /// Whether the administrators of the organization can approve a new device of the member, upstream's
    /// `HasAdminApproval`: they answer with the user key that the account recovery enrollment left them. Not for a
    /// revoked membership: upstream's SSO login turns a revoked member of the SSO organization away before this is ever
    /// asked, which the server-wide SSO here doesn't. An invitation does count, the trusted device enrollment of a new
    /// account accepts it, and an enrollment whose acceptance a policy refused is all that member has.
    /// Ref: <https://github.com/bitwarden/server/blob/9c109b6b4addad5eb821e263e5cdc25657dc6563/bitwarden_license/src/Sso/Controllers/AccountController.cs#L1054-L1077>
    pub fn has_admin_approval(&self) -> bool {
        self.is_not_revoked() && self.is_enrolled_in_account_recovery()
    }

    fn custom_permission_mut(&mut self, permission: CustomPermission) -> &mut bool {
        match permission {
            CustomPermission::ManageUsers => &mut self.manage_users,
            CustomPermission::ManageGroups => &mut self.manage_groups,
            CustomPermission::ManagePolicies => &mut self.manage_policies,
            CustomPermission::CreateNewCollections => &mut self.create_new_collections,
            CustomPermission::EditAnyCollection => &mut self.edit_any_collection,
            CustomPermission::DeleteAnyCollection => &mut self.delete_any_collection,
            CustomPermission::AccessEventLogs => &mut self.access_event_logs,
            CustomPermission::AccessImportExport => &mut self.access_import_export,
            CustomPermission::AccessReports => &mut self.access_reports,
            CustomPermission::ManageResetPassword => &mut self.manage_reset_password,
        }
    }

    /// Change the role. Nothing the old role carried survives a role change: the Custom role permissions are
    /// dropped, so changing the role back later starts from none. A Custom role never keeps the legacy
    /// `access_all` flag, its reach only comes from its permissions.
    pub fn set_type(&mut self, new_type: MembershipType) {
        if self.atype != new_type as i32 {
            for permission in CustomPermission::ALL {
                *self.custom_permission_mut(permission) = false;
            }
        }
        if new_type == MembershipType::Custom {
            self.access_all = false;
        }
        self.atype = new_type as i32;
    }

    /// Grant this Custom member exactly `permissions` out of those this version enforces. A stored grant of a
    /// permission this version does not enforce is kept as it is: it grants nothing here.
    pub fn set_custom_permissions(&mut self, permissions: &HashSet<CustomPermission>) {
        for permission in CustomPermission::ALL.into_iter().filter(|p| p.is_supported()) {
            *self.custom_permission_mut(permission) = permissions.contains(&permission);
        }
    }

    /// Why this legacy Manager can't become a Custom member with `permissions` without losing what they may do now, if
    /// they can't. A conversion must not silently change their access. A Custom role can't keep access to all
    /// collections, which also puts every collection in the Manager's own vault, unless the permissions it is shown as
    /// are given up too. And it only manages every collection with Edit any collection, not through a group with access
    /// to all collections, which stays dynamic. The collections they manage with the manage permission stay managed.
    pub async fn custom_role_conversion_loss(
        &self,
        permissions: &HashSet<CustomPermission>,
        conn: &DbConn,
    ) -> Option<&'static str> {
        if !self.has_type(MembershipType::Manager) {
            return None;
        }
        if self.access_all && permissions.is_superset(&self.legacy_manager_permissions()) {
            return Some(
                "This Manager has access to all collections, which a Custom member can't have: the collections they \
                 aren't assigned to would disappear from their vault. Uncheck Manage all collections for them to give \
                 that access up, or keep the Manager role.",
            );
        }
        if !permissions.contains(&CustomPermission::EditAnyCollection)
            && GroupUser::has_full_access_by_member(&self.org_uuid, &self.uuid, conn).await
        {
            return Some(
                "This Manager manages every collection through a group with access to all collections, which a Custom \
                 member only does with Edit any collection. Grant that permission, or remove them from the group \
                 first.",
            );
        }
        None
    }

    fn custom_permission(&self, permission: CustomPermission) -> bool {
        match permission {
            CustomPermission::ManageUsers => self.manage_users,
            CustomPermission::ManageGroups => self.manage_groups,
            CustomPermission::ManagePolicies => self.manage_policies,
            CustomPermission::CreateNewCollections => self.create_new_collections,
            CustomPermission::EditAnyCollection => self.edit_any_collection,
            CustomPermission::DeleteAnyCollection => self.delete_any_collection,
            CustomPermission::AccessEventLogs => self.access_event_logs,
            CustomPermission::AccessImportExport => self.access_import_export,
            CustomPermission::AccessReports => self.access_reports,
            CustomPermission::ManageResetPassword => self.manage_reset_password,
        }
    }

    /// Whether the role of this member grants `permission`. Only a Custom role grants any, only while Custom roles
    /// are enabled, and only the permissions this version enforces.
    fn grants_custom_permission(&self, permission: CustomPermission) -> bool {
        custom_roles_enabled()
            && permission.is_supported()
            && self.has_type(MembershipType::Custom)
            && self.custom_permission(permission)
    }

    /// Whether this member may act with `permission`, granted by their Custom role. Like the authority of any
    /// other role, it needs a confirmed membership.
    pub fn has_custom_permission(&self, permission: CustomPermission) -> bool {
        self.has_status(MembershipStatus::Confirmed) && self.grants_custom_permission(permission)
    }

    /// Whether this member may act with every Custom role permission stored for `other`, as Bitwarden's
    /// `Permissions.Includes`.
    pub fn has_custom_permissions_of(&self, other: &Self) -> bool {
        CustomPermission::ALL.into_iter().all(|p| !other.custom_permission(p) || self.has_custom_permission(p))
    }

    /// The permissions the "Manage all collections" a legacy Manager is shown with stands for: their `access_all`.
    pub fn legacy_manager_permissions(&self) -> HashSet<CustomPermission> {
        if self.has_type(MembershipType::Manager) && self.access_all {
            HashSet::from([
                CustomPermission::CreateNewCollections,
                CustomPermission::EditAnyCollection,
                CustomPermission::DeleteAnyCollection,
            ])
        } else {
            HashSet::new()
        }
    }

    /// The permissions the clients are shown, which a legacy Manager is shown as a Custom member with.
    pub fn shown_custom_permissions(&self) -> HashSet<CustomPermission> {
        if self.has_type(MembershipType::Manager) {
            self.legacy_manager_permissions()
        } else {
            CustomPermission::ALL.into_iter().filter(|p| self.grants_custom_permission(*p)).collect()
        }
    }

    fn custom_permissions_json(&self) -> Value {
        let shown = self.shown_custom_permissions();
        let mut permissions = json!({
            "manageSso": false, // Not supported
            "manageScim": false, // Not supported (Not AGPLv3 Licensed)
        });
        for permission in CustomPermission::ALL {
            permissions[permission.json_key()] = json!(shown.contains(&permission));
        }
        permissions
    }

    pub fn restore(&mut self) -> bool {
        if self.status < MembershipStatus::Invited as i32 {
            self.status += ACTIVATE_REVOKE_DIFF;
            return true;
        }
        false
    }

    pub fn revoke(&mut self) -> bool {
        if self.status > MembershipStatus::Revoked as i32 {
            self.status -= ACTIVATE_REVOKE_DIFF;
            return true;
        }
        false
    }

    /// Return the status of the user in an unrevoked state
    pub fn get_unrevoked_status(&self) -> i32 {
        if self.status <= MembershipStatus::Revoked as i32 {
            return self.status + ACTIVATE_REVOKE_DIFF;
        }
        self.status
    }

    pub fn set_external_id(&mut self, external_id: Option<String>) -> bool {
        // Check if external id is empty. We don't want to have empty strings in the database
        let external_id = external_id.filter(|e| !e.trim().is_empty());

        if self.external_id == external_id {
            return false;
        }

        self.external_id = external_id;
        true
    }

    /// HACK: Convert the manager type to a custom type
    /// It will be converted back on other locations
    pub fn type_manager_as_custom(&self) -> i32 {
        match self.atype {
            3 => 4,
            _ => self.atype,
        }
    }
}

impl OrganizationApiKey {
    pub fn new(org_uuid: OrganizationId, api_key: String) -> Self {
        Self {
            uuid: OrgApiKeyId(crate::util::get_uuid()),

            org_uuid,
            atype: 0, // Type 0 is the default and only type we support currently
            api_key,
            revision_date: Utc::now().naive_utc(),
        }
    }

    pub fn check_valid_api_key(&self, api_key: &str) -> bool {
        crate::crypto::ct_eq(&self.api_key, api_key)
    }
}

/// Database methods
impl Organization {
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        if !crate::util::is_valid_email(&self.billing_email) {
            err!(format!("BillingEmail {} is not a valid email address", self.billing_email.escape_debug()))
        }

        for member in &Membership::find_by_org(&self.uuid, conn).await {
            User::update_uuid_revision(&member.user_uuid, conn).await;
        }

        db_run! { conn:
            mysql {
                diesel::insert_into(organizations::table)
                    .values(self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving organization")
            }
            postgresql, sqlite {
                diesel::insert_into(organizations::table)
                    .values(self)
                    .on_conflict(organizations::uuid)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving organization")
            }
        }
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        // First, as their foreign key would refuse the deletion of the organization after everything else is gone
        AuthRequest::delete_all_by_organization(&self.uuid, conn).await?;
        Cipher::delete_all_by_organization(&self.uuid, conn).await?;
        Collection::delete_all_by_organization(&self.uuid, conn).await?;
        Membership::delete_all_by_organization(&self.uuid, conn).await?;
        OrgPolicy::delete_all_by_organization(&self.uuid, conn).await?;
        Group::delete_all_by_organization(&self.uuid, conn).await?;
        OrganizationApiKey::delete_all_by_organization(&self.uuid, conn).await?;

        conn.run(move |conn| {
            diesel::delete(organizations::table.filter(organizations::uuid.eq(self.uuid)))
                .execute(conn)
                .map_res("Error saving organization")
        })
        .await
    }

    pub async fn find_by_uuid(uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| organizations::table.filter(organizations::uuid.eq(uuid)).first::<Self>(conn).ok()).await
    }

    /// In a transaction, and before anything else in it, holds the organization until the transaction ends: another
    /// one that takes it meanwhile waits, and then reads what this one wrote. For the account recovery policy and the
    /// enrollments of members without a master password, which each check the other.
    pub async fn lock(uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(organizations::table.filter(organizations::uuid.eq(uuid)))
                .set(organizations::name.eq(organizations::name))
                .execute(conn)
                .map(|_| ())
                .map_res("Error locking organization")
        })
        .await
    }

    pub async fn find_by_name(name: &str, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| organizations::table.filter(organizations::name.eq(name)).first::<Self>(conn).ok()).await
    }

    pub async fn get_all(conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| organizations::table.load::<Self>(conn).expect("Error loading organizations")).await
    }

    pub async fn find_main_org_user_email(user_email: &str, conn: &DbConn) -> Option<Self> {
        let lower_mail = user_email.to_lowercase();

        conn.run(move |conn| {
            organizations::table
                .inner_join(users_organizations::table.on(users_organizations::org_uuid.eq(organizations::uuid)))
                .inner_join(users::table.on(users::uuid.eq(users_organizations::user_uuid)))
                .filter(users::email.eq(lower_mail))
                .filter(users_organizations::status.ne(MembershipStatus::Revoked as i32))
                .order(users_organizations::atype.asc())
                .select(organizations::all_columns)
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_org_user_email(user_email: &str, conn: &DbConn) -> Vec<Self> {
        let lower_mail = user_email.to_lowercase();

        conn.run(move |conn| {
            organizations::table
                .inner_join(users_organizations::table.on(users_organizations::org_uuid.eq(organizations::uuid)))
                .inner_join(users::table.on(users::uuid.eq(users_organizations::user_uuid)))
                .filter(users::email.eq(lower_mail))
                .filter(users_organizations::status.ne(MembershipStatus::Revoked as i32))
                .order(users_organizations::atype.asc())
                .select(organizations::all_columns)
                .load::<Self>(conn)
                .expect("Error loading user orgs")
        })
        .await
    }
}

impl Membership {
    pub async fn to_json(&self, conn: &DbConn) -> Value {
        let org = Organization::find_by_uuid(&self.org_uuid, conn).await.unwrap();

        // HACK: Convert the manager type to a custom type
        // It will be converted back on other locations
        let membership_type = self.type_manager_as_custom();

        // A Manager is shown with the 3 Collection permissions set, when they have the access_all permission
        let permissions = self.custom_permissions_json();

        // https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Models/Response/ProfileOrganizationResponseModel.cs
        let mut json = json!({
            "id": self.org_uuid,
            "identifier": null, // Not supported
            "name": org.name,
            "seats": 20, // hardcoded maxEmailsCount in the web-vault
            "maxCollections": null,
            "usersGetPremium": true,
            "use2fa": true,
            "useDirectory": false, // Is supported, but this value isn't checked anywhere (yet)
            "useEvents": CONFIG.org_events_enabled(),
            "useGroups": CONFIG.org_groups_enabled(),
            "useTotp": true,
            "useScim": false, // Not supported (Not AGPLv3 Licensed)
            "usePolicies": true,
            "useApi": true,
            "selfHost": true,
            "hasPublicAndPrivateKeys": org.private_key.is_some() && org.public_key.is_some(),
            "resetPasswordEnrolled": self.reset_password_key.is_some(),
            "useResetPassword": CONFIG.mail_enabled(),
            "ssoBound": false, // Not supported
            // `useSso` stays false: SSO is not configured per organization here, and announcing it
            // would offer the clients an organization SSO settings page that does not exist.
            "useSso": false,
            "ssoEnabled": CONFIG.sso_enabled(),
            "useKeyConnector": false,
            "useSecretsManager": false, // Not supported (Not AGPLv3 Licensed)
            "usePasswordManager": true,
            "useCustomPermissions": true,
            "useActivateAutofillPolicy": false,
            "useAdminSponsoredFamilies": false,
            "useRiskInsights": false, // Not supported (Not AGPLv3 Licensed)
            "useDisableSMAdsForUsers": true, // Hide Secrets Manager ads
            "useInviteLinks": false, // Not (yet) supported
            "useMyItems": true,
            "useOrganizationDomains": false, // Not supported (Linked to SSO)
            "usePam": false, // Not supported
            "usePhishingBlocker": false,
            "useAutomaticUserConfirmation": false,

            "organizationUserId": self.uuid,
            "providerId": null,
            "providerName": null,
            "providerType": null,
            "familySponsorshipFriendlyName": null,
            "familySponsorshipAvailable": false,
            "isAdminInitiated": false,
            "productTierType": 3, // Enterprise tier
            "keyConnectorEnabled": false,
            "keyConnectorUrl": null,
            "familySponsorshipLastSyncDate": null,
            "familySponsorshipValidUntil": null,
            "familySponsorshipToDelete": null,
            "accessSecretsManager": false,
            "accessPam": false,
            // limit collection creation to managers with access_all permission to prevent issues
            "limitCollectionCreation": self.atype < MembershipType::Manager || !self.access_all,
            "limitCollectionDeletion": true,
            "limitItemDeletion": false,
            "allowAdminAccessToAllCollectionItems": true,
            "userIsClaimedByOrganization": false, // Means not managed via the Members UI, like SSO

            "permissions": permissions,

            "maxStorageGb": i16::MAX, // The value doesn't matter, we don't check server-side

            // These are per user
            "userId": self.user_uuid,
            // Accepted (not yet confirmed) members have no key yet; send null like upstream, not ""
            "key": (!self.akey.is_empty()).then_some(&self.akey),
            "status": self.status,
            "type": membership_type,
            "enabled": true,

            "object": "profileOrganization",
        });

        // How a member of this organization unlocks, which only decides whether its device approvals page is shown. Like
        // upstream, trusted devices only for an organization that keeps account recovery on, see
        // `find_active_with_account_recovery_by_user`. Set here, the `json!` above is at the recursion limit.
        json["ssoMemberDecryptionType"] = if CONFIG.sso_trusted_device_encryption()
            && OrgPolicy::org_has_account_recovery_policy(&self.org_uuid, conn).await
        {
            json!(2) // MemberDecryptionType.TrustedDeviceEncryption
        } else {
            json!(0) // MemberDecryptionType.MasterPassword
        };
        json
    }

    // Used by admins to view other members, so nothing here may depend on this member's status
    pub async fn to_json_details_for_admin(
        &self,
        include_collections: bool,
        include_groups: bool,
        conn: &DbConn,
    ) -> Value {
        let user = User::find_by_uuid(&self.user_uuid, conn).await.unwrap();

        // Because BitWarden want the status to be -1 for revoked users we need to catch that here.
        // We subtract/add a number so we can restore/activate the user to it's previous state again.
        let status = if self.status < MembershipStatus::Revoked as i32 {
            MembershipStatus::Revoked as i32
        } else {
            self.status
        };

        let twofactor_enabled = !TwoFactor::find_by_user(&user.uuid, conn).await.is_empty();

        let groups: Vec<GroupId> = if include_groups && CONFIG.org_groups_enabled() {
            GroupUser::find_by_member(&self.uuid, conn).await.into_iter().map(|gu| gu.groups_uuid).collect()
        } else {
            // The Bitwarden clients seem to call this API regardless of whether groups are enabled,
            // so just act as if there are no groups.
            Vec::new()
        };

        // Check if a user is in a group which has access to all collections
        // If that is the case, we should not return individual collections!
        // This is used by admins to view other members, so it must not depend on the membership status
        let full_access_group =
            CONFIG.org_groups_enabled() && GroupUser::has_full_access_by_member(&self.org_uuid, &self.uuid, conn).await;

        // If collections are to be included, only include them if the user does not have full access via a group or defined to the user it self
        // Only the collections assigned directly are returned, the ones assigned via a group are returned via a special group endpoint
        let collections: Vec<Value> = if include_collections && !(full_access_group || self.access_all) {
            // Like upstream, a member's My Items collection is not part of their collection access
            let my_items = Collection::find_default_by_user_and_org(&self.user_uuid, &self.org_uuid, conn).await;
            CollectionUser::find_by_organization_and_user_uuid(&self.org_uuid, &self.user_uuid, conn)
                .await
                .into_iter()
                .filter(|cu| my_items.as_ref().is_none_or(|c| c.uuid != cu.collection_uuid))
                .map(|cu| {
                    json!({
                        "id": cu.collection_uuid,
                        "readOnly": cu.read_only,
                        "hidePasswords": cu.hide_passwords,
                        "manage": cu.manage,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };

        // HACK: Convert the manager type to a custom type
        // It will be converted back on other locations
        let membership_type = self.type_manager_as_custom();

        // Only return permissions if there are any, else Bitwarden will assume the defaults of all false
        let permissions = if self.shown_custom_permissions().is_empty() {
            json!(null)
        } else {
            self.custom_permissions_json()
        };

        json!({
            "id": self.uuid,
            "userId": self.user_uuid,
            "name": (self.get_unrevoked_status() >= MembershipStatus::Accepted as i32).then_some(user.name),
            "email": user.email,
            "externalId": self.external_id,
            "avatarColor": user.avatar_color,
            "groups": groups,
            "collections": collections,

            "status": status,
            "type": membership_type,
            "twoFactorEnabled": twofactor_enabled,
            "resetPasswordEnrolled": self.reset_password_key.is_some(),
            "hasMasterPassword": !user.password_hash.is_empty(),

            "permissions": permissions,

            "ssoBound": false, // Not supported
            "claimedByOrganization": false, // Means not managed via the Members UI, like SSO
            "usesKeyConnector": false, // Not supported
            "accessSecretsManager": false, // Not supported (Not AGPLv3 Licensed)

            "object": "organizationUserUserDetails",
        })
    }

    pub fn to_json_user_access_restrictions(&self, col_user: &CollectionUser) -> Value {
        json!({
            "id": self.uuid,
            "readOnly": col_user.read_only,
            "hidePasswords": col_user.hide_passwords,
            "manage": col_user.manage,
        })
    }

    pub async fn to_json_details(&self, conn: &DbConn) -> Value {
        let coll_uuids = if self.access_all {
            vec![] // If we have complete access, no need to fill the array
        } else {
            let collections =
                CollectionUser::find_by_organization_and_user_uuid(&self.org_uuid, &self.user_uuid, conn).await;
            collections
                .iter()
                .map(|cu| {
                    json!({
                        "id": cu.collection_uuid,
                        "readOnly": cu.read_only,
                        "hidePasswords": cu.hide_passwords,
                        "manage": cu.manage,
                    })
                })
                .collect()
        };

        // Because BitWarden want the status to be -1 for revoked users we need to catch that here.
        // We subtract/add a number so we can restore/activate the user to it's previous state again.
        let status = if self.status < MembershipStatus::Revoked as i32 {
            MembershipStatus::Revoked as i32
        } else {
            self.status
        };

        json!({
            "id": self.uuid,
            "userId": self.user_uuid,

            "status": status,
            "type": self.atype,
            "collections": coll_uuids,

            "object": "organizationUserDetails",
        })
    }

    pub async fn to_json_mini_details(&self, conn: &DbConn) -> Value {
        let user = User::find_by_uuid(&self.user_uuid, conn).await.unwrap();

        // Because Bitwarden wants the status to be -1 for revoked users we need to catch that here.
        // We subtract/add a number so we can restore/activate the user to it's previous state again.
        let status = if self.status < MembershipStatus::Revoked as i32 {
            MembershipStatus::Revoked as i32
        } else {
            self.status
        };

        json!({
            "id": self.uuid,
            "userId": self.user_uuid,
            "type": self.type_manager_as_custom(), // HACK: Convert the manager type to a custom type
            "status": status,
            "name": user.name,
            "email": user.email,
            "object": "organizationUserUserMiniDetails",
        })
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        // The legacy `access_all` flag reaches every collection, which a Custom role may only do through its
        // permissions, so it must never be stored on one. `set_type` takes care of this.
        if self.has_type(MembershipType::Custom) && self.access_all {
            err!("A Custom role membership can't have access to all collections")
        }

        User::update_uuid_revision(&self.user_uuid, conn).await;

        db_run! { conn:
            mysql {
                diesel::insert_into(users_organizations::table)
                    .values(self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error adding user to organization")
            }
            postgresql, sqlite {
                diesel::insert_into(users_organizations::table)
                    .values(self)
                    .on_conflict(users_organizations::uuid)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error adding user to organization")
            }
        }
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        User::update_uuid_revision(&self.user_uuid, conn).await;

        // Offboarding, like upstream's `OrganizationUser_DeleteById`: the member's My Items collection and its items
        // stay in the organization as a shared collection, named by the former member's email address. Converted in
        // the same transaction as the removal, so a failure can't convert it while the member stays, and by the
        // member rather than by a collection looked up beforehand.
        let (member_uuid, user_uuid, org_uuid) = (self.uuid, self.user_uuid, self.org_uuid);
        let converted = conn
            .run(move |conn| {
                conn.transaction::<_, diesel::result::Error, _>(|conn| {
                    // Writes first: SQLite can't turn a transaction that started with a read into a writing one
                    // once another connection wrote meanwhile, and fails without waiting ("database is locked").
                    diesel::delete(groups_users::table.filter(groups_users::users_organizations_uuid.eq(&member_uuid)))
                        .execute(conn)?;
                    // The membership goes before the conversion: its row lock (the write lock on SQLite) makes a
                    // concurrent creation of the member's My Items collection either finish first, so the conversion
                    // below finds it, or wait and then find the member gone. See
                    // `Collection::create_default_user_collections()`.
                    diesel::delete(users_organizations::table.filter(users_organizations::uuid.eq(&member_uuid)))
                        .execute(conn)?;
                    let my_items = collections::table
                        .filter(collections::org_uuid.eq(&org_uuid))
                        .filter(collections::default_user_uuid.eq(&user_uuid));
                    let converted = my_items.select(collections::uuid).load::<CollectionId>(conn)?;
                    let email = users::table
                        .filter(users::uuid.eq(&user_uuid))
                        .select(users::email)
                        .first::<String>(conn)
                        .optional()?;
                    diesel::update(my_items)
                        .set((
                            collections::default_user_uuid.eq(None::<UserId>),
                            collections::default_user_collection_email.eq(email),
                        ))
                        .execute(conn)?;
                    diesel::delete(
                        users_collections::table.filter(users_collections::user_uuid.eq(&user_uuid)).filter(
                            users_collections::collection_uuid.eq_any(
                                collections::table
                                    .filter(collections::org_uuid.eq(&org_uuid))
                                    .select(collections::uuid),
                            ),
                        ),
                    )
                    .execute(conn)?;
                    Ok(converted)
                })
                .map_res("Error removing user from organization")
            })
            .await?;

        // The members that now reach the former My Items collection sync it
        for collection_uuid in &converted {
            CollectionCipher::update_users_revision(collection_uuid, conn).await;
        }
        Ok(())
    }

    pub async fn delete_all_by_organization(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        for member in Self::find_by_org(org_uuid, conn).await {
            member.delete(conn).await?;
        }
        Ok(())
    }

    pub async fn delete_all_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        for member in Self::find_any_state_by_user(user_uuid, conn).await {
            member.delete(conn).await?;
        }
        Ok(())
    }

    pub async fn find_by_email_and_org(email: &str, org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        if let Some(user) = User::find_by_mail(email, conn).await
            && let Some(member) = Self::find_by_user_and_org(&user.uuid, org_uuid, conn).await
        {
            return Some(member);
        }

        None
    }

    pub fn has_status(&self, status: MembershipStatus) -> bool {
        self.status == status as i32
    }

    pub fn has_type(&self, user_type: MembershipType) -> bool {
        self.atype == user_type as i32
    }

    pub fn has_full_access(&self) -> bool {
        (self.access_all || self.atype >= MembershipType::Admin) && self.has_status(MembershipStatus::Confirmed)
    }

    /// Whether this member may edit every collection and the items in them in the Admin Console: every member with
    /// full access, and a Custom member with Edit any collection. Unlike full access, the permission does not add
    /// anything to the member's own vault.
    pub fn can_edit_any_collection(&self) -> bool {
        self.has_full_access() || self.has_custom_permission(CustomPermission::EditAnyCollection)
    }

    /// Whether this member may see every collection and who has access to them in the Admin Console. Deleting any
    /// collection needs that, but not the items in them.
    pub fn can_view_all_collections(&self) -> bool {
        self.can_edit_any_collection() || self.has_custom_permission(CustomPermission::DeleteAnyCollection)
    }

    /// Whether this member may read every collection's member and group assignments in the Admin Console.
    /// Manage users grants this access without granting the plain all-collections listing or metadata editing.
    pub fn can_view_all_collection_access_details(&self) -> bool {
        self.can_view_all_collections() || self.has_custom_permission(CustomPermission::ManageUsers)
    }

    /// Whether the member may list all organization collections in the Admin Console. This endpoint returns
    /// collection metadata without user or group access details. Group management and import/export need the
    /// complete collection list, but neither permission grants individual collection editing or cipher access.
    pub fn can_list_all_collections(&self) -> bool {
        self.can_view_all_collections()
            || self.has_custom_permission(CustomPermission::ManageGroups)
            || self.has_custom_permission(CustomPermission::AccessImportExport)
    }

    /// Whether this member may list every cipher of the organization in the Admin Console, like Bitwarden's
    /// CanAccessAllCiphers: every member who may edit any collection, and a Custom member with Access import/export
    /// (the export holds every cipher anyway) or Access reports (the reports run on every cipher). The list adds
    /// nothing to the member's own vault.
    pub fn can_list_all_ciphers(&self) -> bool {
        self.can_edit_any_collection()
            || self.has_custom_permission(CustomPermission::AccessImportExport)
            || self.has_custom_permission(CustomPermission::AccessReports)
    }

    pub async fn find_by_uuid(uuid: &MembershipId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            users_organizations::table.filter(users_organizations::uuid.eq(uuid)).first::<Self>(conn).ok()
        })
        .await
    }

    pub async fn find_by_uuid_and_org(uuid: &MembershipId, org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::uuid.eq(uuid))
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_confirmed_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn find_accepted_and_confirmed_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(
                    users_organizations::status
                        .eq(MembershipStatus::Accepted as i32)
                        .or(users_organizations::status.eq(MembershipStatus::Confirmed as i32)),
                )
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn find_invited_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Invited as i32))
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    // Should be used only when email are disabled.
    // In Organizations::send_invite status is set to Accepted only if the user has a password.
    pub async fn accept_user_invitations(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(users_organizations::table)
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Invited as i32))
                .set(users_organizations::status.eq(MembershipStatus::Accepted as i32))
                .execute(conn)
                .map_res("Error confirming invitations")
        })
        .await
    }

    pub async fn find_any_state_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn count_accepted_and_confirmed_by_user(
        user_uuid: &UserId,
        excluded_org: &OrganizationId,
        conn: &DbConn,
    ) -> i64 {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::org_uuid.ne(excluded_org))
                .filter(
                    users_organizations::status
                        .eq(MembershipStatus::Accepted as i32)
                        .or(users_organizations::status.eq(MembershipStatus::Confirmed as i32)),
                )
                .count()
                .first::<i64>(conn)
                .unwrap_or(0)
        })
        .await
    }

    /// Counts the user's accepted and confirmed memberships in other organizations, revoked ones included, which is
    /// what Bitwarden's Single organization policy counts, both when it is enabled and when a member joins.
    pub async fn count_accepted_confirmed_or_revoked_by_user(
        user_uuid: &UserId,
        excluded_org: &OrganizationId,
        conn: &DbConn,
    ) -> i64 {
        let statuses = [
            MembershipStatus::Accepted as i32,
            MembershipStatus::Confirmed as i32,
            MembershipStatus::Accepted as i32 - ACTIVATE_REVOKE_DIFF,
            MembershipStatus::Confirmed as i32 - ACTIVATE_REVOKE_DIFF,
        ];
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::org_uuid.ne(excluded_org))
                .filter(users_organizations::status.eq_any(statuses))
                .count()
                .first::<i64>(conn)
                .unwrap_or(0)
        })
        .await
    }

    pub async fn find_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .load::<Self>(conn)
                .expect("Error loading user organizations")
        })
        .await
    }

    // Get all users which are either owner or admin, or a manager which can manage/access all
    // A Custom member with Edit any collection is not listed: the Admin Console sends this list back when a collection
    // is saved, which would assign them to it for good, while the others are skipped there for their access_all.
    pub async fn find_confirmed_and_manage_all_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .filter(
                    users_organizations::atype.eq_any(ORG_ADMIN_ATYPES).or(users_organizations::atype
                        .eq(MembershipType::Manager as i32)
                        .and(users_organizations::access_all.eq(true))),
                )
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn count_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> i64 {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .count()
                .first::<i64>(conn)
                .ok()
                .unwrap_or(0)
        })
        .await
    }

    pub async fn find_by_org_and_type(org_uuid: &OrganizationId, atype: MembershipType, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .filter(users_organizations::atype.eq(atype as i32))
                .load::<Self>(conn)
                .expect("Error loading user organizations")
        })
        .await
    }

    /// The most account recovery V2 upgrades one request reads or writes, like upstream's
    /// `OrganizationUserV2UpgradesRequestModel.MaxUpgrades`.
    pub const MAX_V2_UPGRADES: i64 = 100;

    /// The next page of memberships of this organization whose account recovery key the admin still has to re-wrap
    /// with the member's V2 user key: enrolled, carrying an upgrade token, of a user with a key id (the re-wrapped key
    /// is checked against it), and Owners only for an Owner. Ordered by id, after `after`, at most `MAX_V2_UPGRADES`.
    pub async fn find_pending_v2_upgrades(
        org_uuid: &OrganizationId,
        include_owners: bool,
        after: Option<&MembershipId>,
        conn: &DbConn,
    ) -> Vec<PendingV2Upgrade> {
        conn.run(move |conn| {
            let mut query = users_organizations::table
                .inner_join(users::table)
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .filter(users_organizations::v2_upgrade_token.is_not_null())
                .filter(users_organizations::reset_password_key.is_not_null())
                .filter(users::key_id.is_not_null())
                .into_boxed();
            if !include_owners {
                query = query.filter(users_organizations::atype.ne(MembershipType::Owner as i32));
            }
            if let Some(after) = after {
                query = query.filter(users_organizations::uuid.gt(after));
            }
            query
                .order(users_organizations::uuid)
                .limit(Self::MAX_V2_UPGRADES)
                // The filters above make sure these are set
                .select((
                    users_organizations::uuid,
                    users::key_id.assume_not_null(),
                    users_organizations::reset_password_key.assume_not_null(),
                    users_organizations::v2_upgrade_token.assume_not_null(),
                ))
                .load(conn)
                .unwrap_or_default()
        })
        .await
    }

    /// Replaces the account recovery key of a member who upgraded to V2 encryption with `account_recovery_key`, or
    /// unenrolls them when it is `None`, and consumes the upgrade token, so it can't be replayed. Only while the
    /// membership is still enrolled, carrying the token, not an Owner unless `include_owners`, and its user's key id is
    /// still `user_key_id` (the key the new recovery key wraps). Returns whether it applied, otherwise the membership
    /// stays pending. It runs inside a transaction, so it leaves the user's revision to the caller.
    pub async fn apply_v2_upgrade(
        &self,
        include_owners: bool,
        user_key_id: &KeyId,
        account_recovery_key: Option<&str>,
        conn: &DbConn,
    ) -> Result<bool, Error> {
        // An empty list excludes no one
        let excluded = if include_owners {
            vec![]
        } else {
            vec![MembershipType::Owner as i32]
        };
        let rows: usize = conn
            .run(move |conn| {
                diesel::update(
                    users_organizations::table
                        .filter(users_organizations::uuid.eq(&self.uuid))
                        .filter(users_organizations::v2_upgrade_token.is_not_null())
                        .filter(users_organizations::reset_password_key.is_not_null())
                        .filter(users_organizations::atype.ne_all(excluded))
                        .filter(diesel::dsl::exists(
                            users::table.filter(users::uuid.eq(&self.user_uuid)).filter(users::key_id.eq(user_key_id)),
                        )),
                )
                .set((
                    users_organizations::reset_password_key.eq(account_recovery_key),
                    users_organizations::v2_upgrade_token.eq(None::<String>),
                ))
                .execute(conn)
                .map_res("Error saving membership")
            })
            .await?;
        Ok(rows > 0)
    }

    pub async fn count_confirmed_by_org_and_type(
        org_uuid: &OrganizationId,
        atype: MembershipType,
        conn: &DbConn,
    ) -> i64 {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .filter(users_organizations::atype.eq(atype as i32))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .count()
                .first::<i64>(conn)
                .unwrap_or(0)
        })
        .await
    }

    pub async fn find_by_user_and_org(user_uuid: &UserId, org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_confirmed_by_user_and_org(
        user_uuid: &UserId,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> Option<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// The memberships that trusted device encryption goes by. Upstream's is the one of the organization whose SSO
    /// configuration uses trusted devices, which keeps its account recovery policy on. SSO is configured for the whole
    /// server here, so it is every membership that isn't revoked, of an organization with that policy on.
    pub async fn find_active_with_account_recovery_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        let mut memberships = Vec::new();
        for membership in Self::find_by_user(user_uuid, conn).await {
            if membership.is_not_revoked()
                && OrgPolicy::org_has_account_recovery_policy(&membership.org_uuid, conn).await
            {
                memberships.push(membership);
            }
        }
        memberships
    }

    /// The one of `find_active_with_account_recovery_by_user` that stands for upstream's SSO organization: first one
    /// enrolled in account recovery, whose administrators can approve a new device, then one of an organization that
    /// enrolls its members automatically, as upstream's organizations with trusted devices do, then by role, as
    /// `find_main_user_org` orders them, and by organization id for a stable choice.
    pub async fn find_tde_membership(user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        let mut candidates = Vec::new();
        for membership in Self::find_active_with_account_recovery_by_user(user_uuid, conn).await {
            let auto_enroll = OrgPolicy::org_is_reset_password_auto_enroll(&membership.org_uuid, conn).await;
            let order = (
                !membership.is_enrolled_in_account_recovery(),
                !auto_enroll,
                membership.atype,
                membership.org_uuid.to_string(),
            );
            candidates.push((order, membership));
        }
        candidates.into_iter().min_by(|(a, _), (b, _)| a.cmp(b)).map(|(_, membership)| membership)
    }

    /// Saves the account recovery enrollment of the member, with the status of an invitation that it accepts, only while
    /// the membership still has the status it was read with. A save of the whole membership would undo what happened to
    /// it meanwhile: insert it again after its removal, take back its revocation or another change of an administrator.
    pub async fn save_reset_password_enrollment(&self, read_status: i32, conn: &DbConn) -> ApiResult<bool> {
        User::update_uuid_revision(&self.user_uuid, conn).await;

        conn.run(move |conn| {
            diesel::update(
                users_organizations::table
                    .filter(users_organizations::uuid.eq(&self.uuid))
                    .filter(users_organizations::status.eq(read_status)),
            )
            .set((
                users_organizations::status.eq(self.status),
                users_organizations::reset_password_key.eq(&self.reset_password_key),
                users_organizations::v2_upgrade_token.eq(&self.v2_upgrade_token),
            ))
            .execute(conn)
            .map(|updated| updated == 1)
            .map_res("Error saving the account recovery enrollment")
        })
        .await
    }

    /// Saves the acceptance of the member's invitation, see `accept_org_invite`: only while the membership is still that
    /// invitation, and only the columns the acceptance sets, the inviter's address among them, which nothing else changes
    /// after the invitation. Upstream updates the whole membership it read: that never inserts it again after its
    /// removal, but takes back a revocation or another change of an administrator that came meanwhile. A save of the
    /// whole membership would do both.
    pub async fn save_invite_acceptance(&self, conn: &DbConn) -> ApiResult<bool> {
        User::update_uuid_revision(&self.user_uuid, conn).await;

        conn.run(move |conn| {
            diesel::update(
                users_organizations::table
                    .filter(users_organizations::uuid.eq(&self.uuid))
                    .filter(users_organizations::status.eq(MembershipStatus::Invited as i32)),
            )
            .set((
                users_organizations::status.eq(MembershipStatus::Accepted as i32),
                users_organizations::reset_password_key.eq(&self.reset_password_key),
                users_organizations::invited_by_email.eq(&self.invited_by_email),
            ))
            .execute(conn)
            .map(|updated| updated == 1)
            .map_res("Error accepting the invitation")
        })
        .await
    }

    /// Whether a member of the organization is enrolled in its account recovery without a master password: once their
    /// trusted devices are gone, only the approval of an administrator or account recovery lets them in again. A revoked
    /// member as well, whom a restoration brings back with the enrollment.
    pub async fn org_has_enrolled_without_master_password(org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        let enrolled: Vec<(Option<String>, Vec<u8>)> = conn
            .run(move |conn| {
                users_organizations::table
                    .inner_join(users::table.on(users::uuid.eq(users_organizations::user_uuid)))
                    .filter(users_organizations::org_uuid.eq(org_uuid))
                    .filter(users_organizations::reset_password_key.is_not_null())
                    .select((users_organizations::reset_password_key, users::password_hash))
                    .load(conn)
                    .expect("Error loading the members enrolled in account recovery")
            })
            .await;
        enrolled.iter().any(|(key, password_hash)| {
            key.as_ref().is_some_and(|key| !key.trim().is_empty()) && password_hash.is_empty()
        })
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .load::<Self>(conn)
                .expect("Error loading user organizations")
        })
        .await
    }

    /// The user's accepted and confirmed memberships in organizations that have enabled `policy_type`.
    pub async fn find_by_user_and_policy(user_uuid: &UserId, policy_type: OrgPolicyType, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .inner_join(
                    org_policies::table.on(org_policies::org_uuid
                        .eq(users_organizations::org_uuid)
                        .and(users_organizations::user_uuid.eq(user_uuid))
                        .and(org_policies::atype.eq(policy_type as i32))
                        .and(org_policies::enabled.eq(true))),
                )
                .filter(
                    users_organizations::status
                        .eq(MembershipStatus::Accepted as i32)
                        .or(users_organizations::status.eq(MembershipStatus::Confirmed as i32)),
                )
                .select(users_organizations::all_columns)
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn find_by_cipher_and_org(cipher_uuid: &CipherId, org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .left_join(users_collections::table.on(users_collections::user_uuid.eq(users_organizations::user_uuid)))
                .left_join(
                    ciphers_collections::table.on(ciphers_collections::collection_uuid
                        .eq(users_collections::collection_uuid)
                        .and(ciphers_collections::cipher_uuid.eq(&cipher_uuid))),
                )
                .filter(users_organizations::access_all.eq(true).or(
                    // AccessAll..
                    ciphers_collections::cipher_uuid.eq(&cipher_uuid), // ..or access to collection with cipher
                ))
                .select(users_organizations::all_columns)
                .distinct()
                .load::<Self>(conn)
                .expect("Error loading user organizations")
        })
        .await
    }

    pub async fn find_by_cipher_and_org_with_group(
        cipher_uuid: &CipherId,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .inner_join(
                    groups_users::table.on(groups_users::users_organizations_uuid.eq(users_organizations::uuid)),
                )
                .left_join(collections_groups::table.on(collections_groups::groups_uuid.eq(groups_users::groups_uuid)))
                .left_join(
                    groups::table.on(groups::uuid
                        .eq(groups_users::groups_uuid)
                        .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                )
                .left_join(
                    ciphers_collections::table.on(ciphers_collections::collection_uuid
                        .eq(collections_groups::collections_uuid)
                        .and(ciphers_collections::cipher_uuid.eq(&cipher_uuid))),
                )
                .filter(groups::access_all.eq(true).or(
                    // AccessAll via groups
                    ciphers_collections::cipher_uuid.eq(&cipher_uuid), // ..or access to collection via group
                ))
                .select(users_organizations::all_columns)
                .distinct()
                .load::<Self>(conn)
                .expect("Error loading user organizations with groups")
        })
        .await
    }

    pub async fn find_by_collection_and_org(
        collection_uuid: &CollectionId,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> Vec<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .left_join(users_collections::table.on(users_collections::user_uuid.eq(users_organizations::user_uuid)))
                .filter(users_organizations::access_all.eq(true).or(
                    // AccessAll..
                    users_collections::collection_uuid.eq(&collection_uuid), // ..or access to collection with cipher
                ))
                .select(users_organizations::all_columns)
                .load::<Self>(conn)
                .expect("Error loading user organizations")
        })
        .await
    }

    pub async fn find_by_external_id_and_org(ext_id: &str, org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::external_id.eq(ext_id).and(users_organizations::org_uuid.eq(org_uuid)))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_main_user_org(user_uuid: &str, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::status.ge(MembershipStatus::Invited as i32))
                .order(users_organizations::atype.asc())
                .first::<Self>(conn)
                .ok()
        })
        .await
    }
}

impl OrganizationApiKey {
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        db_run! { conn:
            mysql {
                diesel::insert_into(organization_api_key::table)
                    .values(self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving organization")
            }
            postgresql, sqlite {
                diesel::insert_into(organization_api_key::table)
                    .values(self)
                    .on_conflict((organization_api_key::uuid, organization_api_key::org_uuid))
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving organization")
            }
        }
    }

    pub async fn find_by_org_uuid(org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            organization_api_key::table.filter(organization_api_key::org_uuid.eq(org_uuid)).first::<Self>(conn).ok()
        })
        .await
    }

    pub async fn delete_all_by_organization(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(organization_api_key::table.filter(organization_api_key::org_uuid.eq(org_uuid)))
                .execute(conn)
                .map_res("Error removing organization api key from organization")
        })
        .await
    }
}

#[derive(
    Clone,
    Debug,
    AsRef,
    Deref,
    DieselNewType,
    Display,
    From,
    FromForm,
    Hash,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    UuidFromParam,
)]
#[deref(forward)]
#[from(forward)]
pub struct OrganizationId(String);

#[derive(
    Clone,
    Debug,
    Deref,
    DieselNewType,
    Display,
    From,
    FromForm,
    Hash,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    UuidFromParam,
)]
pub struct MembershipId(String);

#[derive(Clone, Debug, DieselNewType, Display, FromForm, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgApiKeyId(String);

#[cfg(test)]
mod tests {
    use super::*;
    use CustomPermission::*;
    use MembershipType::{Admin, Custom, Manager, Owner, User};

    /// Every role, from the least to the most authority.
    const AUTHORITY: [MembershipType; 5] = [User, Custom, Manager, Admin, Owner];
    /// Stored roles no `MembershipType` exists for, like one written by a newer version.
    const UNKNOWN_ROLES: [i32; 5] = [i32::MIN, -1, 5, 99, i32::MAX];
    /// `[<, <=, >, >=, ==, !=]`, through the trait methods those operators call for `A` and `B`.
    fn compare<A: PartialOrd<B>, B>(a: &A, b: &B) -> [bool; 6] {
        [a.lt(b), a.le(b), a.gt(b), a.ge(b), a.eq(b), a.ne(b)]
    }
    fn expected(ordering: Ordering) -> [bool; 6] {
        [ordering.is_lt(), ordering.is_le(), ordering.is_gt(), ordering.is_ge(), ordering.is_eq(), ordering.is_ne()]
    }

    fn member(role: MembershipType) -> Membership {
        let mut member = Membership::new("user".into(), "org".into(), None);
        member.atype = role as i32;
        member.status = MembershipStatus::Confirmed as i32;
        member
    }

    #[test]
    fn membership_type_authority() {
        // Roles compare by authority, never by their stored number, whichever side the raw `i32` is on
        for (i, role) in AUTHORITY.into_iter().enumerate() {
            for (j, other) in AUTHORITY.into_iter().enumerate() {
                let ordering = i.cmp(&j);
                let (raw, raw_other) = (role as i32, other as i32);
                assert_eq!(role.cmp(&other), ordering, "{role:?} {other:?}");
                assert_eq!(role.partial_cmp(&raw_other), Some(ordering), "{role:?} {raw_other}");
                assert_eq!(raw.partial_cmp(&other), Some(ordering), "{raw} {other:?}");
                assert_eq!(compare(&role, &other), expected(ordering), "{role:?} {other:?}");
                assert_eq!(compare(&role, &raw_other), expected(ordering), "{role:?} {raw_other}");
                assert_eq!(compare(&raw, &other), expected(ordering), "{raw} {other:?}");
            }
        }

        for (value, expected) in [
            ("0", Some(Owner)),
            ("Owner", Some(Owner)),
            ("1", Some(Admin)),
            ("Admin", Some(Admin)),
            ("2", Some(User)),
            ("User", Some(User)),
            ("3", Some(Manager)),
            ("Manager", Some(Manager)),
            ("4", Some(Custom)),
            ("Custom", Some(Custom)),
            ("5", None),
            ("Invalid", None),
        ] {
            assert_eq!(MembershipType::from_str(value), expected);
        }
    }

    #[test]
    fn unknown_raw_roles_fail_closed() {
        for raw in UNKNOWN_ROLES {
            assert_eq!(MembershipType::from_i32(raw), None);
            for role in AUTHORITY {
                // An unknown stored role ranks below every role, so it never passes an authority check and every
                // `atype < Admin` restriction applies to it
                assert_eq!(raw.partial_cmp(&role), None);
                assert_eq!(compare(&raw, &role), [true, true, false, false, false, true], "{raw} {role:?}");
                // The other way around nothing holds, which no check relies on
                assert_eq!(role.partial_cmp(&raw), None);
                assert_eq!(compare(&role, &raw), [false, false, false, false, false, true], "{role:?} {raw}");
            }
            let mut unknown = member(User);
            unknown.atype = raw;
            assert!(!unknown.has_full_access());
            assert!(AUTHORITY.into_iter().all(|role| !unknown.has_type(role)));
        }
    }

    #[test]
    fn revoke_and_restore_round_trip() {
        // The revoked statuses are stored and queried for, so they are pinned rather than derived
        for (status, revoked) in
            [(MembershipStatus::Invited, -128), (MembershipStatus::Accepted, -127), (MembershipStatus::Confirmed, -126)]
        {
            let status = status as i32;
            for role in AUTHORITY {
                let mut m = member(role);
                m.status = status;
                let full_access = m.has_full_access();

                assert_eq!(full_access, role >= Admin && status == MembershipStatus::Confirmed as i32);
                assert!(!m.restore(), "{role:?} {status}: only a revoked member can be restored");
                assert_eq!((m.status, m.get_unrevoked_status()), (status, status));

                assert!(m.revoke(), "{role:?} {status}");
                assert_eq!((m.status, m.get_unrevoked_status()), (revoked, status));
                assert!(MembershipStatus::from_i32(m.status).is_none());
                assert!(!m.has_status(MembershipStatus::Confirmed) && !m.has_full_access());
                assert!(m.has_type(role));
                assert_eq!(m.atype.partial_cmp(&role), Some(Ordering::Equal));

                assert!(!m.revoke(), "{role:?} {status}: a revoked member can't be revoked again");
                assert_eq!(m.status, revoked);

                assert!(m.restore(), "{role:?} {status}");
                assert_eq!((m.status, m.get_unrevoked_status()), (status, status));
                assert_eq!((m.atype, m.has_full_access()), (role as i32, full_access));

                assert!(!m.restore(), "{role:?} {status}: a restored member can't be restored again");
                assert_eq!(m.status, status);
            }
        }
    }

    #[test]
    fn requested_membership_type() {
        let none = HashSet::new();
        let edit = HashSet::from([EditAnyCollection]);
        let legacy = HashSet::from([CreateNewCollections, EditAnyCollection, DeleteAnyCollection]);
        for (current, all, permissions, disabled, enabled) in [
            (None, false, &none, Manager, Custom),
            (Some(User), false, &edit, Manager, Custom),
            (Some(Owner), false, &none, Manager, Custom),
            (Some(Manager), false, &none, Manager, Manager),
            (Some(Manager), true, &legacy, Manager, Manager),
            (Some(Manager), false, &edit, Manager, Custom),
            (Some(Manager), true, &none, Manager, Custom),
            (Some(Manager), true, &edit, Manager, Custom),
            (Some(Custom), false, &none, Custom, Custom),
        ] {
            let current = current.map(|role| {
                let mut m = member(role);
                m.access_all = all;
                m
            });
            for (permissions, expected) in [(None, disabled), (Some(permissions), enabled)] {
                assert_eq!(MembershipType::requested(Custom, current.as_ref(), permissions), expected);
            }
        }
        assert_eq!(MembershipType::requested(User, Some(&member(Custom)), None), User);
        assert_eq!(MembershipType::requested(User, Some(&member(Manager)), None), User);
        for requested in [Owner, Admin, Manager] {
            assert_eq!(MembershipType::requested(requested, Some(&member(Custom)), None), requested);
        }
    }

    #[test]
    fn custom_permission_requests() {
        let ignored = serde_json::from_value(json!({"manageUsers":false,"manageSso":true})).unwrap();
        assert!(CustomPermission::requested(&ignored).unwrap().is_empty());
        for permission in CustomPermission::ALL {
            for value in [json!(true), json!(null), json!("true"), json!(1), json!([true])] {
                let request = HashMap::from([(permission.json_key().to_owned(), value.clone())]);
                let result = CustomPermission::requested(&request);
                if value == json!(true) && SUPPORTED_CUSTOM_PERMISSIONS.contains(&permission) {
                    assert_eq!(result.unwrap(), HashSet::from([permission]));
                } else {
                    assert!(result.is_err(), "{permission:?}: {value}");
                }
            }
        }
        assert_eq!(
            SUPPORTED_CUSTOM_PERMISSIONS,
            [
                ManageUsers,
                ManageGroups,
                ManagePolicies,
                CreateNewCollections,
                EditAnyCollection,
                DeleteAnyCollection,
                AccessEventLogs,
                AccessImportExport,
                AccessReports,
                ManageResetPassword
            ]
        );
    }

    #[test]
    fn role_changes_drop_custom_permissions() {
        for (from, to) in [
            (Custom, Owner),
            (Custom, Admin),
            (Custom, Manager),
            (Custom, User),
            (User, Custom),
            (Manager, Custom),
            (Custom, Custom),
            (Admin, User),
        ] {
            let mut member = member(from);
            member.access_all = true;
            for permission in CustomPermission::ALL {
                *member.custom_permission_mut(permission) = true;
            }
            member.set_type(to);
            for permission in CustomPermission::ALL {
                assert_eq!(*member.custom_permission_mut(permission), from == to, "{from:?} -> {to:?}");
            }
            assert_eq!(member.access_all, to != Custom);
        }
    }
    #[test]
    fn permission_matrix_preserves_role_status_flag_and_collection_boundaries() {
        let legacy = HashSet::from([CreateNewCollections, EditAnyCollection, DeleteAnyCollection]);
        for (role, all) in
            [(Owner, false), (Admin, false), (Manager, false), (Manager, true), (Custom, false), (User, false)]
        {
            for permission in CustomPermission::ALL {
                let mut member = member(role);
                member.access_all = all;
                *member.custom_permission_mut(permission) = true;
                for enabled in [false, true] {
                    test_flag::CUSTOM_ROLES_ENABLED.set(Some(enabled));
                    let shown = if role == Manager && all {
                        legacy.clone()
                    } else if role == Custom && enabled && permission.is_supported() {
                        HashSet::from([permission])
                    } else {
                        HashSet::new()
                    };
                    assert_eq!(member.shown_custom_permissions(), shown);
                    for status in [-128, -127, -126, -3, -2, -1, 0, 1, 2] {
                        member.status = status;
                        let allowed = enabled && role == Custom && status == 2 && permission.is_supported();
                        let full = status == 2 && (role == Owner || role == Admin || all);
                        let edit = full || (allowed && permission == EditAnyCollection);
                        let view = full || (allowed && matches!(permission, EditAnyCollection | DeleteAnyCollection));
                        assert_eq!(
                            (
                                member.has_custom_permission(permission),
                                member.can_edit_any_collection(),
                                member.can_view_all_collections()
                            ),
                            (allowed, edit, view),
                            "{role:?} {all} {enabled} {status} {permission:?}"
                        );
                        assert_eq!(
                            (member.can_list_all_collections(), member.can_list_all_ciphers()),
                            (
                                view || (allowed && matches!(permission, ManageGroups | AccessImportExport)),
                                edit || (allowed && matches!(permission, AccessImportExport | AccessReports))
                            ),
                            "{role:?} {enabled} {status} {permission:?}"
                        );
                    }
                }
            }
        }
        for raw in [99, -1] {
            let mut member = member(Custom);
            member.atype = raw;
            for p in CustomPermission::ALL {
                *member.custom_permission_mut(p) = true;
            }
            for enabled in [false, true] {
                test_flag::CUSTOM_ROLES_ENABLED.set(Some(enabled));
                assert!(CustomPermission::ALL.into_iter().all(|p| !member.has_custom_permission(p)));
                assert!(!member.can_edit_any_collection() && !member.can_view_all_collections());
                assert!(!member.can_list_all_collections() && !member.can_list_all_ciphers());
            }
        }
        let empty = member(Custom);
        assert!(!empty.can_edit_any_collection() && !empty.can_view_all_collections());
        assert!(empty.shown_custom_permissions().is_empty());
        assert!(!empty.can_list_all_collections() && !empty.can_list_all_ciphers());
        test_flag::CUSTOM_ROLES_ENABLED.set(None);
    }

    #[test]
    fn the_account_recovery_role_counts_for_every_active_membership() {
        let mut membership = Membership::new(String::from("user").into(), String::from("org").into(), None);
        test_flag::CUSTOM_ROLES_ENABLED.set(Some(true));

        for (atype, holds_role) in [(Owner, true), (Admin, true), (Manager, false), (User, false)] {
            membership.atype = atype as i32;
            for status in [MembershipStatus::Invited, MembershipStatus::Accepted, MembershipStatus::Confirmed] {
                membership.status = status as i32;
                assert!(membership.is_not_revoked());
                assert_eq!(membership.has_manage_reset_password_role(), holds_role);
                assert!(membership.revoke());
                assert!(!membership.is_not_revoked());
            }
        }

        membership.atype = Custom as i32;
        membership.status = MembershipStatus::Invited as i32;
        membership.manage_reset_password = true;
        for enabled in [true, false] {
            test_flag::CUSTOM_ROLES_ENABLED.set(Some(enabled));
            assert_eq!(membership.has_manage_reset_password_role(), enabled);
        }
        test_flag::CUSTOM_ROLES_ENABLED.set(None);
    }

    #[test]
    fn an_empty_reset_password_key_is_no_enrollment() {
        let mut membership = Membership::new(String::from("user").into(), String::from("org").into(), None);
        for (key, enrolled) in [(None, false), (Some(""), false), (Some("  "), false), (Some("4.a2V5"), true)] {
            membership.reset_password_key = key.map(String::from);
            assert_eq!(membership.is_enrolled_in_account_recovery(), enrolled, "{key:?}");
        }
    }

    /// Every active enrolled membership can get its devices approved, an invitation too, which the trusted device
    /// enrollment accepts. A revoked one can't, whatever status it was revoked from, nor a membership without the key.
    #[test]
    fn admin_approval_needs_an_active_enrolled_membership() {
        let mut membership = Membership::new(String::from("user").into(), String::from("org").into(), None);
        for status in [MembershipStatus::Invited, MembershipStatus::Accepted, MembershipStatus::Confirmed] {
            let status = status as i32;
            membership.status = status;
            membership.reset_password_key = None;
            assert!(!membership.has_admin_approval(), "status {status} without enrollment");
            membership.reset_password_key = Some(String::from("4.a2V5"));
            assert!(membership.has_admin_approval(), "status {status}");
            assert!(membership.revoke());
            assert!(!membership.has_admin_approval(), "revoked from status {status}");
        }
        membership.status = MembershipStatus::Revoked as i32;
        assert!(!membership.has_admin_approval());
    }

    /// The membership that stands for the SSO organization: an enrolled one first, then the highest role, and only of an
    /// organization with account recovery, not revoked
    #[cfg(sqlite)]
    #[test]
    fn the_tde_membership_is_the_enrolled_one_then_the_highest_role() {
        use crate::db::{models::User as Account, test_db};
        test_db::run(async |db| {
            let conn = db.conn();
            let mut user = Account::new("tde@example.com", None);
            user.save(&conn).await.unwrap();
            let mut joined = Vec::new();
            for (atype, recovery) in [(Owner, true), (User, true), (Owner, false), (Admin, true)] {
                let org = test_db::organization(&conn).await;
                if recovery {
                    OrgPolicy::new(org.uuid.clone(), OrgPolicyType::ResetPassword, true, "{}".into())
                        .save(&conn)
                        .await
                        .unwrap();
                }
                let mut membership = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
                membership.set_type(atype);
                membership.status = MembershipStatus::Confirmed as i32;
                membership.save(&conn).await.unwrap();
                joined.push(membership);
            }
            let [owner, member, _without_recovery, admin] = &mut joined[..] else {
                unreachable!()
            };
            assert!(admin.revoke());
            admin.save(&conn).await.unwrap();
            let picked = async || Membership::find_tde_membership(&user.uuid, &conn).await.map(|m| m.org_uuid);

            assert_eq!(picked().await, Some(owner.org_uuid.clone()));
            member.reset_password_key = Some("4.a2V5".into());
            member.save(&conn).await.unwrap();
            assert_eq!(picked().await, Some(member.org_uuid.clone()));
            assert!(member.revoke());
            member.save(&conn).await.unwrap();
            assert_eq!(picked().await, Some(owner.org_uuid.clone()));
            OrgPolicy::new(owner.org_uuid.clone(), OrgPolicyType::ResetPassword, false, "{}".into())
                .save(&conn)
                .await
                .unwrap();
            assert_eq!(picked().await, None);
        });
    }

    /// The acceptance only lands on the invitation as it was read: not on a membership removed meanwhile, which a save of
    /// the whole membership would insert again, nor on one revoked or already accepted, and it keeps what an
    /// administrator changed meanwhile
    #[cfg(sqlite)]
    #[test]
    fn an_acceptance_lands_only_on_the_invitation() {
        use crate::db::test_db;
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await;
            let invitation = async || {
                let (_, mut member) = test_db::member(&conn, &org.uuid, User, &[]).await;
                member.status = MembershipStatus::Invited as i32;
                member.save(&conn).await.unwrap();
                member
            };
            let accepting = |mut member: Membership| {
                member.status = MembershipStatus::Accepted as i32;
                member.reset_password_key = Some(String::from("4.a2V5"));
                member.invited_by_email = Some(String::from("inviter@example.com"));
                member
            };
            let current = async |member: &Membership| Membership::find_by_uuid(&member.uuid, &conn).await;

            let read = accepting(invitation().await);
            current(&read).await.unwrap().delete(&conn).await.unwrap();
            assert!(!read.save_invite_acceptance(&conn).await.unwrap());
            assert!(current(&read).await.is_none());

            let read = accepting(invitation().await);
            let mut revoked = current(&read).await.unwrap();
            assert!(revoked.revoke());
            revoked.save(&conn).await.unwrap();
            assert!(!read.save_invite_acceptance(&conn).await.unwrap());
            let still_revoked = current(&read).await.unwrap();
            assert_eq!(still_revoked.status, revoked.status);
            assert!(!still_revoked.is_enrolled_in_account_recovery());

            let read = accepting(invitation().await);
            let mut changed = current(&read).await.unwrap();
            changed.set_type(Manager);
            changed.save(&conn).await.unwrap();
            assert!(read.save_invite_acceptance(&conn).await.unwrap());
            let accepted = current(&read).await.unwrap();
            assert!(accepted.has_status(MembershipStatus::Accepted) && accepted.has_type(Manager));
            assert!(accepted.is_enrolled_in_account_recovery());
            assert_eq!(accepted.invited_by_email.as_deref(), Some("inviter@example.com"));
            assert!(!read.save_invite_acceptance(&conn).await.unwrap());
        });
    }

    #[test]
    fn only_the_automatic_enrollment_of_the_data_auto_enrolls() {
        for (data, auto_enrolls) in [
            (None, false),
            (Some(Value::Null), false),
            (Some(serde_json::json!({})), false),
            (Some(serde_json::json!({"autoEnrollEnabled": false})), false),
            (Some(serde_json::json!({"autoEnrollEnabled": true})), true),
            (Some(serde_json::json!({"AutoEnrollEnabled": true})), true),
        ] {
            assert_eq!(OrgPolicy::reset_password_data_auto_enrolls(data.as_ref()), auto_enrolls, "{data:?}");
        }
    }

    #[cfg(sqlite)]
    async fn save_member(
        org_uuid: &OrganizationId,
        master_password: bool,
        key: Option<&str>,
        status: i32,
        conn: &DbConn,
    ) {
        let mut user = super::User::new(&format!("{}@example.com", crate::util::get_uuid()), None);
        if master_password {
            user.password_hash = vec![1];
        }
        user.save(conn).await.unwrap();
        let mut membership = Membership::new(user.uuid.clone(), org_uuid.clone(), None);
        membership.status = status;
        membership.reset_password_key = key.map(String::from);
        membership.save(conn).await.unwrap();
    }

    /// Only a member enrolled without a master password depends on the account recovery of its organization, whatever
    /// the status: an invited one, whose trusted device enrollment happens before anyone confirms them, and a revoked one,
    /// whom a restoration brings back with the enrollment
    #[cfg(sqlite)]
    #[test]
    fn only_members_enrolled_without_a_master_password_depend_on_account_recovery() {
        crate::db::test_db::run(async |db| {
            let conn = db.conn();
            let (confirmed, key) = (MembershipStatus::Confirmed as i32, Some("4.a2V5"));
            let org = Organization::new(String::from("Org"), "org@example.com", None, None);
            org.save(&conn).await.unwrap();
            let other_org = Organization::new(String::from("Other"), "other@example.com", None, None);
            other_org.save(&conn).await.unwrap();

            save_member(&org.uuid, true, key, confirmed, &conn).await;
            save_member(&org.uuid, false, None, confirmed, &conn).await;
            save_member(&org.uuid, false, Some(" "), confirmed, &conn).await;
            save_member(&other_org.uuid, false, key, confirmed, &conn).await;
            assert!(!Membership::org_has_enrolled_without_master_password(&org.uuid, &conn).await);

            for status in [MembershipStatus::Invited as i32, MembershipStatus::Revoked as i32] {
                let org = Organization::new(String::from("Org"), "org@example.com", None, None);
                org.save(&conn).await.unwrap();
                save_member(&org.uuid, false, key, status, &conn).await;
                assert!(
                    Membership::org_has_enrolled_without_master_password(&org.uuid, &conn).await,
                    "status {status}"
                );
            }
        });
    }

    /// The enrollment only lands on the membership as it was read: not on one revoked or removed meanwhile, which a save
    /// of the whole membership would bring back, and an acceptance only on the invitation
    #[cfg(sqlite)]
    #[test]
    fn an_enrollment_does_not_bring_back_a_revoked_or_removed_membership() {
        use crate::db::test_db;
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await;
            let (_, read) = test_db::member(&conn, &org.uuid, User, &[]).await;
            let enrollment = |mut membership: Membership| {
                membership.reset_password_key = Some(String::from("4.a2V5"));
                membership
            };

            let mut revoked = Membership::find_by_uuid(&read.uuid, &conn).await.unwrap();
            assert!(revoked.revoke());
            revoked.save(&conn).await.unwrap();
            let stale = enrollment(Membership::find_by_uuid(&read.uuid, &conn).await.unwrap());
            let mut stale_active = enrollment(read);
            stale_active.status = MembershipStatus::Confirmed as i32;
            assert!(!stale_active.save_reset_password_enrollment(stale_active.status, &conn).await.unwrap());
            let current = Membership::find_by_uuid(&stale.uuid, &conn).await.unwrap();
            assert!(!current.is_not_revoked() && current.reset_password_key.is_none());

            current.delete(&conn).await.unwrap();
            assert!(!stale_active.save_reset_password_enrollment(stale_active.status, &conn).await.unwrap());
            assert!(Membership::find_by_uuid(&stale_active.uuid, &conn).await.is_none());

            let (_, mut invited) = test_db::member(&conn, &org.uuid, User, &[]).await;
            invited.status = MembershipStatus::Invited as i32;
            invited.save(&conn).await.unwrap();
            let mut accepting = enrollment(Membership::find_by_uuid(&invited.uuid, &conn).await.unwrap());
            assert!(accepting.save_reset_password_enrollment(accepting.status, &conn).await.unwrap());
            accepting.status = MembershipStatus::Accepted as i32;
            assert!(accepting.save_reset_password_enrollment(MembershipStatus::Invited as i32, &conn).await.unwrap());
            assert!(!accepting.save_reset_password_enrollment(MembershipStatus::Invited as i32, &conn).await.unwrap());
            let accepted = Membership::find_by_uuid(&invited.uuid, &conn).await.unwrap();
            assert!(accepted.has_status(MembershipStatus::Accepted) && accepted.is_enrolled_in_account_recovery());
        });
    }

    /// `Organization::lock` holds the organization for the transaction that took it: another transaction that takes it
    /// meanwhile waits, and then reads what the first one wrote. Only against a database server, see `test_db`: SQLite
    /// serializes its writers by itself, and its shared in-memory test database refuses the second one at once instead.
    #[cfg(sqlite)]
    #[test]
    #[ignore = "needs a database server in VW_TEST_DATABASE_URL"]
    fn a_locked_organization_waits_for_the_transaction_that_holds_it() {
        assert!(std::env::var_os("VW_TEST_DATABASE_URL").is_some(), "needs a database server in VW_TEST_DATABASE_URL");
        crate::db::test_db::run(async |db| {
            let first = db.conn();
            let org = crate::db::test_db::organization(&first).await;
            let second = db.conn();
            let waiting = first
                .transaction(async || {
                    Organization::lock(&org.uuid, &first).await?;
                    let org_uuid = org.uuid.clone();
                    let waiting = tokio::spawn(async move {
                        second
                            .transaction(async || {
                                Organization::lock(&org_uuid, &second).await?;
                                Ok(OrgPolicy::org_has_account_recovery_policy(&org_uuid, &second).await)
                            })
                            .await
                    });
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    assert!(!waiting.is_finished(), "the second transaction took the organization meanwhile");
                    OrgPolicy::new(org.uuid.clone(), OrgPolicyType::ResetPassword, true, String::from("{}"))
                        .save(&first)
                        .await?;
                    Ok(waiting)
                })
                .await
                .unwrap();
            assert!(waiting.await.unwrap().unwrap(), "the second transaction didn't read the policy saved first");
        });
    }
}
