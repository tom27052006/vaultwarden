use std::collections::HashSet;

use chrono::Utc;
use rocket::{Route, http::Status, response::status, serde::json::Json};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        ApiResult, EmptyResult, JsonResult, Notify, UpdateType,
        core::{log_event, organizations::check_default_user_collection_name, two_factor::email},
    },
    auth::{ClientIp, Headers, ManageUsersHeaders},
    config::INVITE_LINK_AUTO_CONFIRM_FEATURE,
    db::{
        DbConn,
        models::{
            Collection, EventType, Membership, MembershipStatus, MembershipType, OrgInviteLink, OrgPolicy,
            OrgPolicyType, Organization, OrganizationId, PolicyViolation, User,
        },
    },
    error::{Error, ErrorKind},
    mail,
    util::{FeatureFlagFilter, is_valid_email, is_valid_enc_string, parse_experimental_client_feature_flags},
};

// Upstream: https://github.com/bitwarden/server/blob/815b2c6ef7aedf88cfd47a6da5363ef85fdb061a/src/Api/AdminConsole/Controllers/OrganizationInviteLinksController.cs
// and the invite link endpoints of OrganizationUsersController.cs in the same commit. The error messages are the
// same as upstream's, and the endpoints to join return its error codes: the clients decide by them what to show.
pub fn routes() -> Vec<Route> {
    routes![
        get_invite_link,
        create_invite_link,
        update_invite_link,
        update_invite_link_support_confirm,
        delete_invite_link,
        refresh_invite_link,
        get_invite_link_status,
        get_invite_link_policies,
        validate_invite_link_email_domain,
        get_invite,
        accept_invite_link,
        confirm_invite_link,
    ]
}

const NOT_FOUND: &str = "Invite link not found.";

/// The organization and code of an invite link, by which the endpoints to join take it
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteLinkRef {
    organization_id: OrganizationId,
    code: String,
}

impl InviteLinkRef {
    /// The link and its organization, if the code is the one of the link of the organization. A wrong organization
    /// and a wrong code are the same, so nothing can be learned about an organization without the code of its link.
    async fn find(&self, conn: &DbConn) -> ApiResult<Option<(OrgInviteLink, Organization)>> {
        // Upstream binds the code to a Guid, which only takes its hyphenated form, the one with 36 characters
        let Some(code) = (self.code.len() == 36).then(|| uuid::Uuid::parse_str(&self.code).ok()).flatten() else {
            err!("The Code field is invalid.")
        };
        if let Some(link) = OrgInviteLink::find_by_org(&self.organization_id, conn).await
            && link.code_matches(&code)
            && let Some(org) = Organization::find_by_uuid(&link.org_uuid, conn).await
        {
            return Ok(Some((link, org)));
        }
        Ok(None)
    }
}

/// An invite link a user registers through, which authorizes the registration like an invitation
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenOrgInvite {
    #[serde(flatten)]
    link: InviteLinkRef,
    /// Opaque data the clients need after the email verification, only sent when the registration starts
    sealed_open_org_invite_data: Option<String>,
}

impl OpenOrgInvite {
    pub fn org_id(&self) -> &OrganizationId {
        &self.link.organization_id
    }

    /// The data for the link in the verification email, which upstream requires when the registration starts
    pub fn sealed_data(&self) -> ApiResult<&str> {
        match self.sealed_open_org_invite_data.as_deref() {
            Some(data) if data.len() > 4096 => {
                err!(
                    "The field SealedOpenOrgInviteData must be a string or array type with a maximum length of '4096'."
                )
            }
            Some(data) if !data.trim().is_empty() => Ok(data),
            _ => err!("The SealedOpenOrgInviteData field is required."),
        }
    }

    /// Upstream's `ValidateOrganizationInviteLinkQuery`: errors if the link can't be used with the email address.
    /// Returns whether it authorizes the registration, which in Vaultwarden needs what an invitation of a new user by
    /// an organization admin needs.
    pub async fn authorizes_signup(&self, email: &str, conn: &DbConn) -> ApiResult<bool> {
        match self.link.find(conn).await {
            Ok(Some((link, _))) if link.allows_email(email)? => {
                Ok(CONFIG.invitations_allowed() && CONFIG.is_email_domain_allowed(email))
            }
            _ => err!("Invalid or expired organization invite link."),
        }
    }
}

/// Upstream's request validation of the opaque invite of the clients
fn check_invite(invite: &str) -> EmptyResult {
    if invite.trim().is_empty() {
        err!("The Invite field is required.")
    }
    if invite.len() > 3000 {
        err!("The field Invite exceeds the maximum encrypted value length of 3000 characters.")
    }
    Ok(())
}

/// Upstream's request validation of the account recovery key of a user joining
fn check_reset_password_key(key: Option<&str>) -> EmptyResult {
    if let Some(key) = key {
        if key.len() > 1000 {
            err!("The field ResetPasswordKey exceeds the maximum encrypted value length of 1000 characters.")
        }
        if !is_valid_enc_string(key) {
            err!("ResetPasswordKey is not a valid encrypted string.")
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInviteLinkData {
    allowed_domains: Vec<String>,
    invite: String,
    supports_confirmation: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllowedDomainsData {
    allowed_domains: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteData {
    invite: String,
    supports_confirmation: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailDomainData {
    #[serde(flatten)]
    link: InviteLinkRef,
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptInviteLinkData {
    #[serde(flatten)]
    link: InviteLinkRef,
    reset_password_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmInviteLinkData {
    #[serde(flatten)]
    link: InviteLinkRef,
    org_user_key: String,
    reset_password_key: Option<String>,
    default_user_collection_name: String,
}

/// The error of the endpoints of the admins and the anonymous ones for a missing link, in upstream's legacy format
fn not_found() -> Error {
    Error::new_msg(NOT_FOUND).with_code(Status::NotFound.code)
}

/// Why a user can't join through an invite link: upstream's `InviteLinkValidationErrors.cs`, without the errors of the
/// features Vaultwarden doesn't have, like seat limits, providers or automatic user confirmation
enum JoinError<'a> {
    NotFound,
    ConfirmationNotSupported,
    EmailNotVerified,
    EmailDomainNotAllowed(&'a str),
    AccessRevoked(&'a str),
    AlreadyMember(&'a str),
    ResetPasswordKeyRequired,
    MemberOfAnotherOrganization,
    SingleOrganizationPolicy,
    TwoFactorRequired,
}

/// Upstream's coded validation problem (RFC 7807), with a 404 for a missing link
impl From<JoinError<'_>> for Error {
    fn from(error: JoinError<'_>) -> Self {
        let (property, code, detail) = match error {
            JoinError::NotFound => ("code", "invite_link_not_found", NOT_FOUND.to_owned()),
            JoinError::ConfirmationNotSupported => (
                "code",
                "invite_link_confirmation_not_supported",
                "This invite link does not support confirmation.".to_owned(),
            ),
            JoinError::EmailNotVerified => (
                "organizationId",
                "email_not_verified",
                "You must verify your email address before joining an organization.".to_owned(),
            ),
            JoinError::EmailDomainNotAllowed(org_name) => (
                "code",
                "email_domain_not_allowed",
                format!("You're not allowed to join the {org_name} vault with your email domain."),
            ),
            JoinError::AccessRevoked(org_name) => (
                "code",
                "organization_access_revoked",
                format!("Your access to the {org_name} vault has been revoked."),
            ),
            JoinError::AlreadyMember(org_name) => {
                ("code", "already_organization_member", format!("You're already a member of {org_name}."))
            }
            JoinError::ResetPasswordKeyRequired => (
                "resetPasswordKey",
                "reset_password_key_required",
                "Master Password reset is required, but not provided.".to_owned(),
            ),
            JoinError::MemberOfAnotherOrganization => (
                "organizationId",
                "member_of_another_organization",
                "Member cannot join this organization vault until they leave all other organization vaults.".to_owned(),
            ),
            JoinError::SingleOrganizationPolicy => (
                "organizationId",
                "single_organization_policy",
                "Member cannot join this organization's vault because they are a member of another organization which forbids it.".to_owned(),
            ),
            JoinError::TwoFactorRequired => (
                "organizationId",
                "two_factor_required_for_membership",
                "You cannot join this organization vault until you enable two-step login on your user account.".to_owned(),
            ),
        };
        let (status, problem_type, title) = if code == "invite_link_not_found" {
            (Status::NotFound, "not_found", "The requested resource was not found.")
        } else {
            (Status::BadRequest, "validation_error", "One or more validation errors occurred.")
        };
        let problem = json!({
            "type": problem_type,
            "title": title,
            "status": status.code,
            "errors": { property: [{ "type": code, "detail": detail }] },
        });
        Self::new_msg(detail).with_kind(ErrorKind::Json(problem)).with_code(status.code).silent()
    }
}

#[get("/organizations/<org_id>/invite-link")]
async fn get_invite_link(org_id: OrganizationId, headers: ManageUsersHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(link) = OrgInviteLink::find_by_org(&org_id, &conn).await else {
        return Err(not_found());
    };
    Ok(Json(link.to_json()?))
}

#[post("/organizations/<org_id>/invite-link", data = "<data>")]
async fn create_invite_link(
    org_id: OrganizationId,
    data: Json<CreateInviteLinkData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> ApiResult<status::Created<Json<Value>>> {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();
    let allowed_domains = OrgInviteLink::clean_domains(&data.allowed_domains)?;
    check_invite(&data.invite)?;

    let link = OrgInviteLink::new(org_id.clone(), allowed_domains, data.invite, data.supports_confirmation);
    if !link.insert(&conn).await? {
        err_code!("An invite link already exists for this organization.", Status::Conflict.code)
    }

    log_event(
        EventType::OrganizationInviteLinkCreated,
        &org_id,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(status::Created::new(format!("organizations/{org_id}/invite-link")).body(Json(link.to_json()?)))
}

#[put("/organizations/<org_id>/invite-link", data = "<data>")]
async fn update_invite_link(
    org_id: OrganizationId,
    data: Json<AllowedDomainsData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let allowed_domains = OrgInviteLink::clean_domains(&data.allowed_domains)?;

    let Some(mut link) = OrgInviteLink::find_by_org(&org_id, &conn).await else {
        return Err(not_found());
    };
    link.set_allowed_domains(allowed_domains);
    // Not found either if the link was refreshed meanwhile: updating it by its old id must not restore its old code
    if !link.update(&conn).await? {
        return Err(not_found());
    }

    log_event(
        EventType::OrganizationInviteLinkDomainsEdited,
        &org_id,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(link.to_json()?))
}

/// The clients change the invite along with this setting, but keep the secret of the link, so it stays the same
#[put("/organizations/<org_id>/invite-link/support-confirm", data = "<data>")]
async fn update_invite_link_support_confirm(
    org_id: OrganizationId,
    data: Json<InviteData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();
    check_invite(&data.invite)?;

    let Some(mut link) = OrgInviteLink::find_by_org(&org_id, &conn).await else {
        return Err(not_found());
    };
    link.invite = data.invite;
    link.supports_confirmation = data.supports_confirmation;
    link.revision_date = Utc::now().naive_utc();
    if !link.update(&conn).await? {
        return Err(not_found());
    }

    let event_type = if link.supports_confirmation {
        EventType::OrganizationInviteLinkConfirmEnabled
    } else {
        EventType::OrganizationInviteLinkConfirmDisabled
    };
    log_event(event_type, &org_id, &org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;

    Ok(Json(link.to_json()?))
}

/// Members who joined through the link stay members
#[delete("/organizations/<org_id>/invite-link")]
async fn delete_invite_link(
    org_id: OrganizationId,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> ApiResult<status::NoContent> {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !OrgInviteLink::delete_all_by_organization(&org_id, &conn).await? {
        return Err(not_found());
    }

    log_event(
        EventType::OrganizationInviteLinkDeleted,
        &org_id,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(status::NoContent)
}

/// Replaces the link with one with a new code and invite, so the old link stops working. The allowed domains stay.
#[post("/organizations/<org_id>/invite-link/refresh", data = "<data>")]
async fn refresh_invite_link(
    org_id: OrganizationId,
    data: Json<InviteData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();
    check_invite(&data.invite)?;

    let Some(old_link) = OrgInviteLink::find_by_org(&org_id, &conn).await else {
        return Err(not_found());
    };
    let link = old_link.refreshed(data.invite, data.supports_confirmation);
    if !link.replace(&old_link.uuid, &conn).await? {
        return Err(not_found());
    }

    log_event(
        EventType::OrganizationInviteLinkRefreshed,
        &org_id,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(link.to_json()?))
}

#[post("/organizations/invite-link/status", data = "<data>")]
async fn get_invite_link_status(data: Json<InviteLinkRef>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    let Some((link, org)) = data.find(&conn).await? else {
        return Err(not_found());
    };

    Ok(Json(json!({
        "organizationName": org.name,
        "linksEnabled": true,
        // Vaultwarden has no seat limit
        "seatsAvailable": true,
        "supportsConfirmation": link.supports_confirmation,
        // SSO isn't configured per organization, and its sign-ups don't add the membership upstream's clients expect
        // then. So users of an SSO organization sign in or register through the link like the users of any other one.
        "sso": null,
        "object": "inviteLinkStatus",
    })))
}

/// The policies the clients have to know before joining: the requirements of the master password and the enrollment in
/// account recovery
#[post("/organizations/invite-link/policies", data = "<data>")]
async fn get_invite_link_policies(data: Json<InviteLinkRef>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    let Some((_, org)) = data.find(&conn).await? else {
        return Err(not_found());
    };
    let policies: Vec<Value> = OrgPolicy::find_by_org(&org.uuid, &conn)
        .await
        .iter()
        .filter(|p| {
            p.enabled && (p.has_type(OrgPolicyType::MasterPassword) || p.has_type(OrgPolicyType::ResetPassword))
        })
        .map(OrgPolicy::to_json)
        .collect();

    Ok(Json(json!({
        "data": policies,
        "object": "list",
        "continuationToken": null
    })))
}

#[post("/organizations/invite-link/validate-email-domain", data = "<data>")]
async fn validate_invite_link_email_domain(data: Json<EmailDomainData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    if !is_valid_email(&data.email) {
        err!("The Email field is not a valid e-mail address.")
    }
    let Some((link, _)) = data.link.find(&conn).await? else {
        return Err(not_found());
    };

    Ok(Json(json!({
        "isAllowed": link.allows_email(&data.email)?,
    })))
}

/// Upstream's `ValidateEligibility`: the link and its organization, if the email address of the user may join
/// through it
async fn eligible_link(
    link_ref: &InviteLinkRef,
    user: &User,
    conn: &DbConn,
) -> ApiResult<(OrgInviteLink, Organization)> {
    let Some((link, org)) = link_ref.find(conn).await? else {
        return Err(JoinError::NotFound.into());
    };
    // In this order like upstream: the clients let the user verify the address after a rejection for that, which
    // would be pointless if its domain isn't allowed
    if !link.allows_email(&user.email)? {
        return Err(JoinError::EmailDomainNotAllowed(&org.name).into());
    }
    if user.verified_at.is_none() && CONFIG.invite_link_email_verification() {
        return Err(JoinError::EmailNotVerified.into());
    }
    Ok((link, org))
}

/// The existing membership of the user joining, or a new one. Like upstream's `InviteLinkRules`, a revoked member can't
/// get around the revocation and nobody joins twice, while a member who accepted can still confirm.
async fn joining_member(user: &User, org: &Organization, confirm: bool, conn: &DbConn) -> ApiResult<Membership> {
    match Membership::find_by_user_and_org(&user.uuid, &org.uuid, conn).await {
        Some(member) if member.status < MembershipStatus::Invited as i32 => {
            Err(JoinError::AccessRevoked(&org.name).into())
        }
        Some(member)
            if member.status == MembershipStatus::Confirmed as i32
                || (!confirm && member.status == MembershipStatus::Accepted as i32) =>
        {
            Err(JoinError::AlreadyMember(&org.name).into())
        }
        Some(member) => Ok(member),
        None => Ok(Membership::new(user.uuid.clone(), org.uuid.clone(), None)),
    }
}

/// Upstream's join requirements of the policies, in its order, for the membership the user would get. Returns whether
/// the user needs email 2FA for them, which `EMAIL_2FA_AUTO_FALLBACK` lets joining activate.
async fn check_policies(member: &Membership, user: &User, conn: &DbConn) -> ApiResult<bool> {
    let violations = OrgPolicy::policy_violations(member, "join", conn).await;
    if violations.contains(&PolicyViolation::SingleOrgOther) {
        return Err(JoinError::SingleOrganizationPolicy.into());
    }
    if violations.contains(&PolicyViolation::SingleOrgThis) {
        return Err(JoinError::MemberOfAnotherOrganization.into());
    }
    let missing_2fa = violations.contains(&PolicyViolation::TwoFactorMissing);
    if missing_2fa && !(CONFIG.email_2fa_auto_fallback() && user.verified_at.is_some()) {
        return Err(JoinError::TwoFactorRequired.into());
    }
    Ok(missing_2fa)
}

/// The membership a user joining through a link got, its organization, and whether it enrolled in account recovery
struct Joined {
    member: Membership,
    org: Organization,
    enrolled: bool,
}

/// Joins the organization through the link, as a confirmed member with the organization key `org_user_key` if given,
/// else as an accepted one. All in one transaction, which starts by locking the user: another join of theirs waits
/// for this one, so the checks see the membership it adds. On SQLite, this even keeps every other write out.
async fn join(
    link_ref: &InviteLinkRef,
    reset_password_key: Option<String>,
    org_user_key: Option<String>,
    user: &mut User,
    conn: &DbConn,
) -> ApiResult<Joined> {
    conn.transaction(async || {
        user.update_revision(conn).await?;

        let (link, org) = eligible_link(link_ref, user, conn).await?;
        let confirm = org_user_key.is_some();
        if confirm && !link.supports_confirmation {
            return Err(JoinError::ConfirmationNotSupported.into());
        }
        let mut member = joining_member(user, &org, confirm, conn).await?;
        member.status = if confirm {
            MembershipStatus::Confirmed
        } else {
            MembershipStatus::Accepted
        } as i32;
        let activate_email_2fa = check_policies(&member, user, conn).await?;

        // Like upstream, the recovery key is only required and stored when the organization enrolls members
        // automatically
        let enrolled = OrgPolicy::org_is_reset_password_auto_enroll(&org.uuid, conn).await;
        if enrolled {
            let Some(key) = reset_password_key.filter(|key| !key.trim().is_empty()) else {
                return Err(JoinError::ResetPasswordKeyRequired.into());
            };
            member.reset_password_key = Some(key);
            // As with an enrollment, the new key already wraps the current user key
            member.v2_upgrade_token = None;
        }
        if let Some(key) = org_user_key {
            member.akey = key;
        }

        if activate_email_2fa {
            email::activate_email_2fa(user, conn).await?;
        }
        member.save(conn).await?;
        Ok(Joined {
            member,
            org,
            enrolled,
        })
    })
    .await
}

async fn log_member_event(event_type: EventType, member: &Membership, headers: &Headers, conn: &DbConn) {
    log_event(
        event_type,
        &member.uuid,
        &member.org_uuid,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;
}

/// The invite, which lets the client open the link with its secret and, for a link which supports confirmation,
/// contains the organization key. So like upstream, this checks what joining checks, apart from the recovery key.
#[post("/organizations/users/invite-link/invite", data = "<data>")]
async fn get_invite(data: Json<InviteLinkRef>, headers: Headers, conn: DbConn) -> JsonResult {
    let user = &headers.user;
    let (link, org) = eligible_link(&data, user, &conn).await?;
    // The link leads to confirming if it supports that, else to accepting
    let confirm = link.supports_confirmation;
    let mut member = joining_member(user, &org, confirm, &conn).await?;
    member.status = if confirm {
        MembershipStatus::Confirmed
    } else {
        MembershipStatus::Accepted
    } as i32;
    check_policies(&member, user, &conn).await?;

    Ok(Json(json!({
        "invite": link.invite,
    })))
}

/// Joins as an accepted member, whom an admin still has to confirm
#[post("/organizations/users/invite-link/accept", data = "<data>")]
async fn accept_invite_link(data: Json<AcceptInviteLinkData>, mut headers: Headers, conn: DbConn) -> EmptyResult {
    let data = data.into_inner();
    check_reset_password_key(data.reset_password_key.as_deref())?;

    let Joined {
        member,
        org,
        enrolled,
    } = join(&data.link, data.reset_password_key, None, &mut headers.user, &conn).await?;

    log_member_event(EventType::OrganizationUserInviteLinkAccepted, &member, &headers, &conn).await;
    if enrolled {
        log_member_event(EventType::OrganizationUserResetPasswordEnroll, &member, &headers, &conn).await;
    }

    // Like upstream, the confirmed Owners and Admins get to know that they can confirm the user
    if CONFIG.mail_enabled() {
        let mut notified = HashSet::new();
        for admin in Membership::find_by_org(&org.uuid, &conn).await {
            if admin.has_status(MembershipStatus::Confirmed)
                && admin.atype >= MembershipType::Admin
                && let Some(admin_user) = User::find_by_uuid(&admin.user_uuid, &conn).await
                && notified.insert(admin_user.email.clone())
                && let Err(e) = mail::send_invite_accepted(&headers.user.email, &admin_user.email, &org.name).await
            {
                error!("Error sending invite accepted email: {e:#?}");
            }
        }
    }
    Ok(())
}

/// Joins as a confirmed member, with the organization key the client took from the invite
#[post("/organizations/users/invite-link/confirm", data = "<data>")]
async fn confirm_invite_link(
    data: Json<ConfirmInviteLinkData>,
    mut headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    // Upstream's `RequireFeature(InviteLinkAutoConfirm)` answers Not Found while the feature is disabled
    if !parse_experimental_client_feature_flags(
        &CONFIG.experimental_client_feature_flags(),
        &FeatureFlagFilter::ValidOnly,
    )
    .contains_key(INVITE_LINK_AUTO_CONFIRM_FEATURE)
    {
        err_code!("Not Found", Status::NotFound.code)
    }
    let data = data.into_inner();
    if data.org_user_key.trim().is_empty() {
        err!("The OrgUserKey field is required.")
    }
    check_reset_password_key(data.reset_password_key.as_deref())?;
    if data.default_user_collection_name.trim().is_empty() {
        err!("The DefaultUserCollectionName field is required.")
    }
    check_default_user_collection_name(Some(&data.default_user_collection_name))?;

    let Joined {
        member,
        enrolled,
        ..
    } = join(&data.link, data.reset_password_key, Some(data.org_user_key), &mut headers.user, &conn).await?;

    log_member_event(EventType::OrganizationUserInviteLinkConfirmed, &member, &headers, &conn).await;
    // Like upstream, a failure is only logged, as the member is confirmed already
    if let Err(e) =
        Collection::create_default_user_collection(&member, Some(&data.default_user_collection_name), &conn).await
    {
        error!("Error creating the My Items collection of a member who joined through an invite link: {e:#?}");
    }
    if enrolled {
        log_member_event(EventType::OrganizationUserResetPasswordEnroll, &member, &headers, &conn).await;
    }

    // The membership has the organization key now, which the other devices of the user have to sync
    nt.send_user_update(UpdateType::SyncOrgKeys, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;
    Ok(())
}

#[cfg(all(test, sqlite))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        api::notifications::{WS_USERS, WebSocketUsers},
        db::{
            models::{CustomPermission, Device, TwoFactor, TwoFactorType},
            test_db,
        },
    };

    /// The error of a call which has to fail
    trait ExpectError {
        fn error(self) -> Error;
    }

    impl<T> ExpectError for ApiResult<T> {
        fn error(self) -> Error {
            match self {
                Ok(_) => panic!("expected an error"),
                Err(e) => e,
            }
        }
    }

    fn ip() -> ClientIp {
        ClientIp {
            ip: "127.0.0.1".parse().unwrap(),
        }
    }

    #[test]
    fn join_errors_are_upstreams_validation_problems() {
        let body = |error: JoinError<'_>| serde_json::from_str::<Value>(&Error::from(error).to_string()).unwrap();
        assert_eq!(
            body(JoinError::NotFound),
            json!({
                "type": "not_found",
                "title": "The requested resource was not found.",
                "status": 404,
                "errors": {"code": [{"type": "invite_link_not_found", "detail": "Invite link not found."}]},
            })
        );
        assert_eq!(
            body(JoinError::EmailNotVerified),
            json!({
                "type": "validation_error",
                "title": "One or more validation errors occurred.",
                "status": 400,
                "errors": {"organizationId": [{
                    "type": "email_not_verified",
                    "detail": "You must verify your email address before joining an organization.",
                }]},
            })
        );
        assert_eq!(
            body(JoinError::AlreadyMember("Org"))["errors"]["code"][0],
            json!({"type": "already_organization_member", "detail": "You're already a member of Org."})
        );
        assert_eq!(
            body(JoinError::ResetPasswordKeyRequired)["errors"]["resetPasswordKey"][0]["type"],
            "reset_password_key_required"
        );
    }

    async fn headers(user: &User, conn: &DbConn) -> Headers {
        Headers {
            host: "http://localhost".into(),
            device: Device::new("test".to_owned().into(), user.uuid.clone(), "test".into(), 1),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            ip: ip(),
        }
    }

    async fn manage_users_headers(member: &Membership, conn: &DbConn) -> ManageUsersHeaders {
        ManageUsersHeaders {
            host: "http://localhost".into(),
            device: Device::new("test".to_owned().into(), member.user_uuid.clone(), "test".into(), 1),
            user: User::find_by_uuid(&member.user_uuid, conn).await.unwrap(),
            membership: Membership::find_by_uuid(&member.uuid, conn).await.unwrap(),
            membership_type: MembershipType::Custom,
            org_id: member.org_uuid.clone(),
            ip: ip(),
        }
    }

    /// A user with an existing account and an address of `domain`
    async fn user(domain: &str, verified: bool, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{}@{domain}", crate::util::get_uuid()), None);
        user.password_hash = b"existing-account".to_vec();
        if verified {
            user.verified_at = Some(Utc::now().naive_utc());
        }
        user.save(conn).await.unwrap();
        user
    }

    /// An organization with a link for `example.com`, which a Custom member managing its users created
    async fn organization_with_link(
        db: &test_db::TestDb,
        supports_confirmation: bool,
        conn: &DbConn,
    ) -> (Organization, Membership, Value) {
        let (org, _, admin) = test_db::custom_member(conn, CustomPermission::ManageUsers).await;
        let data = CreateInviteLinkData {
            allowed_domains: vec!["Example.com".into()],
            invite: "invite".into(),
            supports_confirmation,
        };
        let headers = manage_users_headers(&admin, conn).await;
        let created = create_invite_link(org.uuid.clone(), Json(data), headers, db.conn()).await;
        let link = OrgInviteLink::find_by_org(&org.uuid, conn).await.unwrap().to_json().unwrap();
        assert!(created.is_ok());
        (org, admin, link)
    }

    fn link_ref(org_id: &OrganizationId, link: &Value) -> InviteLinkRef {
        InviteLinkRef {
            organization_id: org_id.clone(),
            code: link["code"].as_str().unwrap().to_owned(),
        }
    }

    /// The status and code of a coded validation problem
    fn problem(error: &Error) -> (u64, String) {
        let problem: Value = serde_json::from_str(&error.to_string()).unwrap();
        let errors = problem["errors"].as_object().unwrap();
        let code = errors.values().next().unwrap()[0]["type"].as_str().unwrap().to_owned();
        (problem["status"].as_u64().unwrap(), code)
    }

    async fn accept(link: &InviteLinkRef, user: &User, conn: &DbConn) -> ApiResult<Membership> {
        let mut user = User::find_by_uuid(&user.uuid, conn).await.unwrap();
        join(link, None, None, &mut user, conn).await.map(|joined| joined.member)
    }

    #[test]
    fn only_members_managing_users_of_the_organization_manage_its_link() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, admin, link) = organization_with_link(db, false, &conn).await;
            assert_eq!(link["allowedDomains"], json!(["example.com"]));
            assert_eq!(link["object"], "organizationInviteLink");
            assert_ne!(link["code"], link["id"]);

            // The headers of another organization are rejected, so are a second link and invalid domains
            let foreign = test_db::organization(&conn).await;
            let headers = manage_users_headers(&admin, &conn).await;
            assert!(get_invite_link(foreign.uuid.clone(), headers, db.conn()).await.is_err());
            let headers = manage_users_headers(&admin, &conn).await;
            assert!(delete_invite_link(foreign.uuid.clone(), headers, db.conn()).await.is_err());
            let data = CreateInviteLinkData {
                allowed_domains: vec!["example.org".into()],
                invite: "invite".into(),
                supports_confirmation: false,
            };
            let headers = manage_users_headers(&admin, &conn).await;
            let err = create_invite_link(org.uuid.clone(), Json(data), headers, db.conn()).await.error();
            assert_eq!(err.message(), "An invite link already exists for this organization.");
            let data = AllowedDomainsData {
                allowed_domains: vec![" example.org".into()],
            };
            let headers = manage_users_headers(&admin, &conn).await;
            assert!(update_invite_link(org.uuid.clone(), Json(data), headers, db.conn()).await.is_err());

            let data = AllowedDomainsData {
                allowed_domains: vec!["example.org".into()],
            };
            let headers = manage_users_headers(&admin, &conn).await;
            let updated = update_invite_link(org.uuid.clone(), Json(data), headers, db.conn()).await.unwrap();
            assert_eq!(updated["allowedDomains"], json!(["example.org"]));
            assert_eq!(updated["code"], link["code"]);

            let data = InviteData {
                invite: "confirming invite".into(),
                supports_confirmation: true,
            };
            let headers = manage_users_headers(&admin, &conn).await;
            let updated =
                update_invite_link_support_confirm(org.uuid.clone(), Json(data), headers, db.conn()).await.unwrap();
            assert_eq!(
                (updated["supportsConfirmation"].as_bool(), updated["code"].clone()),
                (Some(true), link["code"].clone())
            );

            // A refreshed link has a new id and code, and the old code stops working
            let data = InviteData {
                invite: "refreshed invite".into(),
                supports_confirmation: false,
            };
            let headers = manage_users_headers(&admin, &conn).await;
            let refreshed = refresh_invite_link(org.uuid.clone(), Json(data), headers, db.conn()).await.unwrap();
            assert_ne!(refreshed["code"], link["code"]);
            assert_ne!(refreshed["id"], link["id"]);
            assert_eq!(refreshed["allowedDomains"], json!(["example.org"]));
            assert!(link_ref(&org.uuid, &link).find(&conn).await.unwrap().is_none());
            assert!(link_ref(&org.uuid, &refreshed).find(&conn).await.unwrap().is_some());

            let headers = manage_users_headers(&admin, &conn).await;
            assert!(delete_invite_link(org.uuid.clone(), headers, db.conn()).await.is_ok());
            assert!(link_ref(&org.uuid, &refreshed).find(&conn).await.unwrap().is_none());
            let headers = manage_users_headers(&admin, &conn).await;
            let err = delete_invite_link(org.uuid.clone(), headers, db.conn()).await.error();
            assert_eq!(err.message(), NOT_FOUND);
            let headers = manage_users_headers(&admin, &conn).await;
            let err = get_invite_link(org.uuid.clone(), headers, db.conn()).await.error();
            assert_eq!(err.message(), NOT_FOUND);
        });
    }

    #[test]
    fn joining_needs_the_code_and_a_verified_address_of_an_allowed_domain() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, link) = organization_with_link(db, false, &conn).await;
            let other = test_db::organization(&conn).await;
            let verified = user("example.com", true, &conn).await;

            // A wrong code, or the code of the link of another organization, is not found
            let mut wrong = link_ref(&org.uuid, &link);
            wrong.code = uuid::Uuid::new_v4().to_string();
            assert_eq!(problem(&accept(&wrong, &verified, &conn).await.error()), (404, "invite_link_not_found".into()));
            let elsewhere = link_ref(&other.uuid, &link);
            assert_eq!(
                problem(&accept(&elsewhere, &verified, &conn).await.error()),
                (404, "invite_link_not_found".into())
            );
            wrong.code = "not a uuid".into();
            assert!(accept(&wrong, &verified, &conn).await.is_err());

            // The domain comes first, like upstream, then the verification
            let link = link_ref(&org.uuid, &link);
            for (domain, verified, code) in [
                ("example.org", true, "email_domain_not_allowed"),
                ("example.org", false, "email_domain_not_allowed"),
                ("sub.example.com", true, "email_domain_not_allowed"),
                ("example.com", false, "email_not_verified"),
            ] {
                let user = user(domain, verified, &conn).await;
                let headers = headers(&user, &conn).await;
                let err = get_invite(Json(link_ref(&org.uuid, &json!({"code": link.code}))), headers, db.conn())
                    .await
                    .error();
                assert_eq!(problem(&err), (400, code.into()));
                assert_eq!(problem(&accept(&link, &user, &conn).await.error()), (400, code.into()));
                assert!(Membership::find_by_user_and_org(&user.uuid, &org.uuid, &conn).await.is_none());
            }

            let headers = headers(&verified, &conn).await;
            let invite =
                get_invite(Json(link_ref(&org.uuid, &json!({"code": link.code}))), headers, db.conn()).await.unwrap();
            assert_eq!(invite["invite"], "invite");
            let member = accept(&link, &verified, &conn).await.unwrap();
            assert_eq!((member.status, member.atype, member.akey.as_str()), (1, MembershipType::User as i32, ""));
            assert!(Membership::find_by_user_and_org(&verified.uuid, &org.uuid, &conn).await.is_some());
        });
    }

    #[test]
    fn joining_keeps_revocations_and_never_joins_twice() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, link) = organization_with_link(db, true, &conn).await;
            let link = link_ref(&org.uuid, &link);
            let org_user_key = || Some(String::from("org-user-key"));

            let user = user("example.com", true, &conn).await;
            let mut member = accept(&link, &user, &conn).await.unwrap();
            assert_eq!(
                problem(&accept(&link, &user, &conn).await.error()),
                (400, "already_organization_member".into())
            );
            // A member who accepted can still confirm, but not twice
            let mut joining = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
            let confirmed = join(&link, None, org_user_key(), &mut joining, &conn).await.unwrap().member;
            assert_eq!(
                (confirmed.uuid.clone(), confirmed.status, confirmed.akey.as_str()),
                (member.uuid.clone(), 2, "org-user-key")
            );
            let err = join(&link, None, org_user_key(), &mut joining, &conn).await.error();
            assert_eq!(problem(&err), (400, "already_organization_member".into()));

            member = Membership::find_by_uuid(&member.uuid, &conn).await.unwrap();
            member.revoke();
            member.save(&conn).await.unwrap();
            for key in [None, org_user_key()] {
                let err = join(&link, None, key, &mut joining, &conn).await.error();
                assert_eq!(problem(&err), (400, "organization_access_revoked".into()));
            }
            let headers = headers(&user, &conn).await;
            let err = get_invite(
                Json(InviteLinkRef {
                    organization_id: link.organization_id.clone(),
                    code: link.code.clone(),
                }),
                headers,
                db.conn(),
            )
            .await
            .error();
            assert_eq!(problem(&err), (400, "organization_access_revoked".into()));
            assert!(Membership::find_by_uuid(&member.uuid, &conn).await.unwrap().status < 0);

            // An invitation keeps its role, an Admin's being exempt from the policies like upstream
            let (invited, mut invitation) = test_db::member(&conn, &org.uuid, MembershipType::Admin, &[]).await;
            invitation.status = MembershipStatus::Invited as i32;
            invitation.save(&conn).await.unwrap();
            let mut invited = User::find_by_uuid(&invited.uuid, &conn).await.unwrap();
            invited.email = format!("{}@example.com", crate::util::get_uuid());
            invited.verified_at = Some(Utc::now().naive_utc());
            invited.save(&conn).await.unwrap();
            let mut policy =
                OrgPolicy::new(org.uuid.clone(), OrgPolicyType::TwoFactorAuthentication, true, "{}".into());
            policy.save(&conn).await.unwrap();
            let accepted = accept(&link, &invited, &conn).await.unwrap();
            assert_eq!(
                (accepted.uuid, accepted.status, accepted.atype),
                (invitation.uuid, 1, MembershipType::Admin as i32)
            );
        });
    }

    #[test]
    fn confirming_needs_a_link_supporting_it_and_the_enabled_feature() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, admin, link) = organization_with_link(db, false, &conn).await;
            let link = link_ref(&org.uuid, &link);
            let mut user = user("example.com", true, &conn).await;
            let err = join(&link, None, Some("org-user-key".into()), &mut user, &conn).await.error();
            assert_eq!(problem(&err), (400, "invite_link_confirmation_not_supported".into()));
            assert!(Membership::find_by_user_and_org(&user.uuid, &org.uuid, &conn).await.is_none());

            // Like upstream's RequireFeature, Not Found while the feature flag is disabled
            let data = ConfirmInviteLinkData {
                link: InviteLinkRef {
                    organization_id: org.uuid.clone(),
                    code: link.code.clone(),
                },
                org_user_key: "org-user-key".into(),
                reset_password_key: None,
                default_user_collection_name:
                    "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            };
            let rocket = rocket::build().manage(Arc::clone(&WS_USERS));
            let notify = rocket.state::<Arc<WebSocketUsers>>().unwrap();
            let headers = headers(&user, &conn).await;
            let err = confirm_invite_link(Json(data), headers, db.conn(), notify.into()).await.error();
            assert_eq!(err.message(), "Not Found");
            assert!(Membership::find_by_user_and_org(&user.uuid, &org.uuid, &conn).await.is_none());

            let data = InviteData {
                invite: "confirming invite".into(),
                supports_confirmation: true,
            };
            let headers = manage_users_headers(&admin, &conn).await;
            update_invite_link_support_confirm(org.uuid.clone(), Json(data), headers, db.conn()).await.unwrap();
            let member = join(&link, None, Some("org-user-key".into()), &mut user, &conn).await.unwrap().member;
            assert_eq!(
                (member.status, member.atype, member.akey.as_str()),
                (2, MembershipType::User as i32, "org-user-key")
            );
        });
    }

    #[test]
    fn joining_meets_the_policies_of_both_organizations() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, link) = organization_with_link(db, false, &conn).await;
            let link = link_ref(&org.uuid, &link);
            let other = test_db::organization(&conn).await;
            let member_elsewhere = async |conn: &DbConn| {
                let user = user("example.com", true, conn).await;
                let mut membership = Membership::new(user.uuid.clone(), other.uuid.clone(), None);
                membership.status = MembershipStatus::Confirmed as i32;
                membership.save(conn).await.unwrap();
                user
            };

            // Two-step login, which this one requires
            let mut policy =
                OrgPolicy::new(org.uuid.clone(), OrgPolicyType::TwoFactorAuthentication, true, "{}".into());
            policy.save(&conn).await.unwrap();
            let user = user("example.com", true, &conn).await;
            assert_eq!(
                problem(&accept(&link, &user, &conn).await.error()),
                (400, "two_factor_required_for_membership".into())
            );
            TwoFactor::new(user.uuid.clone(), TwoFactorType::Authenticator, "{}".into()).save(&conn).await.unwrap();
            accept(&link, &user, &conn).await.unwrap();
            policy.enabled = false;
            policy.save(&conn).await.unwrap();

            // Being a member of another organization, which this one doesn't allow
            let mut single_org = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::SingleOrg, true, "{}".into());
            single_org.save(&conn).await.unwrap();
            let user = member_elsewhere(&conn).await;
            assert_eq!(
                problem(&accept(&link, &user, &conn).await.error()),
                (400, "member_of_another_organization".into())
            );
            single_org.enabled = false;
            single_org.save(&conn).await.unwrap();

            // Joining another organization, while one of the user doesn't allow that
            OrgPolicy::new(other.uuid.clone(), OrgPolicyType::SingleOrg, true, "{}".into()).save(&conn).await.unwrap();
            let user = member_elsewhere(&conn).await;
            assert_eq!(problem(&accept(&link, &user, &conn).await.error()), (400, "single_organization_policy".into()));
            assert!(Membership::find_by_user_and_org(&user.uuid, &org.uuid, &conn).await.is_none());
        });
    }

    #[test]
    fn concurrent_joins_add_a_single_membership() {
        test_db::run(async |db| {
            let (org, link, user) = {
                let conn = db.conn();
                let (org, _, link) = organization_with_link(db, true, &conn).await;
                (org, link, user("example.com", true, &conn).await)
            };
            // Accepting and confirming at the same time, each on its own connection and thread. The users are loaded
            // beforehand: unlike SQLite in WAL mode, the shared in-memory test database fails a read during a write.
            let mut prepared = Vec::new();
            for org_user_key in [None, Some(String::from("org-user-key"))] {
                let conn = db.conn();
                let user = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
                prepared.push((org_user_key, link_ref(&org.uuid, &link), user, conn));
            }
            let joins = prepared.into_iter().map(|(org_user_key, link, mut user, conn)| {
                tokio::spawn(async move {
                    join(&link, None, org_user_key, &mut user, &conn).await.map(|joined| joined.member.status)
                })
            });
            let mut statuses = Vec::new();
            for joined in joins {
                statuses.extend(joined.await.unwrap());
            }

            // Whichever joined first, the other one saw its membership: there's never a second one, and accepting
            // never undoes a confirmation
            let conn = db.conn();
            let memberships: Vec<_> = Membership::find_by_org(&org.uuid, &conn)
                .await
                .into_iter()
                .filter(|m| m.user_uuid == user.uuid)
                .map(|m| m.status)
                .collect();
            assert_eq!(memberships, vec![*statuses.iter().max().unwrap()]);
        });
    }

    #[test]
    fn anonymous_endpoints_only_answer_for_the_code() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, link) = organization_with_link(db, false, &conn).await;
            let reference = || InviteLinkRef {
                organization_id: org.uuid.clone(),
                code: link["code"].as_str().unwrap().into(),
            };
            let status = get_invite_link_status(Json(reference()), ip(), db.conn()).await.unwrap();
            assert_eq!(
                status.into_inner(),
                json!({
                    "organizationName": org.name,
                    "linksEnabled": true,
                    "seatsAvailable": true,
                    "supportsConfirmation": false,
                    "sso": null,
                    "object": "inviteLinkStatus",
                })
            );
            let mut wrong = reference();
            wrong.code = uuid::Uuid::new_v4().to_string();
            assert_eq!(get_invite_link_status(Json(wrong), ip(), db.conn()).await.error().message(), NOT_FOUND);

            OrgPolicy::new(org.uuid.clone(), OrgPolicyType::MasterPassword, true, "{}".into())
                .save(&conn)
                .await
                .unwrap();
            OrgPolicy::new(org.uuid.clone(), OrgPolicyType::SingleOrg, true, "{}".into()).save(&conn).await.unwrap();
            let policies = get_invite_link_policies(Json(reference()), ip(), db.conn()).await.unwrap().into_inner();
            let types: Vec<_> = policies["data"].as_array().unwrap().iter().map(|p| p["type"].clone()).collect();
            assert_eq!(types, vec![json!(OrgPolicyType::MasterPassword as i32)]);

            for (email, allowed) in
                [("user@example.com", true), ("user@EXAMPLE.com", true), ("user@example.org", false)]
            {
                let data = EmailDomainData {
                    link: reference(),
                    email: email.into(),
                };
                let result = validate_invite_link_email_domain(Json(data), ip(), db.conn()).await.unwrap();
                assert_eq!(result.into_inner(), json!({ "isAllowed": allowed }));
            }
            let data = EmailDomainData {
                link: reference(),
                email: "not an address".into(),
            };
            assert!(validate_invite_link_email_domain(Json(data), ip(), db.conn()).await.is_err());
        });
    }

    #[test]
    fn a_link_authorizes_signups_with_its_domains() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, link) = organization_with_link(db, false, &conn).await;
            let invite = |code: &str, sealed: Option<&str>| -> OpenOrgInvite {
                serde_json::from_value(json!({
                    "organizationId": org.uuid,
                    "code": code,
                    "sealedOpenOrgInviteData": sealed,
                }))
                .unwrap()
            };
            let code = link["code"].as_str().unwrap();
            assert!(invite(code, None).authorizes_signup("new@example.com", &conn).await.unwrap());
            for (code, email) in [(code, "new@example.org"), (&uuid::Uuid::new_v4().to_string(), "new@example.com")] {
                let err = invite(code, None).authorizes_signup(email, &conn).await.error();
                assert_eq!(err.message(), "Invalid or expired organization invite link.");
            }
            assert!(invite(code, None).sealed_data().is_err());
            assert!(invite(code, Some(" ")).sealed_data().is_err());
            assert!(invite(code, Some(&"a".repeat(4097))).sealed_data().is_err());
            assert_eq!(invite(code, Some("sealed")).sealed_data().unwrap(), "sealed");
        });
    }
}
