//! `UserDecryptionOptions` (login) and `userDecryption` (sync) payloads for Bitwarden-compatible clients.
//!
//! References: Bitwarden `UserDecryptionOptionsBuilder`, `TrustedDeviceUserDecryptionOption`, and
//! `libs/common/.../user-decryption-options.response.ts` in bitwarden/clients.

use serde_json::{Value, json};

use crate::CONFIG;
use crate::api::core::webauthn_login;
use crate::db::DbConn;
use crate::db::models::{Device, Membership, MembershipStatus, OrgPolicy, SsoUser, User};

pub async fn build_sync_user_decryption(user: &User, device: &Device, conn: &DbConn) -> Value {
    let with_trusted =
        CONFIG.sso_enabled() && (CONFIG.sso_only() || SsoUser::find_by_user(&user.uuid, conn).await.is_some());
    build_token_user_decryption_options(user, device, with_trusted, conn).await
}

// Bitwarden only builds trusted-device options when SSO Identity context exists (authorization_code grant).
// Do not return the Trusted information for a new account that needs a master password (otherwise onboarding does not
// allow setting one)
pub async fn build_token_user_decryption_options(
    user: &User,
    device: &Device,
    with_trusted: bool,
    conn: &DbConn,
) -> Value {
    let has_master_password = !user.password_hash.is_empty();
    let master_password_unlock = if has_master_password {
        json!({
            "kdf": {
                "kdfType": user.client_kdf_type,
                "iterations": user.client_kdf_iter,
                "memory": user.client_kdf_memory,
                "parallelism": user.client_kdf_parallelism
            },
            "masterKeyEncryptedUserKey": user.akey,
            "masterKeyWrappedUserKey": user.akey,
            "salt": user.master_password_salt(),
            "containedKeyId": user.key_id,
        })
    } else {
        Value::Null
    };

    let mut out = json!({
        "hasMasterPassword": has_master_password,
        "masterPasswordUnlock": master_password_unlock,
        "object": "userDecryptionOptions",
    });
    // Upstream omits these when unset rather than sending null
    if let Some(key_id) = &user.key_id {
        out["userKeyId"] = json!(key_id);
    }
    if let Some(v2_upgrade_token) = user.v2_upgrade_token_json() {
        out["v2UpgradeToken"] = v2_upgrade_token;
    }
    if let Some(prf_options) = webauthn_login::sync_prf_options(&user.uuid, conn).await {
        out["webAuthnPrfOptions"] = prf_options;
    }

    let is_tde_active = CONFIG.sso_trusted_device_encryption();
    // Once they are turned off, an account without a master password still needs a trusted device to set one
    let is_tde_offboarding = !is_tde_active && !has_master_password && device.is_trusted();

    if with_trusted && (is_tde_offboarding || is_tde_active && !needs_master_password(user, conn).await) {
        // Like upstream, being enrolled is enough without a master password, even while nobody can approve, as for a
        // revoked member: when this is false, the clients take such an account for a new one, and don't offer its other
        // devices either.
        let has_admin_approval = if has_master_password {
            !Membership::find_for_device_approval(&user.uuid, conn).await.is_empty()
        } else {
            Membership::find_by_user(&user.uuid, conn).await.iter().any(|m| m.reset_password_key.is_some())
        };
        let mut trusted = json!({
            "hasAdminApproval": has_admin_approval,
            "hasLoginApprovingDevice": has_login_approving_device(user, device, conn).await,
            "hasManageResetPasswordPermission": Membership::user_manages_account_recovery(&user.uuid, conn).await,
            "isTdeOffboarding": is_tde_offboarding,
        });

        if let Some(key) = device.encrypted_user_key.as_ref() {
            trusted["encryptedUserKey"] = json!(key);
            trusted["EncryptedUserKey"] = json!(key);
        }

        if let Some(key) = device.encrypted_private_key.as_ref() {
            trusted["encryptedPrivateKey"] = json!(key);
            trusted["EncryptedPrivateKey"] = json!(key);
        }

        out["trustedDeviceOption"] = trusted.clone();
        out["TrustedDeviceOption"] = trusted;
    }

    out
}

/// Whether a user who has yet to set up the account needs a master password for it. The clients do without in several
/// requests, of which none may fail, as nothing could unlock the account then. So it has to be certain beforehand that
/// the user can join the organization, whose account recovery protects the account.
async fn needs_master_password(user: &User, conn: &DbConn) -> bool {
    if !user.is_invited() {
        return false;
    }
    let Some(mut member) = Membership::find_in_trusted_device_organization(&user.uuid, conn).await else {
        return true;
    };
    member.status = MembershipStatus::Accepted as i32;
    OrgPolicy::check_user_allowed(&member, "join", conn).await.is_err()
}

async fn has_login_approving_device(user: &User, device: &Device, conn: &DbConn) -> bool {
    Device::find_by_user(&user.uuid, conn).await.iter().any(|d| d.uuid != device.uuid && d.can_approve_trusted_login())
}

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::db::{
        models::{OrgPolicyType, Organization},
        test_db,
    };

    #[test]
    fn only_the_named_organization_does_without_a_master_password() {
        const NAMED: &str = "11111111-2222-3333-4444-555555555555";
        let config = [
            ("SSO_ENABLED", "true"),
            ("SSO_AUTHORITY", "https://sso.example.com"),
            ("SSO_CLIENT_ID", "vaultwarden"),
            ("SSO_CLIENT_SECRET", "secret"),
            ("SSO_TRUSTED_DEVICE_ENCRYPTION", "true"),
            ("SSO_TRUSTED_DEVICE_ORGANIZATION", NAMED),
            ("SMTP_HOST", "localhost"),
            ("SMTP_FROM", "vaultwarden@example.com"),
        ];
        test_db::run_with_config(&config, async |db| {
            let conn = db.conn();
            let mut user = User::new("user@example.com", None);
            user.save(&conn).await.unwrap();
            let device = Device::new(String::from("device").into(), user.uuid.clone(), String::from("Device"), 9);

            // Any user can create an organization that enrolls whom it invites. It must not get their user key.
            for (id, offered) in [("99999999-2222-3333-4444-555555555555", false), (NAMED, true)] {
                let public_key = Some(String::from("public"));
                let mut org = Organization::new(String::from("Org"), "billing@example.com", None, public_key);
                org.uuid = String::from(id).into();
                org.save(&conn).await.unwrap();
                let enroll = String::from(r#"{"autoEnrollEnabled":true}"#);
                let mut policy = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::ResetPassword, true, enroll);
                policy.save(&conn).await.unwrap();
                let mut member = Membership::new(user.uuid.clone(), org.uuid, None);
                member.status = MembershipStatus::Invited as i32;
                member.save(&conn).await.unwrap();

                let options = build_token_user_decryption_options(&user, &device, true, &conn).await;
                assert_eq!(options.get("trustedDeviceOption").is_some(), offered);
            }
        });
    }
}
