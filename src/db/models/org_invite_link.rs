use chrono::{NaiveDateTime, Utc};
use diesel::{
    prelude::*,
    result::{DatabaseErrorKind, Error as DieselError},
};
use serde_json::Value;

use crate::{
    api::ApiResult,
    crypto,
    db::{DbConn, schema::org_invite_links},
    error::MapResult,
    util::format_date,
};

use super::OrganizationId;

/// A reusable link that lets the users with an email address of one of its domains join an organization.
/// An organization has one at most.
// https://github.com/bitwarden/server/blob/815b2c6ef7aedf88cfd47a6da5363ef85fdb061a/src/Core/AdminConsole/Entities/OrganizationInviteLink.cs
#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = org_invite_links)]
#[diesel(primary_key(uuid))]
pub struct OrgInviteLink {
    pub uuid: OrgInviteLinkId,
    pub org_uuid: OrganizationId,
    /// The secret part of the link, a random UUID like upstream. Only compare it with `code_matches`.
    code: String,
    /// JSON list of the email domains whose addresses may use the link
    allowed_domains: String,
    /// Opaque data of the clients, which the server only stores
    pub invite: String,
    pub supports_confirmation: bool,
    pub creation_date: NaiveDateTime,
    pub revision_date: NaiveDateTime,
}

/// Local methods
impl OrgInviteLink {
    /// Upstream has no limit, but the domains have to fit into a MySQL/MariaDB TEXT column. Even if every domain has
    /// the maximum length of 253 ASCII characters, `255 * (253 + 3) + 2 == 65_282` bytes of JSON are below 65_535.
    const MAX_ALLOWED_DOMAINS: usize = 255;

    /// A link with a new id and code, for the domains returned by `clean_domains`
    pub fn new(org_uuid: OrganizationId, allowed_domains: String, invite: String, supports_confirmation: bool) -> Self {
        let now = Utc::now().naive_utc();
        Self {
            uuid: OrgInviteLinkId(crate::util::get_uuid()),
            org_uuid,
            code: crate::util::get_uuid(),
            allowed_domains,
            invite,
            supports_confirmation,
            creation_date: now,
            revision_date: now,
        }
    }

    /// A link with a new id and code and the same allowed domains, to `replace` this one with
    pub fn refreshed(&self, invite: String, supports_confirmation: bool) -> Self {
        Self::new(self.org_uuid.clone(), self.allowed_domains.clone(), invite, supports_confirmation)
    }

    /// Checks the domains an admin entered like upstream's request validation, and returns them as the JSON list to
    /// store, in lowercase. An entry with surrounding whitespace is invalid, like an empty one.
    pub fn clean_domains(domains: &[String]) -> ApiResult<String> {
        if domains.is_empty() {
            err!("The field AllowedDomains must be a string or array type with a minimum length of '1'.")
        }
        if domains.len() > Self::MAX_ALLOWED_DOMAINS {
            err!(format!("The field AllowedDomains must have at most {} items.", Self::MAX_ALLOWED_DOMAINS))
        }
        let invalid: Vec<String> =
            domains.iter().filter(|d| !is_valid_domain_name(d)).map(|d| format!("'{d}'")).collect();
        if !invalid.is_empty() {
            err!(format!("The following items are not valid: {}", invalid.join(", ")))
        }

        let domains: Vec<String> = domains.iter().map(|d| d.to_ascii_lowercase()).collect();
        Ok(json!(domains).to_string())
    }

    pub fn set_allowed_domains(&mut self, allowed_domains: String) {
        self.allowed_domains = allowed_domains;
        self.revision_date = Utc::now().naive_utc();
    }

    pub fn allowed_domains(&self) -> ApiResult<Vec<String>> {
        serde_json::from_str(&self.allowed_domains).map_res("Invalid allowed domains stored for an invite link")
    }

    /// Constant time comparison with the code of a request
    pub fn code_matches(&self, code: &uuid::Uuid) -> bool {
        crypto::ct_eq(&self.code, code.to_string())
    }

    /// Whether the domain of the email address is one of the allowed domains, which doesn't include their subdomains.
    /// Like upstream, this only protects anything if the address is verified.
    pub fn allows_email(&self, email: &str) -> ApiResult<bool> {
        let Some(domain) = email_domain(email) else {
            return Ok(false);
        };
        Ok(self.allowed_domains()?.contains(&domain))
    }

    // https://github.com/bitwarden/server/blob/815b2c6ef7aedf88cfd47a6da5363ef85fdb061a/src/Api/AdminConsole/Models/Response/Organizations/OrganizationInviteLinkResponseModel.cs
    pub fn to_json(&self) -> ApiResult<Value> {
        Ok(json!({
            "id": self.uuid,
            "code": self.code,
            "organizationId": self.org_uuid,
            "allowedDomains": self.allowed_domains()?,
            "invite": self.invite,
            "supportsConfirmation": self.supports_confirmation,
            "creationDate": format_date(&self.creation_date),
            "object": "organizationInviteLink",
        }))
    }
}

/// Upstream's `DomainNameValidatorAttribute`: labels of ASCII letters, digits and hyphens which neither start nor end
/// with a hyphen, at least one dot, a top-level label of at least two letters and no `www.` prefix in any case. So an
/// internationalized domain is only valid in its `xn--` form.
fn is_valid_domain_name(domain: &str) -> bool {
    domain.len() <= 253
        && !domain.get(..4).is_some_and(|prefix| prefix.eq_ignore_ascii_case("www."))
        && domain.rsplit_once('.').is_some_and(|(labels, tld)| {
            tld.len() >= 2
                && tld.bytes().all(|b| b.is_ascii_alphabetic())
                && labels.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                })
        })
}

/// The domain of an email address in lowercase, like upstream's `EmailValidation.GetDomain`. Only a plain address
/// has one, not one with a display name. As allowed domains are plain DNS names, a domain with other characters the
/// parser accepts, like `example.com#x`, never matches one.
fn email_domain(email: &str) -> Option<String> {
    let options = email_address::Options::default().without_display_text();
    let email = email_address::EmailAddress::parse_with_options(email, options).ok()?;
    Some(email.domain().to_ascii_lowercase())
}

/// Database methods
impl OrgInviteLink {
    pub async fn find_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            org_invite_links::table.filter(org_invite_links::org_uuid.eq(org_uuid)).first::<Self>(conn).ok()
        })
        .await
    }

    /// Adds the link, returns `false` if its organization already has one: the unique index on `org_uuid` keeps
    /// concurrent requests from adding a second one
    pub async fn insert(&self, conn: &DbConn) -> ApiResult<bool> {
        let inserted =
            conn.run(move |conn| diesel::insert_into(org_invite_links::table).values(self).execute(conn)).await;
        match inserted {
            Ok(_) => Ok(true),
            Err(DieselError::DatabaseError(DatabaseErrorKind::UniqueViolation, _)) => Ok(false),
            Err(e) => Err(e).map_res("Error saving invite link"),
        }
    }

    /// Stores the changes of the link, returns `false` if it was refreshed or deleted meanwhile
    pub async fn update(&self, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            diesel::update(org_invite_links::table.filter(org_invite_links::uuid.eq(&self.uuid)))
                .set(self)
                .execute(conn)
                .map(|rows| rows == 1)
                .map_res("Error saving invite link")
        })
        .await
    }

    /// Replaces the link with `uuid` by this one in a single statement, which invalidates its code. Returns `false` if
    /// that link was refreshed or deleted meanwhile.
    pub async fn replace(&self, uuid: &OrgInviteLinkId, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            diesel::update(org_invite_links::table.filter(org_invite_links::uuid.eq(uuid)))
                .set((org_invite_links::uuid.eq(&self.uuid), self))
                .execute(conn)
                .map(|rows| rows == 1)
                .map_res("Error saving invite link")
        })
        .await
    }

    /// Deletes the link of the organization, returns whether it had one
    pub async fn delete_all_by_organization(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            diesel::delete(org_invite_links::table.filter(org_invite_links::org_uuid.eq(org_uuid)))
                .execute(conn)
                .map(|rows| rows > 0)
                .map_res("Error deleting invite link")
        })
        .await
    }
}

#[derive(Clone, Debug, DieselNewType, Hash, PartialEq, Eq, Serialize)]
pub struct OrgInviteLinkId(String);

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_domains(domains: &[&str]) -> ApiResult<String> {
        OrgInviteLink::clean_domains(&domains.iter().map(ToString::to_string).collect::<Vec<_>>())
    }

    fn link(domains: &[&str]) -> OrgInviteLink {
        OrgInviteLink::new(String::from("org").into(), clean_domains(domains).unwrap(), String::from("invite"), false)
    }

    #[test]
    fn clean_domains_like_upstream() {
        assert_eq!(clean_domains(&["Example.COM", "sub.example.org"]).unwrap(), r#"["example.com","sub.example.org"]"#);
        for invalid in [
            "",
            " example.com",
            "example.com ",
            "example",
            "www.example.com",
            "WWW.example.com",
            "https://example.com",
            "-example.com",
            "example-.com",
            "example.c0m",
            "example.c",
            "exa_mple.com",
            "exämple.com",
            "example..com",
            "<script>.com",
        ] {
            let err = clean_domains(&["example.com", invalid]).unwrap_err();
            assert_eq!(err.message(), format!("The following items are not valid: '{invalid}'"), "{invalid:?}");
        }
        assert!(clean_domains(&[&format!("{}.com", "a".repeat(63))]).is_ok());
        assert!(clean_domains(&[&format!("{}.com", "a".repeat(64))]).is_err());
        assert!(clean_domains(&["xn--exmple-cua.com"]).is_ok());
        assert!(clean_domains(&[]).is_err());
        assert!(clean_domains(&["example.com"; 255]).is_ok());
        assert!(clean_domains(&["example.com"; 256]).is_err());
    }

    #[test]
    fn allows_only_the_exact_domains() {
        let link = link(&["example.com"]);
        assert!(link.allows_email("user@example.com").unwrap());
        assert!(link.allows_email("User@EXAMPLE.com").unwrap());
        assert!(!link.allows_email("user@sub.example.com").unwrap());
        assert!(!link.allows_email("user@example.com.evil.org").unwrap());
        assert!(!link.allows_email("user@evil.org").unwrap());
        assert!(!link.allows_email("Name <user@example.com>").unwrap());
        assert!(!link.allows_email("example.com").unwrap());
        assert!(!link.allows_email("").unwrap());
    }

    #[test]
    fn code_matches_only_its_code() {
        let link = link(&["example.com"]);
        let code = uuid::Uuid::parse_str(&link.code).unwrap();
        assert!(link.code_matches(&code));
        assert!(link.code_matches(&uuid::Uuid::parse_str(&link.code.to_uppercase()).unwrap()));
        assert!(!link.code_matches(&uuid::Uuid::new_v4()));
        assert_ne!(link.code, link.uuid.0);
    }
}
