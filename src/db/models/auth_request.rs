use std::net::IpAddr;

use chrono::{NaiveDateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From};
use diesel::prelude::*;
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    crypto::ct_eq,
    db::{
        DbConn,
        schema::{auth_requests, users, users_organizations},
    },
    error::MapResult,
    util::format_date,
};
use macros::UuidFromParam;

use super::{DeviceId, DeviceType, Membership, MembershipStatus, OrganizationId, UserId};

#[derive(Identifiable, Queryable, Insertable, AsChangeset, Deserialize, Serialize)]
#[diesel(table_name = auth_requests)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct AuthRequest {
    pub uuid: AuthRequestId,
    pub user_uuid: UserId,
    /// Only set on an admin approval, which this organization answers instead of another device of the user.
    pub organization_uuid: Option<OrganizationId>,

    pub request_device_identifier: DeviceId,
    pub device_type: i32, // https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/Enums/DeviceType.cs

    pub request_ip: String,
    pub response_device_id: Option<DeviceId>,

    pub access_code: String,
    pub public_key: String,

    pub enc_key: Option<String>,

    pub master_password_hash: Option<String>,
    pub approved: Option<bool>,
    pub creation_date: NaiveDateTime,
    pub response_date: Option<NaiveDateTime>,

    pub authentication_date: Option<NaiveDateTime>,
}

impl AuthRequest {
    pub fn new(
        user_uuid: UserId,
        request_device_identifier: DeviceId,
        device_type: i32,
        request_ip: String,
        access_code: String,
        public_key: String,
    ) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid: AuthRequestId(crate::util::get_uuid()),
            user_uuid,
            organization_uuid: None,

            request_device_identifier,
            device_type,
            request_ip,
            response_device_id: None,
            access_code,
            public_key,
            enc_key: None,
            master_password_hash: None,
            approved: None,
            creation_date: now,
            response_date: None,
            authentication_date: None,
        }
    }

    /// The newest creation date of a request that has run out, unless it is an admin approval.
    fn expired_before() -> NaiveDateTime {
        Utc::now().naive_utc() - TimeDelta::minutes(15)
    }

    /// An admin approval has to be answered within a week, and used within 12 hours once it is approved.
    ///
    /// Ref: <https://github.com/bitwarden/server/blob/36b47626c1d3924dc2f5a406aa2883f04359b94d/src/Core/Auth/Services/Implementations/AuthRequestService.cs#L250-L276>
    pub fn is_expired(&self) -> bool {
        if self.organization_uuid.is_none() {
            return self.creation_date < Self::expired_before();
        }
        let now = Utc::now().naive_utc();
        match self.response_date {
            Some(response_date) if self.approved == Some(true) => response_date < now - TimeDelta::hours(12),
            _ => self.creation_date < now - TimeDelta::days(7),
        }
    }

    /// Whether a login can use the request: approved, not used yet, and within five minutes from the same IP. An admin
    /// approval only unlocks a device that is logged in.
    pub fn is_valid_for_login(&self, access_code: &str, ip: &IpAddr) -> bool {
        self.organization_uuid.is_none()
            && self.approved == Some(true)
            && self.authentication_date.is_none()
            && Utc::now().naive_utc() < self.creation_date + TimeDelta::minutes(5)
            && self.request_ip == ip.to_string()
            && self.check_access_code(access_code)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "publicKey": self.public_key,
            "requestDeviceIdentifier": self.request_device_identifier,
            "requestDeviceTypeValue": self.device_type,
            "requestDeviceType": DeviceType::from_i32(self.device_type).to_string(),
            "requestIpAddress": self.request_ip,
            "key": self.enc_key,
            "masterPasswordHash": self.master_password_hash,
            "creationDate": format_date(&self.creation_date),
            "responseDate": self.response_date.as_ref().map(format_date),
            "requestApproved": self.approved.unwrap_or(false),
            "origin": CONFIG.domain_origin(),
            "object": "auth-request"
        })
    }

    /// Ref: <https://github.com/bitwarden/server/blob/36b47626c1d3924dc2f5a406aa2883f04359b94d/src/Api/AdminConsole/Models/Response/PendingOrganizationAuthRequestResponseModel.cs>
    pub fn to_json_for_organization(&self, member: &Membership, email: &str) -> Value {
        json!({
            "id": self.uuid,
            "userId": self.user_uuid,
            "organizationUserId": member.uuid,
            "email": email,
            "publicKey": self.public_key,
            "requestDeviceIdentifier": self.request_device_identifier,
            "requestDeviceType": DeviceType::from_i32(self.device_type).to_string(),
            "requestIpAddress": self.request_ip,
            "requestCountryName": null, // Not supported
            "creationDate": format_date(&self.creation_date),
            "object": "pending-org-auth-request",
        })
    }

    pub fn to_json_for_pending_device(&self) -> Value {
        json!({
            "id": self.uuid,
            "creationDate": format_date(&self.creation_date),
        })
    }
}

impl AuthRequest {
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        // Upstream only limits the access code. For the public key the clients send about 400 characters.
        // Ref: <https://github.com/bitwarden/server/blob/36b47626c1d3924dc2f5a406aa2883f04359b94d/src/Core/Auth/Models/Api/Request/AuthRequest/AuthRequestCreateRequestModel.cs>
        if self.access_code.len() > 25 || self.public_key.len() > 10_000 {
            err!("The access code or the public key is too long.")
        }

        db_run! { conn:
            mysql {
                diesel::insert_into(auth_requests::table)
                    .values(self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving auth_request")
            }
            postgresql, sqlite {
                diesel::insert_into(auth_requests::table)
                    .values(self)
                    .on_conflict(auth_requests::uuid)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving auth_request")
            }
        }
    }

    pub async fn find_by_uuid(uuid: &AuthRequestId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| auth_requests::table.filter(auth_requests::uuid.eq(uuid)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_uuid_and_user(uuid: &AuthRequestId, user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            auth_requests::table
                .filter(auth_requests::uuid.eq(uuid))
                .filter(auth_requests::user_uuid.eq(user_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// The pending request of a device. Like upstream, that can only be its newest one, so an answer to that leaves none.
    /// Admin approvals don't count, as the user can't answer them.
    ///
    /// Ref: <https://github.com/bitwarden/server/blob/36b47626c1d3924dc2f5a406aa2883f04359b94d/src/Sql/dbo/Auth/Views/AuthRequestPendingDetailsView.sql>
    pub async fn find_by_user_and_requested_device(
        user_uuid: &UserId,
        device_uuid: &DeviceId,
        conn: &DbConn,
    ) -> Option<Self> {
        conn.run(move |conn| {
            auth_requests::table
                .filter(auth_requests::user_uuid.eq(user_uuid))
                .filter(auth_requests::request_device_identifier.eq(device_uuid))
                .filter(auth_requests::organization_uuid.is_null())
                .filter(auth_requests::creation_date.ge(Self::expired_before()))
                .order_by((auth_requests::creation_date.desc(), auth_requests::uuid.desc()))
                .first::<Self>(conn)
                .ok()
        })
        .await
        .filter(|auth_request| auth_request.approved.is_none())
    }

    /// The admin approvals the organization can still answer, each with the member who asked and their email address. A
    /// member who isn't enrolled in account recovery any more left no key to approve a device with.
    pub async fn find_pending_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<(Self, Membership, String)> {
        let requests: Vec<(Self, Membership, String)> = conn
            .run(move |conn| {
                auth_requests::table
                    .inner_join(users::table)
                    .inner_join(
                        users_organizations::table.on(users_organizations::user_uuid
                            .eq(auth_requests::user_uuid)
                            .and(users_organizations::org_uuid.eq(org_uuid))),
                    )
                    .filter(auth_requests::organization_uuid.eq(org_uuid))
                    .filter(auth_requests::approved.is_null())
                    .filter(users_organizations::status.ge(MembershipStatus::Accepted as i32))
                    .filter(users_organizations::reset_password_key.is_not_null())
                    .order_by(auth_requests::creation_date.asc())
                    .select((auth_requests::all_columns, users_organizations::all_columns, users::email))
                    .load(conn)
                    .expect("Error loading the pending auth requests of an organization")
            })
            .await;
        requests.into_iter().filter(|(auth_request, ..)| !auth_request.is_expired()).collect()
    }

    pub async fn find_created_before(dt: &NaiveDateTime, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            auth_requests::table
                .filter(auth_requests::creation_date.lt(dt))
                .load::<Self>(conn)
                .expect("Error loading auth_requests")
        })
        .await
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(auth_requests::table.filter(auth_requests::uuid.eq(&self.uuid)))
                .execute(conn)
                .map_res("Error deleting auth request")
        })
        .await
    }

    pub async fn delete_all_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(auth_requests::table.filter(auth_requests::user_uuid.eq(user_uuid)))
                .execute(conn)
                .map_res("Error deleting auth requests for user")
        })
        .await
    }

    pub async fn delete_all_by_organization(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(auth_requests::table.filter(auth_requests::organization_uuid.eq(org_uuid)))
                .execute(conn)
                .map_res("Error deleting auth requests for organization")
        })
        .await
    }

    /// Saves the answer. Returns false when the request has one already, or was purged, so it is only answered once.
    pub async fn save_answer(&self, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            diesel::update(auth_requests::table)
                .filter(auth_requests::uuid.eq(&self.uuid))
                .filter(auth_requests::approved.is_null())
                .set((
                    auth_requests::approved.eq(self.approved),
                    auth_requests::response_date.eq(self.response_date),
                    auth_requests::response_device_id.eq(&self.response_device_id),
                    auth_requests::enc_key.eq(&self.enc_key),
                    auth_requests::master_password_hash.eq(&self.master_password_hash),
                ))
                .execute(conn)
                .map(|updated| updated == 1)
                .map_res("Error saving the answer to the auth request")
        })
        .await
    }

    /// Marks the request as used to log in. Returns false when it already was, so it only works once.
    pub async fn set_authentication_date(uuid: &AuthRequestId, conn: &DbConn) -> ApiResult<bool> {
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            diesel::update(auth_requests::table)
                .filter(auth_requests::uuid.eq(uuid))
                .filter(auth_requests::authentication_date.is_null())
                .set(auth_requests::authentication_date.eq(now))
                .execute(conn)
                .map(|updated| updated == 1)
                .map_res("Error updating auth request")
        })
        .await
    }

    pub fn check_access_code(&self, access_code: &str) -> bool {
        ct_eq(&self.access_code, access_code)
    }

    pub async fn purge_expired_auth_requests(conn: &DbConn) {
        // delete the expired auth requests which is functionally equivalent to upstream:
        // https://github.com/bitwarden/server/blob/f8ee2270409f7a13125cd414c450740af605a175/src/Sql/dbo/Auth/Stored%20Procedures/AuthRequest_DeleteIfExpired.sql
        for auth_request in Self::find_created_before(&Self::expired_before(), conn).await {
            if auth_request.is_expired() {
                auth_request.delete(conn).await.ok();
            }
        }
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
pub struct AuthRequestId(String);

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::db::{
        models::{MembershipType, User},
        test_db,
    };

    fn request(user: &User) -> AuthRequest {
        let [device, ip, code, key] = ["device", "192.0.2.1", "code", "public"].map(String::from);
        AuthRequest::new(user.uuid.clone(), DeviceId::from(device), 9, ip, code, key)
    }

    #[test]
    fn a_request_is_answered_once_and_ends_with_the_sessions() {
        test_db::run(async |db| {
            let conn = db.conn();
            let mut user = User::new("user@example.com", None);
            user.save(&conn).await.unwrap();
            let mut request = request(&user);
            request.save(&conn).await.unwrap();
            let id = request.uuid.clone();
            let stored = async || AuthRequest::find_by_uuid(&id, &conn).await;

            request.approved = Some(false);
            assert!(request.save_answer(&conn).await.unwrap());
            request.approved = Some(true);
            assert!(!request.save_answer(&conn).await.unwrap());
            assert_eq!(stored().await.unwrap().approved, Some(false));

            user.reset_security_stamp(&conn).await.unwrap();
            assert!(stored().await.is_none());
        });
    }

    #[test]
    fn an_organization_only_approves_devices_of_enrolled_members() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await;
            let (user, mut member) = test_db::member(&conn, &org.uuid, MembershipType::User, &[]).await;
            let mut request = request(&user);
            request.organization_uuid = Some(org.uuid.clone());
            request.save(&conn).await.unwrap();
            let pending = async || AuthRequest::find_pending_by_org(&org.uuid, &conn).await.len();

            assert_eq!(pending().await, 0, "not enrolled");
            member.reset_password_key = Some(String::from("key"));
            member.rotate_recovery_key(&conn).await.unwrap();
            assert_eq!(pending().await, 1);
            member.revoke();
            member.save(&conn).await.unwrap();
            assert_eq!(pending().await, 0, "revoked");

            request.approved = Some(true);
            assert!(!request.is_valid_for_login("code", &"192.0.2.1".parse().unwrap()), "never logs anyone in");
        });
    }
}
