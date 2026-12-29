//! Ordinary IAMS authentication in the disposable test realm. Bootstrap
//! and sign-in here are legacy flows. Only the role change is under quorum.
use super::{
    Access, Algorithm, App, Clock, Request, Role, RoleId, Site, SystemClock, User, View, sha256,
};
use crate::common::*;
use axum::http::{Method, StatusCode, header};
use iams_crypto::Secret;
use serde_json::json;
use tower::ServiceExt;

const ORIGIN: &str = "https://id.example";

pub(super) struct Login {
    realm: T,
    pub token: Secret,
    pub actor: User,
    pub delegation: Role,
    pub alternative: Role,
}

pub(super) async fn prepare_on(
    raw: std::sync::Arc<dyn iams_core::Store>,
) -> (Login, App, User, Access) {
    let t = setup_on(SystemClock.now() - 31, raw, |mut s| {
        s.provider.config.admin_url = Some(ORIGIN.into());
        s.provider.config.admin_requires_mfa = true;
        s.provider.config.admin_requires_dpop = true;
        s
    })
    .await;
    let role = |name: &str, permissions: &[&str]| Role {
        id: RoleId::generate(),
        tenant_id: t.tenant,
        name: name.into(),
        description: None,
        permissions: permissions
            .iter()
            .map(|p| iams_core::Permission::parse(p).unwrap())
            .collect(),
        created_at: t.clock.now(),
        card: Default::default(),
    };
    t.add_role(role("reviewer", &["docs:read"])).await;
    t.add_role(role("auditor", &["docs:read"])).await;
    t.add_role(role("delegator", &["docs:read", "iams:roles:assign"]))
        .await;
    let delegation = t
        .store
        .role_by_name(t.tenant, "delegator")
        .await
        .unwrap()
        .unwrap();
    let mut actor = t
        .store
        .user_by_username(t.tenant, "admin")
        .await
        .unwrap()
        .unwrap();
    actor.roles = [delegation.id].into();
    t.put_user(actor).await;

    let own = access(&sign_in(&t, "admin", "openid iams:account").await);
    let enrol = send(
        &t,
        api(Method::POST, "/account/v1/mfa/totp/enroll", &own, None),
    )
    .await;
    assert_eq!(enrol.status, StatusCode::OK);
    let secret = iams_mfa::totp::decode_secret(enrol.json()["secret"].as_str().unwrap()).unwrap();
    let code = || iams_mfa::totp::code_at(&secret, t.clock.now(), &iams_mfa::TotpConfig::default());
    let confirm = send(
        &t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/confirm",
            &own,
            Some(json!({"code":code()})),
        ),
    )
    .await;
    assert_eq!(confirm.status, StatusCode::OK);
    t.clock.advance(30);
    let flow = start_flow(&t, "openid iams:admin:roles").await;
    let password = submit_password(&t, &flow, "admin", PASSWORD).await;
    assert_eq!(password.status, StatusCode::OK);
    let body = form(&[("pending", &flow.pending), ("code", &code())]);
    let second = send(
        &t,
        post_form("/login/mfa", body, &[(header::COOKIE, flow.cookie.clone())]),
    )
    .await;
    let mut exchange = exchange_request(&t, &flow, second.header(header::LOCATION));
    let app = App::new(Algorithm::EdDSA);
    let proof = app.proof("POST", &format!("{ISSUER}/token"), None, t.clock.now());
    exchange
        .headers_mut()
        .insert("dpop", proof.parse().unwrap());
    let issued = send(&t, exchange).await;
    assert_eq!(issued.status, StatusCode::OK);
    let token = Secret::from(access(&issued.json()));
    let claims = t.state.provider.verify_access_token(&token).unwrap();
    assert!(claims.used_mfa() && claims.has_scope(iams_oidc::SCOPE_ADMIN_ROLES));
    let actor = t.store.user(claims.sub).await.unwrap().unwrap();
    let target = t
        .store
        .user_by_username(t.tenant, "bob")
        .await
        .unwrap()
        .unwrap();
    let access = Access {
        actor: actor.id,
        actor_revision: actor.version,
        tenant: t.tenant,
        scope: iams_oidc::SCOPE_ADMIN_ROLES.into(),
        session: sha256(claims.jti.as_bytes()),
        verified_mfa_at: claims.auth_time,
        permissions: delegation.permissions.clone(),
        device: claims.cnf.unwrap().jkt,
        origin: ORIGIN.into(),
        username: target.username.clone(),
        role: t
            .store
            .role_by_name(t.tenant, "reviewer")
            .await
            .unwrap()
            .unwrap(),
    };
    let alternative = t
        .store
        .role_by_name(t.tenant, "auditor")
        .await
        .unwrap()
        .unwrap();
    (
        Login {
            realm: t,
            token,
            actor,
            delegation,
            alternative,
        },
        app,
        target,
        access,
    )
}

pub(super) async fn submit(
    site: &Site,
    view: &View,
    r: &Request,
    client: iams_server::errands::Client,
) -> StatusCode {
    post(site, r, route(site, view, r, client), true).await
}

fn route(
    site: &Site,
    view: &View,
    r: &Request,
    client: iams_server::errands::Client,
) -> axum::Router {
    iams_server::routes::admin::grant::router(
        site.login.realm.state.clone(),
        client,
        view.clone(),
        r.clone(),
    )
}

pub(super) async fn trial(site: &Site, client: Option<iams_server::errands::Client>) -> StatusCode {
    let r = &site.request;
    let router = match client {
        Some(client) => route(site, &site.view, r, client),
        None => site.login.realm.admin_app.clone(),
    };
    post(site, r, router, false).await
}

async fn post(site: &Site, r: &Request, route: axum::Router, probes: bool) -> StatusCode {
    let Login {
        realm,
        token,
        alternative,
        ..
    } = &site.login;
    let role = if r.proposal.grant.role == site.role.id {
        &site.role
    } else {
        alternative
    };
    let path = format!("/admin/v1/users/{}/roles", site.user.id);
    let url = format!("{ORIGIN}{path}");
    let body = json!({"role":role.name});
    let change = json!({"user":site.user.username,"role":role.name});
    let request = |body, change| {
        let mut request = api(Method::POST, &path, token, Some(body));
        let proof = site
            .app
            .proof_of("POST", &url, Some(token), realm.clock.now(), change);
        request.headers_mut().insert("dpop", proof.parse().unwrap());
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("DPoP {}", &**token).parse().unwrap(),
        );
        request
    };
    if probes {
        crate::methods::check(&route, |module, _| module == "routes/admin/grant").await;
        iams_core::conformance::observed("pg-grant-routes");
        let missing = route
            .clone()
            .oneshot(request(body.clone(), None))
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::FORBIDDEN);
        let extra = route
            .clone()
            .oneshot(request(json!({"role":role.name,"hours":1}), Some(&change)))
            .await
            .unwrap();
        assert_eq!(extra.status(), StatusCode::FORBIDDEN);
    }
    route
        .oneshot(request(body, Some(&change)))
        .await
        .unwrap()
        .status()
}
