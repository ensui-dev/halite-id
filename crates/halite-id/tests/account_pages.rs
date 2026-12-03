//! Account pages (password, authenticator, sessions) and user management.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use halite_auth::totp;
use halite_core::About;
use halite_id::accounts::{self, NewUser, Origin, Role};
use halite_id::{AppState, db, router};
use http_body_util::BodyExt;
use tower::ServiceExt;

const ORIGIN: &str = "http://localhost:8080";

struct Site {
    app: axum::Router,
    pool: sqlx::PgPool,
    _dir: tempfile::TempDir,
}

async fn site() -> Site {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("data"), &halite_db::testing::database_url().await).await.unwrap();
    let state = AppState::new(pool.clone(), About::new("halite-id", "0.1.0"), ORIGIN, None);
    Site { app: router(state), pool, _dir: dir }
}

async fn add_user(pool: &sqlx::PgPool, login: &str, role: Role) -> String {
    let email = format!("{login}@example.net");
    accounts::add(pool, &NewUser { login, display_name: "Test Person", email: &email, role }).await.unwrap()
}

async fn get(site: &Site, cookie: &str, uri: &str) -> (StatusCode, String) {
    let resp = site
        .app
        .clone()
        .oneshot(Request::get(uri).header(header::COOKIE, cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    (status, String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap())
}

async fn post(site: &Site, cookie: &str, uri: &str, form: &str) -> (StatusCode, String) {
    let req = Request::post(uri)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form.to_owned()))
        .unwrap();
    let resp = site.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    (status, String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap())
}

/// Signs `login` in again (another session); returns its cookie.
async fn second_session(site: &Site, login: &str, secret: &str, step: u64) -> String {
    allow_reuse(site, login).await;
    let phone = Origin { address: Some("198.51.100.20".into()), user_agent: Some("Phone".into()) };
    let pending = accounts::sign_in_password(&site.pool, login, PASS.into(), &phone).await.unwrap();
    let full = accounts::sign_in_code(&site.pool, &pending, &code(secret, step), &phone).await.unwrap();
    format!("halite_id={full}")
}

const PASS: &str = "a long enough passphrase";

fn code(secret: &str, step: u64) -> String {
    format!("{:06}", totp::code_at(&totp::base32_decode(secret).unwrap(), step))
}

/// Lets the next code pass even if its step was used (replay protection is covered by
/// the sign-in tests; these tests need more codes than the ±1 step window gives).
async fn allow_reuse(site: &Site, login: &str) {
    sqlx::query("UPDATE users SET totp_last_step = NULL WHERE login = $1")
        .bind(login)
        .execute(&site.pool)
        .await
        .unwrap();
}

fn step_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP
}

/// Like `user`, but returns the TOTP secret too.
async fn user_with_secret(site: &Site, login: &str, role: Role) -> (String, String, String) {
    let link = add_user(&site.pool, login, role).await;
    let secret = totp::base32_encode(&totp::new_secret());
    let base = step_now();
    accounts::complete_setup(&site.pool, &link, PASS.into(), &secret, &code(&secret, base)).await.unwrap();
    allow_reuse(site, login).await;
    let pending =
        accounts::sign_in_password(&site.pool, login, PASS.into(), &Origin::default()).await.unwrap();
    let full =
        accounts::sign_in_code(&site.pool, &pending, &code(&secret, base), &Origin::default()).await.unwrap();
    let csrf = accounts::session(&site.pool, &full).await.unwrap().unwrap().csrf;
    (format!("halite_id={full}"), csrf, secret)
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// Gives the user an app's access and refresh token, as a phone app signed in would hold.
async fn app_signed_in(pool: &sqlx::PgPool, login: &str) {
    let id = accounts::find(pool, login).await.unwrap().id;
    sqlx::query("INSERT INTO clients (client_id, name, kind, redirect_uris, created_at) VALUES ('phone', 'Phone', 'public', '[]', 0) ON CONFLICT DO NOTHING")
        .execute(pool)
        .await
        .unwrap();
    for sql in [
        "INSERT INTO access_tokens (token_hash, family, client_id, user_id, scope, expires_at) VALUES ('a', 'f', 'phone', $1, 'openid', 9999999999)",
        "INSERT INTO refresh_tokens (token_hash, family, client_id, user_id, scope, auth_time, created_at, expires_at) VALUES ('r', 'f', 'phone', $1, 'openid', 0, 0, 9999999999)",
    ] {
        sqlx::query(sql).bind(id).execute(pool).await.unwrap();
    }
}

/// How many of the user's app tokens still work.
async fn live_app_tokens(pool: &sqlx::PgPool, login: &str) -> i64 {
    let id = accounts::find(pool, login).await.unwrap().id;
    sqlx::query_as::<_, (i64,)>(
        "SELECT (SELECT count(*) FROM access_tokens WHERE user_id = $1 AND revoked_at IS NULL) + (SELECT count(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL)",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
    .0
}

#[tokio::test]
async fn changing_the_password_needs_the_current_one_and_a_code_and_signs_out_elsewhere() {
    let s = site().await;
    let (cookie, csrf, secret) = user_with_secret(&s, "mario-f", Role::Member).await;
    let other = second_session(&s, "mario-f", &secret, step_now()).await;
    app_signed_in(&s.pool, "mario-f").await;
    halite_id::clients::set_device_keys_url(
        &s.pool,
        "phone",
        Some("https://deploy.example.net/account#phones"),
        Some("deploy"),
    )
    .await
    .unwrap();
    let (_, page) = get(&s, &cookie, "/account").await;
    assert!(!page.contains("Review phones"), "only after a change");
    assert!(
        page.contains("re signed in")
            && page.contains("this one")
            && page.contains("198.51.100.20")
            && page.contains("Sign out everywhere else")
    );
    assert!(
        page.contains(r#"href="/account" preload aria-current="page""#)
            && page.contains(r#"<span class="login">mario-f</span>"#)
    );

    let form = |current: &str, new: &str, confirm: &str, c: &str| {
        format!(
            "_csrf={csrf}&current={}&password={}&confirm={}&code={c}",
            enc(current),
            enc(new),
            enc(confirm)
        )
    };
    let (status, body) = post(
        &s,
        &cookie,
        "/account/password",
        &form(
            "wrong password!",
            "another long passphrase",
            "another long passphrase",
            &code(&secret, step_now()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Wrong current password or code."));
    allow_reuse(&s, "mario-f").await;
    let (status, body) =
        post(&s, &cookie, "/account/password", &form(PASS, "another long passphrase", "different", "000000"))
            .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("don&#39;t match") || body.contains("don't match"));
    allow_reuse(&s, "mario-f").await;
    let (status, body) =
        post(&s, &cookie, "/account/password", &form(PASS, "short", "short", &code(&secret, step_now())))
            .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("12"), "password rule shown: {body}");
    let (status, body) = post(
        &s,
        &cookie,
        "/account/password",
        &form(PASS, "another long passphrase", "another long passphrase", &code(&secret, step_now())),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Password changed"));
    assert!(
        accounts::session(&s.pool, other.trim_start_matches("halite_id=")).await.unwrap().is_none(),
        "the other session ended"
    );
    assert!(
        accounts::session(&s.pool, cookie.trim_start_matches("halite_id=")).await.unwrap().is_some(),
        "this one stays"
    );
    assert_eq!(live_app_tokens(&s.pool, "mario-f").await, 0, "apps and phones are signed out too");
    assert!(body.contains("sessions and apps are signed out"));
    assert!(
        body.contains(
            r#"<a href="https://deploy.example.net/account#phones">Review phones that can deploy</a>"#
        ),
        "device keys survive the change, so the confirmation points to them: {body}"
    );
    assert!(
        accounts::sign_in_password(&s.pool, "mario-f", "another long passphrase".into(), &Origin::default())
            .await
            .is_ok()
    );
    let audited = halite_audit::recent(&s.pool, 10).await.unwrap();
    assert!(audited.iter().any(|e| e.action == "account.password" && e.outcome == "denied"));
    assert!(audited.iter().any(|e| e.action == "account.password" && e.outcome == "ok"));
}

#[tokio::test]
async fn pairing_a_new_authenticator_replaces_the_old_one() {
    let s = site().await;
    let (cookie, csrf, old) = user_with_secret(&s, "mario-f", Role::Member).await;
    app_signed_in(&s.pool, "mario-f").await;
    let (status, page) = get(&s, &cookie, "/account/totp").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("<svg") && page.contains("otpauth://totp/"), "QR code and link shown");
    assert!(
        page.contains("otpauth://totp/Halite%20ID:") && page.contains("issuer=Halite%20ID"),
        "named Halite ID"
    );
    let new = page.split(r#"name="secret" value=""#).nth(1).unwrap().split('"').next().unwrap().to_owned();
    let form =
        |c: &str, nc: &str| format!("_csrf={csrf}&current={}&code={c}&secret={new}&new_code={nc}", enc(PASS));
    allow_reuse(&s, "mario-f").await;
    let (status, body) = post(&s, &cookie, "/account/totp", &form(&code(&old, step_now()), "000000")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("doesn&#39;t match") || body.contains("doesn't match"));
    assert!(body.contains(&new), "the same new key is kept for another try");
    allow_reuse(&s, "mario-f").await;
    let (status, body) =
        post(&s, &cookie, "/account/totp", &form(&code(&old, step_now()), &code(&new, step_now()))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("sessions and apps are signed out"));
    assert_eq!(live_app_tokens(&s.pool, "mario-f").await, 0, "apps and phones are signed out too");
    assert!(!body.contains("Review phones"), "no app lists phones, so no link (suite D44)");
    // The old authenticator no longer signs in; the new one does.
    let pending =
        accounts::sign_in_password(&s.pool, "mario-f", PASS.into(), &Origin::default()).await.unwrap();
    allow_reuse(&s, "mario-f").await;
    assert!(
        accounts::sign_in_code(&s.pool, &pending, &code(&old, step_now()), &Origin::default()).await.is_err()
    );
    allow_reuse(&s, "mario-f").await;
    assert!(
        accounts::sign_in_code(&s.pool, &pending, &code(&new, step_now()), &Origin::default()).await.is_ok()
    );
}

#[tokio::test]
async fn sessions_can_be_signed_out_one_by_one_or_all_others() {
    let s = site().await;
    let (cookie, csrf, secret) = user_with_secret(&s, "mario-f", Role::Member).await;
    let a = second_session(&s, "mario-f", &secret, step_now()).await;
    let b = second_session(&s, "mario-f", &secret, step_now()).await;
    let (_, page) = get(&s, &cookie, "/account").await;
    let id = page.split("/account/sessions/").nth(1).unwrap().split('/').next().unwrap().to_owned();
    let (status, _) =
        post(&s, &cookie, &format!("/account/sessions/{id}/end"), &format!("_csrf={csrf}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let alive = |c: &str| {
        let c = c.trim_start_matches("halite_id=").to_owned();
        let pool = s.pool.clone();
        async move { accounts::session(&pool, &c).await.unwrap().is_some() }
    };
    assert_eq!(
        [alive(&a).await, alive(&b).await].iter().filter(|x| **x).count(),
        1,
        "one other session ended"
    );
    let (status, _) = post(&s, &cookie, "/account/sessions/end-others", &format!("_csrf={csrf}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(!alive(&a).await && !alive(&b).await && alive(&cookie).await);
    // Another user's session can't be ended by ID.
    let (other_cookie, other_csrf, _) = user_with_secret(&s, "someone", Role::Member).await;
    let (_, mine) = get(&s, &cookie, "/account").await;
    assert!(!mine.contains("/account/sessions/"), "only the current session is left");
    let (_, theirs) = get(&s, &other_cookie, "/account").await;
    assert!(!theirs.contains("/account/sessions/"));
    let (status, _) =
        post(&s, &other_cookie, "/account/sessions/1/end", &format!("_csrf={other_csrf}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(alive(&cookie).await);
}

#[tokio::test]
async fn admins_manage_users_but_never_lock_everyone_out() {
    let s = site().await;
    let (admin, csrf, _) = user_with_secret(&s, "admin-one", Role::Admin).await;
    let (viewer, vcsrf, _) = user_with_secret(&s, "viewer-one", Role::Member).await;
    let (status, page) = get(&s, &viewer, "/users").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!page.contains(r#"href="/users""#));
    let (status, _) = post(
        &s,
        &viewer,
        "/users",
        &format!("_csrf={vcsrf}&login=x&name=X&email=x%40example.net&role=admin"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, page) = post(
        &s,
        &admin,
        "/users",
        &format!("_csrf={csrf}&login=new-person&name=New%20Person&email=new%40example.net&role=member"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("http://localhost:8080/setup/hs1_") && page.contains("setup pending"), "{page}");
    let (status, _) = post(
        &s,
        &admin,
        "/users",
        &format!("_csrf={csrf}&login=Bad&name=X&email=x%40example.net&role=member"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = post(&s, &admin, "/users/viewer-one/role", &format!("_csrf={csrf}&role=admin")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(accounts::find(&s.pool, "viewer-one").await.unwrap().role(), Role::Admin);

    for uri in ["/users/admin-one/role", "/users/admin-one/disable", "/users/admin-one/reset"] {
        let (status, body) = post(&s, &admin, uri, &format!("_csrf={csrf}&role=member")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{uri}");
        assert!(body.contains("Your account"), "{uri}");
    }
    let audited = halite_audit::recent(&s.pool, 30).await.unwrap();
    for action in ["user.add", "user.role"] {
        assert!(audited.iter().any(|e| e.action == action), "{action} audited");
    }
}

#[tokio::test]
async fn the_last_admin_cannot_be_removed_by_another_path() {
    let s = site().await;
    let (admin, csrf, _) = user_with_secret(&s, "admin-one", Role::Admin).await;
    add_user(&s.pool, "admin-two", Role::Admin).await;
    accounts::disable(&s.pool, "admin-two").await.unwrap();
    // admin-two is disabled: admin-one is the only enabled admin; nobody else can act on
    // it, and admin-one can't act on itself.
    let (status, _) = post(&s, &admin, "/users/admin-one/disable", &format!("_csrf={csrf}")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(accounts::active_admins(&s.pool).await.unwrap(), 1);
}

#[tokio::test]
async fn people_edit_their_profile_and_make_new_recovery_codes() {
    let s = site().await;
    let (cookie, csrf, secret) = user_with_secret(&s, "mario-f", Role::Member).await;
    add_user(&s.pool, "taken", Role::Member).await;
    let (_, page) = get(&s, &cookie, "/account").await;
    assert!(page.contains("Your profile") && page.contains(r#"value="mario-f@example.net""#));
    let (status, body) = post(
        &s,
        &cookie,
        "/account/profile",
        &format!("_csrf={csrf}&name=M%C3%A1rio%20F&email=mf%40example.net"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Profile saved") && body.contains(r#"value="mf@example.net""#));
    let (status, body) =
        post(&s, &cookie, "/account/profile", &format!("_csrf={csrf}&name=X&email=taken%40example.net"))
            .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("already exists"));
    let (status, _) = post(&s, &cookie, "/account/profile", &format!("_csrf={csrf}&name=X&email=nope")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) =
        post(&s, &cookie, "/account/recovery", &format!("_csrf={csrf}&current=wrong&code=000000")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Wrong current password or code."));
    allow_reuse(&s, "mario-f").await;
    let (status, body) = post(
        &s,
        &cookie,
        "/account/recovery",
        &format!("_csrf={csrf}&current={}&code={}", enc(PASS), code(&secret, step_now())),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.matches("<li><code>").count(), 10);
    let mario = accounts::find(&s.pool, "mario-f").await.unwrap();
    assert_eq!(halite_id::recovery::remaining(&s.pool, mario.id).await.unwrap(), 10);
    let audited = halite_audit::recent(&s.pool, 20).await.unwrap();
    assert!(audited.iter().any(|e| e.action == "account.profile"));
    assert!(audited.iter().any(|e| e.action == "account.recovery_codes" && e.outcome == "denied"));
    assert!(audited.iter().any(|e| e.action == "account.recovery_codes" && e.outcome == "ok"));
}

#[tokio::test]
async fn admins_manage_groups_and_members() {
    let s = site().await;
    let (admin, csrf, _) = user_with_secret(&s, "admin-one", Role::Admin).await;
    let (member, mcsrf, _) = user_with_secret(&s, "rui-c", Role::Member).await;
    let (status, _) = get(&s, &member, "/groups").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = post(&s, &member, "/groups", &format!("_csrf={mcsrf}&name=x")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) =
        post(&s, &admin, "/groups", &format!("_csrf={csrf}&name=deployers&description=Can%20deploy")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, body) = post(&s, &admin, "/groups", &format!("_csrf={csrf}&name=deployers")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("already exists"));
    let (_, page) = get(&s, &admin, "/groups/deployers").await;
    assert!(page.contains(r#"<option value="rui-c">"#) && page.contains("No members yet."));
    let (status, _) =
        post(&s, &admin, "/groups/deployers/members", &format!("_csrf={csrf}&login=rui-c")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, page) = get(&s, &admin, "/groups/deployers").await;
    assert!(
        page.contains("/groups/deployers/members/rui-c/remove")
            && !page.contains(r#"<option value="rui-c">"#)
    );
    let (_, list) = get(&s, &admin, "/groups").await;
    assert!(list.contains(r#"href="/groups/deployers""#) && list.contains("Can deploy"));

    let (status, _) =
        post(&s, &admin, "/groups/deployers/members/rui-c/remove", &format!("_csrf={csrf}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(halite_id::groups::members(&s.pool, "deployers").await.unwrap(), Vec::<String>::new());
    let (status, _) = post(&s, &admin, "/groups/deployers/remove", &format!("_csrf={csrf}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(halite_id::groups::list(&s.pool).await.unwrap().len(), 0);
    let audited = halite_audit::recent(&s.pool, 20).await.unwrap();
    for action in ["group.add", "group.join", "group.leave", "group.remove"] {
        assert!(audited.iter().any(|e| e.action == action && e.actor == "admin-one"), "{action}");
    }
}

#[tokio::test]
async fn admins_manage_app_roles_and_decide_access_requests() {
    use halite_id::access::{self, Decision};
    let s = site().await;
    let (admin, acsrf, _) = user_with_secret(&s, "ensui", Role::Admin).await;
    let (member, mcsrf, _) = user_with_secret(&s, "mario-f", Role::Member).await;
    halite_id::clients::add(
        &s.pool,
        "halite-deploy",
        "Halite Deploy",
        halite_id::clients::Kind::Confidential,
        &["https://ci.example.net/auth/callback".to_owned()],
        true,
    )
    .await
    .unwrap();
    for g in ["deploy-admins", "deploy-deployers"] {
        halite_id::groups::add(&s.pool, g, "").await.unwrap();
    }

    // Members can't see or change any of it.
    assert_eq!(get(&s, &member, "/apps").await.0, StatusCode::FORBIDDEN);
    assert_eq!(get(&s, &member, "/access").await.0, StatusCode::FORBIDDEN);
    let (status, _) =
        post(&s, &member, "/apps/halite-deploy/roles", &format!("_csrf={mcsrf}&role=x&approval=auto")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, page) = get(&s, &admin, "/apps").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Open to every signed-in user"), "{page}");

    // A role with two groups and admin approval, from the form (repeated group fields).
    let form = format!("_csrf={acsrf}&role=admin&group=deploy-admins&group=deploy-deployers&approval=admin");
    let (status, page) = post(&s, &admin, "/apps/halite-deploy/roles", &form).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.contains("Role <strong>admin</strong> saved."), "{page}");
    assert!(
        page.contains("deploy-admins, deploy-deployers") && page.contains("An admin approves each person"),
        "{page}"
    );
    let (status, page) =
        post(&s, &admin, "/apps/halite-deploy/roles", &format!("_csrf={acsrf}&role=Bad Name&approval=auto"))
            .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("role names are"), "{page}");
    let (status, _) = post(&s, &admin, "/apps/halite-deploy/roles", "_csrf=wrong&role=x&approval=auto").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the CSRF token is checked");

    // A request appears on the home page and the queue; approving it lets the person in.
    halite_id::groups::add_member(&s.pool, "deploy-admins", "mario-f").await.unwrap();
    let mario = accounts::find(&s.pool, "mario-f").await.unwrap().id;
    assert_eq!(
        access::decide(&s.pool, mario, "halite-deploy").await.unwrap(),
        Decision::Pending(vec!["admin".into()])
    );
    assert!(get(&s, &admin, "/").await.1.contains("1 access request is waiting for your decision."));
    assert!(!get(&s, &member, "/").await.1.contains("access request"), "only admins see it");
    let (_, queue) = get(&s, &admin, "/access").await;
    assert!(queue.contains("<strong>mario-f</strong>") && queue.contains("Approve"), "{queue}");
    let decide =
        |d: &str| format!("_csrf={acsrf}&login=mario-f&client=halite-deploy&role=admin&decision={d}");
    let (status, page) = post(&s, &admin, "/access/decide", &decide("approve")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("No requests waiting.") && page.contains("Approved"), "{page}");
    assert_eq!(
        access::decide(&s.pool, mario, "halite-deploy").await.unwrap(),
        Decision::Granted(vec!["admin".into()])
    );
    let (status, _) = post(&s, &admin, "/access/decide", &decide("maybe")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    post(&s, &admin, "/access/decide", &decide("deny")).await;
    assert_eq!(
        access::decide(&s.pool, mario, "halite-deploy").await.unwrap(),
        Decision::Denied,
        "a decision can be changed"
    );

    // Removing the role opens the app again.
    let (status, _) =
        post(&s, &admin, "/apps/halite-deploy/roles/admin/remove", &format!("_csrf={acsrf}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(access::decide(&s.pool, mario, "halite-deploy").await.unwrap(), Decision::Open);
    let audited = halite_audit::recent(&s.pool, 30).await.unwrap();
    for action in ["app.role.set", "access.approve", "access.deny", "app.role.remove"] {
        assert!(audited.iter().any(|e| e.action == action && e.actor == "ensui"), "{action} audited");
    }
}

#[tokio::test]
async fn only_the_owner_manages_admins_and_can_hand_over() {
    let s = site().await;
    let (admin, csrf, _) = user_with_secret(&s, "admin-one", Role::Admin).await;
    let (viewer, _, _) = user_with_secret(&s, "viewer-one", Role::Member).await;
    accounts::set_role(&s.pool, "viewer-one", Role::Admin).await.unwrap();
    add_user(&s.pool, "new-person", Role::Member).await;
    // admin-one, the first admin, is the owner. Another admin manages members only.
    assert!(accounts::find(&s.pool, "admin-one").await.unwrap().owner);
    let (admin2, csrf2, _) = user_with_secret(&s, "admin-two", Role::Admin).await;
    assert!(!accounts::find(&s.pool, "admin-two").await.unwrap().owner, "only one owner");
    for (uri, form) in [
        ("/users/admin-one/disable", String::new()),
        ("/users/admin-one/reset", String::new()),
        ("/users/viewer-one/role", "&role=member".to_owned()),
        ("/users/viewer-one/reset", String::new()),
        ("/users/viewer-one/disable", String::new()),
        ("/users/new-person/role", "&role=admin".to_owned()),
    ] {
        let (status, body) = post(&s, &admin2, uri, &format!("_csrf={csrf2}{form}")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{uri}: {body}");
        assert!(body.contains("Only the owner"), "{uri}");
    }
    assert_eq!(accounts::find(&s.pool, "viewer-one").await.unwrap().role(), Role::Admin, "unchanged");
    let (status, _) = post(
        &s,
        &admin2,
        "/users",
        &format!("_csrf={csrf2}&login=another&name=A&email=another%40example.net&role=admin"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only the owner adds admins");
    let (status, page) = get(&s, &admin2, "/users").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Only the owner changes admins") && page.contains("admin · owner"), "{page}");
    let (status, _) = post(&s, &admin2, "/users/new-person/disable", &format!("_csrf={csrf2}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "admins still manage members");

    // The owner changes admins and can hand ownership over.
    let (status, _) = post(&s, &admin, "/users/viewer-one/role", &format!("_csrf={csrf}&role=member")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(accounts::find(&s.pool, "viewer-one").await.unwrap().role(), Role::Member);
    let (status, _) = post(&s, &admin2, "/users/admin-two/owner", &format!("_csrf={csrf2}")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only the owner hands ownership over");
    let (status, _) = post(&s, &admin, "/users/admin-two/owner", &format!("_csrf={csrf}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (one, two) = (
        accounts::find(&s.pool, "admin-one").await.unwrap(),
        accounts::find(&s.pool, "admin-two").await.unwrap(),
    );
    assert_eq!(
        (one.owner, two.owner, one.role()),
        (false, true, Role::Admin),
        "the old owner stays an admin"
    );
    let (status, body) =
        post(&s, &admin, "/users/admin-two/role", &format!("_csrf={csrf}&role=member")).await;
    assert_eq!(status, StatusCode::CONFLICT, "no longer the owner: {body}");
    let (status, _) = post(&s, &admin2, "/users/admin-one/disable", &format!("_csrf={csrf2}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "the new owner may disable another admin");
    let (status, body) = post(&s, &admin2, "/users/admin-one/reset", &format!("_csrf={csrf2}")).await;
    assert_eq!(status, StatusCode::OK, "reset re-enables with a setup link");
    assert!(body.contains("/setup/hs1_"));
    let (status, body) = post(&s, &admin2, "/users/viewer-one/disable", &format!("_csrf={csrf2}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert!(
        accounts::session(&s.pool, viewer.trim_start_matches("halite_id=")).await.unwrap().is_none(),
        "disabled users are signed out"
    );
    let audited = halite_audit::recent(&s.pool, 30).await.unwrap();
    for action in ["user.disable", "user.reset", "user.owner", "user.role"] {
        assert!(audited.iter().any(|e| e.action == action), "{action} audited");
    }
}
