//! Sign-in through the dashboard as a browser would: setup link, password and code
//! steps, cookies, Origin and CSRF checks, lockouts, sign-out.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use halite_auth::totp;
use halite_core::About;
use halite_id::accounts::{self, NewUser, Role};
use halite_id::{AppState, db, router};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn add_user(pool: &sqlx::PgPool, login: &str, role: Role) -> Result<String, accounts::AccountError> {
    let email = format!("{login}@example.net");
    accounts::add(pool, &NewUser { login, display_name: "Test Person", email: &email, role }).await
}

const ORIGIN: &str = "http://localhost:8080";

struct Browser {
    app: axum::Router,
    cookie: Option<String>,
    _dir: tempfile::TempDir,
    pool: sqlx::PgPool,
}

struct Page {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

impl Browser {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pool =
            db::open(&dir.path().join("data"), &halite_db::testing::database_url().await).await.unwrap();
        let app = router(AppState::new(pool.clone(), About::new("halite-id", "0.1.0"), ORIGIN, None));
        Self { app, cookie: None, _dir: dir, pool }
    }

    async fn send(&mut self, req: axum::http::request::Builder, body: Body) -> Page {
        let req = match &self.cookie {
            Some(c) => req.header(header::COOKIE, c),
            None => req,
        };
        let resp = self.app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        if let Some(set) = resp.headers().get(header::SET_COOKIE) {
            let set = set.to_str().unwrap();
            assert!(
                set.contains("HttpOnly") && set.contains("SameSite=Lax") && set.contains("Path=/"),
                "{set}"
            );
            let pair = set.split(';').next().unwrap().to_owned();
            self.cookie = if pair.ends_with('=') { None } else { Some(pair) };
        }
        let status = resp.status();
        let location = resp.headers().get(header::LOCATION).map(|l| l.to_str().unwrap().to_owned());
        let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        Page { status, location, body }
    }

    async fn get(&mut self, uri: &str) -> Page {
        self.send(Request::get(uri), Body::empty()).await
    }

    async fn post(&mut self, uri: &str, form: &[(&str, &str)]) -> Page {
        self.post_from(uri, form, Some(ORIGIN)).await
    }

    async fn post_from(&mut self, uri: &str, form: &[(&str, &str)], origin: Option<&str>) -> Page {
        self.post_with(uri, form, origin, None).await
    }

    /// A form post with this Origin and Sec-Fetch-Site (as browsers send them).
    async fn post_with(
        &mut self,
        uri: &str,
        form: &[(&str, &str)],
        origin: Option<&str>,
        fetch_site: Option<&str>,
    ) -> Page {
        let body = form
            .iter()
            .map(|(k, v)| {
                format!(
                    "{k}={}",
                    v.bytes()
                        .map(|b| if b.is_ascii_alphanumeric() {
                            char::from(b).to_string()
                        } else {
                            format!("%{b:02X}")
                        })
                        .collect::<String>()
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        let mut req = Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(o) = origin {
            req = req.header(header::ORIGIN, o);
        }
        if let Some(s) = fetch_site {
            req = req.header("sec-fetch-site", s);
        }
        self.send(req, Body::from(body)).await
    }
}

fn value_after(body: &str, marker: &str) -> String {
    let start = body.find(marker).unwrap_or_else(|| panic!("{marker} in page")) + marker.len();
    body[start..].split('"').next().unwrap().to_owned()
}

/// The current time, never in the last few seconds of a TOTP step: a code for an earlier
/// step (offset -1, testing clock drift) would otherwise age out of the server's one-step
/// window if the step changed between computing and checking it.
fn settled_now() -> u64 {
    loop {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        if now % totp::STEP < totp::STEP - 5 {
            return now;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

fn code(secret_b32: &str, offset: i64) -> String {
    let secret = totp::base32_decode(secret_b32).unwrap();
    let step = u64::try_from(i64::try_from(settled_now() / totp::STEP).unwrap() + offset).unwrap();
    format!("{:06}", totp::code_at(&secret, step))
}

/// Creates a user and completes setup through the setup page; returns the TOTP secret.
async fn set_up(b: &mut Browser, login: &str) -> String {
    let link = add_user(&b.pool, login, Role::Admin).await.unwrap();
    let page = b.get(&format!("/setup/{link}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("otpauth://totp/Halite%20ID:"));
    let secret = value_after(&page.body, r#"name="secret" value=""#);
    let done = b
        .post(
            &format!("/setup/{link}"),
            &[
                ("password", "a long enough passphrase"),
                ("confirm", "a long enough passphrase"),
                ("secret", &secret),
                ("code", &code(&secret, -1)),
            ],
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body.contains("Account ready"));
    secret
}

async fn sign_in(b: &mut Browser, login: &str, secret: &str, offset: i64) -> Page {
    let p = b.post("/login", &[("login", login), ("password", "a long enough passphrase")]).await;
    assert_eq!((p.status, p.location.as_deref()), (StatusCode::SEE_OTHER, Some("/login/code")));
    b.post("/login/code", &[("code", &code(secret, offset))]).await
}

#[tokio::test]
async fn setup_sign_in_home_and_sign_out() {
    let mut b = Browser::new().await;
    let secret = set_up(&mut b, "mario-f").await;
    assert_eq!(b.get("/").await.location.as_deref(), Some("/login"));

    let p = b.post("/login", &[("login", "Mario-F"), ("password", "a long enough passphrase")]).await;
    assert_eq!(p.location.as_deref(), Some("/login/code"), "logins are case-insensitive");
    assert_eq!(b.get("/").await.location.as_deref(), Some("/login/code"), "half signed in can't see pages");
    let p = b.post("/login/code", &[("code", &code(&secret, 0))]).await;
    assert_eq!(p.location.as_deref(), Some("/"));
    let home = b.get("/").await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(
        home.body.contains(r#"<span class="login">mario-f</span><span class="role">admin</span>"#)
            && home.body.contains("Signed in as"),
        "{}",
        home.body
    );
    assert!(home.body.contains(r#"hx-boost="true""#), "signed-in pages use htmx");

    let csrf = value_after(&home.body, r#"name="_csrf" value=""#);
    assert_eq!(
        b.post("/logout", &[("_csrf", "wrong")]).await.status,
        StatusCode::FORBIDDEN,
        "CSRF token required"
    );
    let out = b.post("/logout", &[("_csrf", &csrf)]).await;
    assert_eq!(out.location.as_deref(), Some("/login"));
    assert!(b.cookie.is_none(), "cookie cleared");
    assert_eq!(b.get("/").await.location.as_deref(), Some("/login"));
}

#[tokio::test]
async fn wrong_details_fail_alike_and_repeated_failures_lock_out() {
    let mut b = Browser::new().await;
    let secret = set_up(&mut b, "mario-f").await;
    for (login, pw) in [("mario-f", "not the password"), ("nobody-here", "a long enough passphrase")] {
        let p = b.post("/login", &[("login", login), ("password", pw)]).await;
        assert_eq!(p.status, StatusCode::UNAUTHORIZED);
        assert!(p.body.contains("Wrong login, password or code."));
    }
    let p = b.post("/login", &[("login", "mario-f"), ("password", "a long enough passphrase")]).await;
    assert_eq!(p.location.as_deref(), Some("/login/code"));
    let p = b.post("/login/code", &[("code", "000000")]).await;
    assert!(p.body.contains("Wrong login, password or code."));
    for _ in 0..3 {
        b.post("/login", &[("login", "mario-f"), ("password", "still not it")]).await;
    }
    let locked = b.post("/login", &[("login", "mario-f"), ("password", "a long enough passphrase")]).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS, "{}", locked.body);
    assert!(locked.body.contains("Too many attempts; try again in 1 minute(s)."));
    let _ = secret;
}

#[tokio::test]
async fn posts_from_other_origins_are_refused() {
    let mut b = Browser::new().await;
    set_up(&mut b, "mario-f").await;
    for origin in [Some("https://evil.example"), None, Some("http://localhost:9999")] {
        let p = b
            .post_from("/login", &[("login", "mario-f"), ("password", "a long enough passphrase")], origin)
            .await;
        assert_eq!(p.status, StatusCode::FORBIDDEN, "{origin:?}");
    }
    // `Origin: null` (sent by browsers for form posts under some referrer policies) or no
    // Origin passes only with the browser's own Sec-Fetch-Site: same-origin.
    let form = [("login", "mario-f"), ("password", "wrong but not refused by origin")];
    for (origin, site, refused) in [
        (Some("null"), Some("same-origin"), false),
        (None, Some("same-origin"), false),
        (Some("null"), Some("cross-site"), true),
        (Some("null"), Some("same-site"), true),
        (Some("null"), None, true),
        (Some("https://evil.example"), Some("same-origin"), true),
    ] {
        let p = b.post_with("/login", &form, origin, site).await;
        assert_eq!(p.status == StatusCode::FORBIDDEN, refused, "{origin:?} {site:?}: {}", p.status);
    }
}

#[tokio::test]
async fn setup_links_check_passwords_and_codes_and_work_once() {
    let mut b = Browser::new().await;
    let link = add_user(&b.pool, "new-person", Role::Member).await.unwrap();
    let page = b.get(&format!("/setup/{link}")).await;
    let secret = value_after(&page.body, r#"name="secret" value=""#);
    let uri = format!("/setup/{link}");
    let p = b
        .post(
            &uri,
            &[
                ("password", "a long enough passphrase"),
                ("confirm", "a different passphrase"),
                ("secret", &secret),
                ("code", &code(&secret, 0)),
            ],
        )
        .await;
    assert!(p.body.contains("The passwords don't match."));
    let p = b
        .post(
            &uri,
            &[("password", "short"), ("confirm", "short"), ("secret", &secret), ("code", &code(&secret, 0))],
        )
        .await;
    assert!(p.body.contains("use at least 12 characters"));
    let p = b
        .post(
            &uri,
            &[
                ("password", "a long enough passphrase"),
                ("confirm", "a long enough passphrase"),
                ("secret", &secret),
                ("code", "123456"),
            ],
        )
        .await;
    assert!(p.body.contains("the code doesn't match"));
    let p = b
        .post(
            &uri,
            &[
                ("password", "a long enough passphrase"),
                ("confirm", "a long enough passphrase"),
                ("secret", &secret),
                ("code", &code(&secret, 0)),
            ],
        )
        .await;
    assert!(p.body.contains("Account ready"));
    let again = b.get(&uri).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert!(again.body.contains("doesn't work any more"));
    assert_eq!(b.get("/setup/hs1_unknown").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn disabling_a_user_signs_them_out() {
    let mut b = Browser::new().await;
    // Someone else is the owner (the first admin), who couldn't be disabled.
    add_user(&b.pool, "owner-x", Role::Admin).await.unwrap();
    let secret = set_up(&mut b, "mario-f").await;
    sign_in(&mut b, "mario-f", &secret, 0).await;
    assert_eq!(b.get("/").await.status, StatusCode::OK);
    accounts::disable(&b.pool, "mario-f").await.unwrap();
    assert_eq!(b.get("/").await.location.as_deref(), Some("/login"));
}

#[tokio::test]
async fn https_dashboards_use_host_prefixed_secure_cookies() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("data"), &halite_db::testing::database_url().await).await.unwrap();
    let app =
        router(AppState::new(pool.clone(), About::new("halite-id", "0.1.0"), "https://halite.test", None));
    let link = add_user(&pool, "mario-f", Role::Admin).await.unwrap();
    let secret = totp::base32_encode(&totp::new_secret());
    accounts::complete_setup(&pool, &link, "a long enough passphrase".into(), &secret, &code(&secret, -1))
        .await
        .unwrap();
    let req = Request::post("/login")
        .header(header::ORIGIN, "https://halite.test")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("login=mario-f&password=a%20long%20enough%20passphrase"))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("__Host-halite-id=hc1_") && cookie.contains("; Secure"), "{cookie}");
}

#[tokio::test]
async fn sign_in_events_are_audited() {
    let mut b = Browser::new().await;
    let secret = set_up(&mut b, "mario-f").await;
    b.post("/login", &[("login", "mario-f"), ("password", "not the password")]).await;
    let home = sign_in(&mut b, "mario-f", &secret, 0).await;
    assert_eq!(home.location.as_deref(), Some("/"));
    let page = b.get("/").await;
    let csrf = value_after(&page.body, r#"name="_csrf" value=""#);
    b.post("/logout", &[("_csrf", &csrf)]).await;
    let events: Vec<(String, String, String)> = halite_audit::recent(&b.pool, 20)
        .await
        .unwrap()
        .into_iter()
        .rev()
        .map(|e| (e.actor, e.action, e.outcome))
        .collect();
    let expect = |a: &str, o: &str| ("mario-f".to_owned(), a.to_owned(), o.to_owned());
    assert_eq!(
        events,
        [
            expect("account.setup", "ok"),
            expect("signin.password", "denied"),
            expect("signin.password", "ok"),
            expect("signin.code", "ok"),
            expect("signout", "ok"),
        ]
    );
}

#[tokio::test]
async fn logins_matching_no_account_are_never_written_to_the_audit_log() {
    let mut b = Browser::new().await;
    set_up(&mut b, "mario-f").await;
    b.post("/login", &[("login", "my secret passphrase"), ("password", "oops")]).await;
    b.post("/login", &[("login", "mario-f"), ("password", "wrong again!!")]).await;
    let events = halite_audit::recent(&b.pool, 10).await.unwrap();
    let actors: Vec<&str> =
        events.iter().filter(|e| e.action == "signin.password").map(|e| e.actor.as_str()).collect();
    assert_eq!(actors, ["mario-f", "unknown-login"]);
    assert!(
        events
            .iter()
            .all(|e| !e.actor.contains("secret") && !e.detail.as_deref().unwrap_or("").contains("secret"))
    );
}

#[tokio::test]
async fn failures_from_one_address_do_not_lock_the_owner_out_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let pool = halite_id::db::open(&dir.path().join("data"), &halite_db::testing::database_url().await)
        .await
        .unwrap();
    let state = AppState::new(pool.clone(), About::new("halite-id", "0.1.0"), ORIGIN, Some("x-client"));
    let app = router(state);
    add_user(&pool, "mario-f", Role::Admin).await.unwrap();
    let attempt = |from: &'static str, password: &'static str| {
        let app = app.clone();
        async move {
            let req = Request::post("/login")
                .header(header::ORIGIN, ORIGIN)
                .header("x-client", from)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("login=mario-f&password={password}")))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }
    };
    for n in 1..=5 {
        // Each must be a counted failure (401); anything else (a 500 under load) wouldn't
        // count, and the lockout below would then look broken.
        assert_eq!(attempt("203.0.113.66", "wrong").await, StatusCode::UNAUTHORIZED, "attempt {n}");
    }
    assert_eq!(
        attempt("203.0.113.66", "wrong").await,
        StatusCode::TOO_MANY_REQUESTS,
        "the attacking address is locked out"
    );
    assert_eq!(
        attempt("198.51.100.7", "wrong").await,
        StatusCode::UNAUTHORIZED,
        "the owner elsewhere is not"
    );
}

#[tokio::test]
async fn recovery_codes_sign_in_once_each() {
    let mut b = Browser::new().await;
    let link = add_user(&b.pool, "mario-f", Role::Member).await.unwrap();
    let page = b.get(&format!("/setup/{link}")).await;
    let secret = value_after(&page.body, r#"name="secret" value=""#);
    let done = b
        .post(
            &format!("/setup/{link}"),
            &[
                ("password", "a long enough passphrase"),
                ("confirm", "a long enough passphrase"),
                ("secret", &secret),
                ("code", &code(&secret, -1)),
            ],
        )
        .await;
    assert_eq!(done.status, StatusCode::OK);
    assert!(done.body.contains("Save these recovery codes now"), "{}", done.body);
    let codes: Vec<String> = done
        .body
        .split("<li><code>")
        .skip(1)
        .map(|s| s.split("</code>").next().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10);

    let password = [("login", "mario-f"), ("password", "a long enough passphrase")];
    b.post("/login", &password).await;
    let typed = codes[3].to_uppercase().replace('-', " ");
    let ok = b.post("/login/code", &[("code", &typed)]).await;
    assert_eq!(ok.location.as_deref(), Some("/"), "a recovery code works, typed loosely");
    assert!(b.get("/").await.body.contains("Signed in as"));

    b.cookie = None;
    b.post("/login", &password).await;
    let reused = b.post("/login/code", &[("code", &codes[3])]).await;
    assert_eq!(reused.status, StatusCode::UNAUTHORIZED, "each code works once");
    let other = b.post("/login/code", &[("code", &codes[4])]).await;
    assert_eq!(other.location.as_deref(), Some("/"));
    let mario = accounts::find(&b.pool, "mario-f").await.unwrap();
    assert_eq!(halite_id::recovery::remaining(&b.pool, mario.id).await.unwrap(), 8);
    let events = halite_audit::recent(&b.pool, 20).await.unwrap();
    assert!(events.iter().any(|e| e.action == "signin.recovery" && e.outcome == "ok"));
    assert!(events.iter().any(|e| e.action == "signin.recovery" && e.outcome == "denied"));
}

#[test]
fn next_only_ever_points_into_this_site() {
    use halite_id::signin::safe_next;
    assert_eq!(
        safe_next(Some("/authorize?client_id=forgejo&state=x")),
        "/authorize?client_id=forgejo&state=x"
    );
    assert_eq!(safe_next(Some("/")), "/");
    for bad in ["https://evil.example/", "//evil.example/x", "/\\evil.example", "evil", "", "/a\nb"] {
        assert_eq!(safe_next(Some(bad)), "/", "{bad:?}");
    }
    assert_eq!(safe_next(None), "/");
}

#[tokio::test]
async fn signing_in_returns_to_where_the_app_sent_you() {
    let mut b = Browser::new().await;
    let secret = set_up(&mut b, "mario-f").await;
    let next = "/authorize?client_id=forgejo&state=abc";
    let page = b.get("/login?next=%2Fauthorize%3Fclient_id%3Dforgejo%26state%3Dabc").await;
    assert!(
        page.body.contains(r#"name="next" value="/authorize?client_id=forgejo&amp;state=abc""#),
        "{}",
        page.body
    );
    let p = b
        .post("/login", &[("login", "mario-f"), ("password", "a long enough passphrase"), ("next", next)])
        .await;
    assert_eq!(
        p.location.as_deref(),
        Some("/login/code?next=%2Fauthorize%3Fclient_id%3Dforgejo%26state%3Dabc")
    );
    let p = b.post("/login/code", &[("code", &code(&secret, 0)), ("next", next)]).await;
    // Back to the app's request, by a page that moves on by itself: CSP form-action covers
    // every redirect after a form post, and /authorize goes on to the app's site.
    assert_eq!((p.status, p.location.as_deref()), (StatusCode::OK, None));
    assert!(
        p.body.contains(
            r#"<meta http-equiv="refresh" content="0; url='/authorize?client_id=forgejo&amp;state=abc'">"#
        ),
        "{}",
        p.body
    );
    assert_eq!(b.get("/").await.status, StatusCode::OK, "the session cookie came with the page");
    let again = b.get("/login?next=%2Fauthorize%3Fx%3D1").await;
    assert_eq!(again.location.as_deref(), Some("/authorize?x=1"), "already signed in: straight back");
    let evil = b.post("/login/code", &[("code", "123456"), ("next", "https://evil.example/")]).await;
    assert_ne!(evil.location.as_deref(), Some("https://evil.example/"));
}
