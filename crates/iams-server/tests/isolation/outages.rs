//! IAMS when something that it needs is gone.

use super::line::Line;
use super::*;

/// A site whose way to the database can break. Nothing if there is no database.
fn site() -> Option<(Site, Line)> {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL is not set");
        return None;
    };
    let line = Line::to(&url);
    let mut site = Site::new("", QUICK);
    site.sections += &format!(
        "\n[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"iso{}\"\n",
        unique()
    );
    site.env.insert("DB".into(), line.url.clone());
    Some((site, line))
}

/// How long it takes, too.
fn page(site: &Site) -> (Reply, Duration) {
    let path = "/authorize?response_type=code&client_id=app\
                &redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb&scope=openid\
                &code_challenge_method=S256\
                &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let began = Instant::now();
    (site.send("GET", path, "", ""), began.elapsed())
}

fn is_unavailable(reply: &Reply) -> bool {
    let is = reply.head.starts_with("http/1.1 503");
    assert!(
        !is || reply.header("retry-after").is_some(),
        "{}",
        reply.head
    );
    is
}

/// Machines start in any order after a power cut.
#[test]
fn it_waits_for_the_database_at_the_start() {
    let Some((mut site, line)) = site() else {
        return;
    };
    // It may be at one of two places, and nobody is at the first one.
    let one = site.env.get_mut("DB").unwrap();
    let host = one.find("127.0.0.1").unwrap();
    one.insert_str(host, "127.0.0.1:1,");
    line.refuse();
    let mut running = site.launch();
    running.says("waiting for the database");
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(running.child.try_wait().unwrap(), None);
    assert!(!running.log().contains("IAMS listening"));
    line.mend();
    running.is_ready("IAMS listening");
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    let began = site.events().into_iter();
    let began = began.filter(|e| e["action"] == "system.run_began");
    assert_eq!(began.count(), 1, "however long it had to wait");

    // Whoever doesn't want to wait for it any longer can end it.
    line.refuse();
    let mut running = site.launch();
    running.says("waiting for the database");
    let [_, others @ ..] = running.processes();
    running.signal("-TERM");
    running.ended();
    others.into_iter().for_each(gone);
}

#[test]
fn an_outage_of_the_database_holds_up_nobody() {
    let Some((site, line)) = site() else { return };
    let mut running = site.start();
    let token = site.sign_in(PASSWORD, None).unwrap();

    line.refuse();
    let is_ready = || site.send("GET", "/readyz", "", "").ok();
    wait_for("outage", || (!is_ready()).then_some(()));
    // From here on, everybody hears it at once, each in their language.
    for _ in 0..5 {
        let (reply, took) = page(&site);
        assert!(is_unavailable(&reply) && reply.body.contains("try again"));
        assert!(took < Duration::from_secs(1), "{took:?}");
    }
    let refresh = "grant_type=refresh_token&client_id=app&refresh_token=x";
    let reply = site.send("POST", "/token", FORM, refresh);
    assert!(is_unavailable(&reply), "{}", reply.head);
    assert_eq!(reply.json()["error"], "temporarily_unavailable");
    let bearer = format!("authorization: Bearer {token}\r\n");
    let reply = site.send("GET", "/account/v1/me", &bearer, "");
    assert!(is_unavailable(&reply), "{}", reply.head);
    assert_eq!(reply.json()["error"], "unavailable");
    // Applications can still check the tokens that they have.
    assert!(site.send("GET", "/jwks.json", "", "").ok());
    assert!(site.send("GET", "/healthz", "", "").ok());
    line.mend();
    wait_for("end of it", || is_ready().then_some(()));
    site.sign_in(PASSWORD, None).unwrap();

    // This time, nobody hears that it is gone. There is just no answer.
    line.go_silent();
    let (reply, took) = page(&site);
    assert!(is_unavailable(&reply), "{}", reply.head);
    assert!(took < Duration::from_secs(13), "{took:?}");
    line.mend();
    // Whoever is looking for it right now may still find nothing.
    std::thread::sleep(Duration::from_secs(5));
    wait_for("end of it", || is_ready().then_some(()));
    site.sign_in(PASSWORD, None).unwrap();
    assert_eq!(running.child.try_wait().unwrap(), None);
    running.stop();
}
