//! Several machines that answer the internet, and one behind them that has everything else.

use super::*;

/// Each request of everything that people do goes to the next one, as with a load balancer that
/// takes no notice of who they are.
#[test]
fn everything_works_with_two_machines_behind_a_load_balancer() {
    let (smtp, inbox) = mail_server();
    let pwned = pwned_passwords(LEAKED);
    let mut site = Site::new(
        "",
        &format!(
            "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
             breached_passwords_url = \"http://localhost:{pwned}/range/\"\n{}",
            email(smtp)
        ),
    );
    site.split_in_two();
    a_day_at_work(&site, &inbox);
    let all = site.events();
    let of = |action: &str| {
        let some = all.iter().filter(|e| e["action"] == action);
        some.map(|e| e["target"].clone()).collect::<Vec<_>>()
    };
    let there = of("front.connected");
    // Both days began and ended in the same order.
    assert_eq!((there.len(), &there[..2]), (4, &there[2..]));
    assert_ne!(there[0], there[1]);
    assert_eq!(of("front.gone"), there);
}

/// The first page of a sign-in, which counts towards the limit for strangers.
fn asks(site: &Site, port: u16) -> bool {
    let path = "/authorize?response_type=code&client_id=app\
                &redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb&scope=openid\
                &code_challenge_method=S256\
                &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let from = "x-forwarded-for: 198.51.100.7\r\n";
    let reply = site.send_to(port, "GET", path, from, "");
    assert!(
        reply.ok() || reply.head.starts_with("http/1.1 429"),
        "{}",
        reply.head
    );
    reply.ok()
}

/// Whether this one turns them away long before they have sent it as much as they may.
fn has_heard_of_them(site: &Site, port: u16) -> bool {
    (0..BURST / 2).any(|_| {
        std::thread::sleep(Duration::from_millis(300));
        !asks(site, port)
    })
}

const BURST: u32 = 50;

fn takes(site: &Site, token: &str) -> bool {
    let headers = format!("authorization: Bearer {token}\r\n");
    site.send("GET", "/userinfo", &headers, "").ok()
}

#[test]
fn one_machine_goes_and_the_other_one_goes_on() {
    let sections = format!("{QUICK}\nrate_limit_per_minute = 1\nrate_limit_burst = {BURST}");
    let mut site = Site::new("trusted_proxies = [\"127.0.0.1\"]", &sections);
    site.split_in_two();
    let (first, second) = (site.port, site.second.unwrap());
    let mut running = site.start();
    let before = running.processes();

    // Somebody gets no more requests because there are two of them, even without a database that
    // they share.
    let sent = (1..).find(|_| !asks(&site, first)).unwrap();
    assert!(sent >= BURST, "{sent}");
    assert!(has_heard_of_them(&site, second));

    // Somebody pulls the plug of the first one.
    let token = site.sign_in(PASSWORD, None).unwrap();
    let mut one = running.front.take().unwrap();
    let mut two = one.front.take().unwrap();
    let cable = one.process("iams-cable");
    one.signal("-KILL");
    one.ended();
    gone(cable);
    site.second = None;
    site.port = second;
    for _ in 0..3 {
        site.sign_in(PASSWORD, None).unwrap();
    }
    assert!(takes(&site, &token));
    assert_eq!(two.child.try_wait().unwrap(), None, "{}", two.log());
    assert_eq!(site.count("front.gone", "success"), 1);

    // It comes back, and knows who has had enough, without having seen any of it.
    let mut one = site.launch_front("front");
    one.is_ready("IAMS listening");
    assert!(has_heard_of_them(&site, first));
    site.port = first;
    assert!(takes(&site, &token));
    site.sign_in(PASSWORD, None).unwrap();
    assert_eq!(running.processes(), before);
    assert_eq!(site.count("system.start", "success"), 1);
    assert_eq!(site.count("front.connected", "success"), 3);

    // Neither can do anything without the one behind them.
    one.front = Some(two);
    running.front = Some(one.into());
    running.stop();
}

/// Whoever mixes up the two keys would otherwise wait for somebody who can't come.
#[test]
fn a_back_machine_is_not_in_front_of_itself() {
    let mut site = Site::new("", QUICK);
    site.split();
    let front = between(&site.sections, "\nfront = \"", "\"").to_string();
    let own = site.link_key(&site.path("data/link.key"));
    site.sections = site.sections.replace(&front, &own);
    let mut refused = site.launch();
    assert!(!refused.ended().success());
    let said = refused.log();
    assert!(said.contains("the key of this machine itself"), "{said}");
}
