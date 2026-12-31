//! Processes that are still there and do nothing.

use super::*;

/// Stop the process with this name in the middle of its work, without ending it. All of IAMS
/// ends then, so that somebody can start it again. Returns the log.
fn stop(name: &str, change: impl FnOnce(&mut Site)) -> (Site, String) {
    let mut site = Site::new("", QUICK);
    change(&mut site);
    let mut running = site.start();
    works(&site);
    let [server, keeper, porter] = running.processes();
    let (stopped, others) = match name {
        "server" => (server, [keeper, porter]),
        "keeper" => (keeper, [porter, server]),
        _ => (porter, [keeper, server]),
    };
    let began = Instant::now();
    send_signal("-STOP", stopped);
    // Nobody asks for anything in the meantime, so nobody has to run into it.
    let ended = running.ended();
    let took = began.elapsed();
    assert!(!ended.success());
    assert!(
        (Duration::from_secs(20)..Duration::from_secs(60)).contains(&took),
        "{took:?}"
    );
    // As a service manager does with whatever is left.
    signal_if_there("-CONT", stopped);
    others.into_iter().chain([stopped]).for_each(gone);
    (site, running.log())
}

fn works(site: &Site) {
    // With mail, there would be a code for each new browser.
    if !site.sections.contains("[email]") {
        site.sign_in(PASSWORD, None).unwrap();
    }
}

/// The next start works, and knows how the last run ended.
fn how_it_ended(site: &Site) -> String {
    let again = site.start();
    works(site);
    again.stop();
    let events = site.events();
    let mut restarted = events.iter().filter(|e| e["action"] == "system.restarted");
    let how = restarted.next().unwrap()["details"]["how"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(restarted.next(), None);
    // Nobody hears that again after an end that was as it should be.
    let again = site.start();
    again.stop();
    assert_eq!(site.count("system.restarted", "failure"), 1);
    how
}

#[test]
fn a_server_that_stands_still_is_ended() {
    let (smtp, inbox) = mail_server();
    let contacts = format!("{}security_contacts = [\"it@acme.example\"]\n", email(smtp));
    let (site, log) = stop("server", |site| site.sections += &format!("\n{contacts}"));
    assert!(log.contains("the server doesn't do anything"), "{log}");
    assert_eq!(how_it_ended(&site), "came to a halt");
    // Somebody has to look into it.
    let inbox = inbox.lock().unwrap();
    let is_about = |m: &&String| m.contains("has ended without being asked to");
    assert_eq!(inbox.iter().filter(is_about).count(), 1, "{inbox:?}");
}

#[test]
fn an_older_system_lets_it_be_ended_as_well() {
    let (site, log) = stop("server", |site| site.without_handles = true);
    assert!(log.contains("the server doesn't do anything"), "{log}");
    assert_eq!(how_it_ended(&site), "came to a halt");
}

#[test]
fn a_porter_that_stands_still_is_the_end() {
    let (site, log) = stop("porter", |_| ());
    assert!(log.contains("lost the porter (it doesn't answer"), "{log}");
    assert_eq!(how_it_ended(&site), "crashed or was killed");
}

#[test]
fn a_keeper_that_stands_still_is_the_end() {
    // It is the one that writes the log.
    let (site, _) = stop("keeper", |_| ());
    // It has seen that when it could go on.
    assert_eq!(how_it_ended(&site), "crashed or was killed");
}

#[test]
fn a_machine_behind_another_one_notices_as_well() {
    let (site, log) = stop("server", Site::split);
    assert!(log.contains("the server doesn't do anything"), "{log}");
    drop(site);
}

/// Or it would be ended every night.
#[test]
fn nothing_to_do_is_no_halt() {
    let site = Site::new("", QUICK);
    let running = site.start();
    std::thread::sleep(Duration::from_secs(40));
    site.sign_in(PASSWORD, None).unwrap();
    // Everybody is still there.
    running.stop();
    assert_eq!(site.count("system.start", "success"), 1);
}
