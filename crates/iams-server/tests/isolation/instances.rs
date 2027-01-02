//! Operators approve each instance, and take that back, while all others go on.

use super::*;

/// Several machines with one database, where an operator says which of them count.
pub(super) struct Several {
    pub(super) url: String,
    pub(super) schema: String,
    pub(super) sections: String,
    pub(super) operator: OperatorSecret,
}

impl Several {
    /// Nothing if there is no database.
    pub(super) fn new() -> Option<Self> {
        let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
            eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
            return None;
        };
        let schema = format!("iso{}", unique());
        let operator = OperatorSecret::generate();
        let sections = format!(
            "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \
             \"{schema}\"\n{QUICK}\nnew_browser_code = \"never\"\nrate_limit_per_minute = 0\n\
             [operators]\nkeys = [\"{}\"]\ninstances = true\n",
            operator.public()
        );
        Some(Self {
            url,
            schema,
            sections,
            operator,
        })
    }

    fn first(&self) -> Site {
        let mut one = Site::new("trusted_proxies = [\"127.0.0.1\"]", &self.sections);
        one.env.insert("DB".into(), self.url.clone());
        one
    }

    /// `iams instance add` or `remove` at `site`, with the approval that it asks for.
    pub(super) fn say(&self, site: &Site, what: &str, keys: &[&str]) -> (bool, String) {
        self.approve(site, &[&["instance", what], keys].concat())
    }

    /// Run a command that takes the approval of the operator, and then with that.
    pub(super) fn approve(&self, site: &Site, args: &[&str]) -> (bool, String) {
        let (ok, asked) = site.run(args);
        let nothing = ["nothing was changed", "don't have the approval"];
        let nothing = nothing.iter().any(|says| asked.contains(says));
        assert!(!ok && nothing, "{asked}");
        let request = asked
            .split_whitespace()
            .rfind(|w| w.starts_with("iams_request_"));
        let request = request.unwrap_or_else(|| panic!("{asked}"));
        let approval = operators::approve(request, &self.operator, now()).unwrap();
        site.run(&[args, &["--approval", &approval]].concat())
    }

    pub(super) fn end(&self) {
        sql(&self.url, &format!("DROP SCHEMA {} CASCADE", self.schema)).unwrap();
    }
}

pub(super) fn key_of(site: &Site) -> String {
    let (ok, key) = site.run(&["instance", "key"]);
    assert!(ok, "{key}");
    key.trim().into()
}

fn listens(site: &Site) -> bool {
    TcpStream::connect(("127.0.0.1", site.port)).is_ok()
}

/// Whether what this token says counts at `site`.
pub(super) fn takes(site: &Site, token: &str) -> bool {
    let headers = format!("authorization: Bearer {token}\r\n");
    site.send("GET", "/userinfo", &headers, "").ok()
}

pub(super) const WAITS: &str = "waiting for the operators to approve this instance";

#[test]
fn a_new_instance_waits_for_an_operator_and_a_removed_one_ends() {
    let Some(all) = Several::new() else { return };
    let one = all.first();
    let first = one.start();
    let (ok, list) = one.run(&["instance", "list"]);
    let key = key_of(&one);
    assert!(
        ok && list.contains(&key) && list.contains("is this one"),
        "{list}"
    );

    // Both have copies of everything that an instance needs.
    let (two, thief) = (
        another_one(&one, &all.sections),
        another_one(&one, &all.sections),
    );
    let (mut second, mut robber) = (two.launch(), thief.launch());
    for waiting in [&second, &robber] {
        waiting.says(WAITS);
    }
    assert!(!listens(&two) && !listens(&thief));
    let second_key = key_of(&two);
    second.says(&second_key);
    assert!(![&key, &key_of(&thief)].contains(&&second_key));
    // Neither can let itself in, and nobody does by knowing the keys.
    let (ok, said) = two.run(&["instance", "add", &second_key]);
    assert!(!ok && !said.contains("iams_request_"), "{said}");
    let (ok, said) = one.run(&[
        "instance",
        "add",
        &second_key,
        "--approval",
        "iams_approval_x",
    ]);
    assert!(!ok, "{said}");

    let (ok, said) = all.say(&one, "add", &[&second_key]);
    assert!(ok && said.contains("order number 1"), "{said}");
    assert!(said.contains(&format!("{key} goes by it")), "{said}");
    second.is_ready("IAMS listening");
    let token = one.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&two, &token).then_some(true)));
    let at_two = two.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&one, &at_two).then_some(true)));
    let (ok, list) = one.run(&["instance", "list"]);
    assert!(ok && list.matches(" goes by it").count() == 2, "{list}");

    // The thief was there all the time.
    assert_eq!(robber.child.try_wait().unwrap(), None);
    assert!(!listens(&thief));
    let pid = robber.child.id();
    let waits = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap();
    send_signal("-TERM", pid);
    robber.ended();
    gone(waits.trim().parse().unwrap());
    // Without the setting, nobody tells them to wait, but nobody listens either.
    let careless = all.sections.split("[operators]").next().unwrap();
    let mut thief = another_one(&one, careless);
    thief.env.clone_from(&one.env);
    let robber = thief.start();
    let forged = thief.sign_in(PASSWORD, None).unwrap();
    std::thread::sleep(Duration::from_secs(6));
    assert!(takes(&thief, &forged));
    assert!(!takes(&one, &forged) && !takes(&two, &forged));
    robber.stop();

    // A machine is given up. It may be somebody else's by now.
    let (ok, said) = all.say(&one, "remove", &[&second_key]);
    assert!(ok && said.contains("Change that password"), "{said}");
    assert!(!second.ended().success());
    assert!(
        second.log().contains("isn't on the list"),
        "{}",
        second.log()
    );
    assert!(!takes(&one, &at_two));
    let token = one.sign_in(PASSWORD, None).unwrap();
    assert!(takes(&one, &token));
    let second = two.launch();
    second.says(WAITS);
    assert!(!listens(&two));
    // With an old order, it stays out.
    let (ok, said) = two.run(&["instance", "list"]);
    assert!(ok && said.contains("This one isn't among them"), "{said}");
    // And it can't end the others either.
    let (ok, said) = two.run(&["replace-master-key", "--nobody-was-in"]);
    let refused = "the operators haven't approved this instance";
    assert!(!ok && said.contains(refused), "{said}");
    assert!(!said.contains("iams_request_"), "{said}");
    first.stop();

    // The list is on record.
    let first = one.start();
    assert!(!takes(&one, &at_two));
    first.stop();
    for site in [&one, &two] {
        let (ok, said) = site.run(&["audit", "verify"]);
        assert!(ok && !said.contains("without the operators"), "{said}");
    }
    assert_eq!(one.count("system.operators_set", "success"), 3);
    assert_eq!(one.count("system.operators_differ", "denied"), 0);
    drop(second);
    all.end();
}

/// Both are there already when the operators are to say which ones count.
#[test]
fn instances_that_are_there_already_go_on_with_a_list_after_their_next_start() {
    let Some(all) = Several::new() else { return };
    let mut one = all.first();
    let before = all.sections.replace("instances = true\n", "");
    one.sections.clone_from(&before);
    let first = one.start();
    let mut two = another_one(&one, &before);
    let second = two.start();
    for (site, running) in [(&mut one, first), (&mut two, second)] {
        running.stop();
        site.sections.clone_from(&all.sections);
    }
    let (first, second) = (one.start(), two.start());
    for running in [&first, &second] {
        running.says("has no effect yet");
    }
    let token = one.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&two, &token).then_some(true)));

    // Somebody forgets one, and hears of it before anything happens.
    let (_, asked) = one.run(&["instance", "add", &key_of(&one)]);
    assert!(asked.contains("2 instances are there"), "{asked}");
    let (ok, said) = all.say(&one, "add", &[&key_of(&two)]);
    assert!(ok && said.contains("from the next start"), "{said}");
    for running in [&first, &second] {
        running.says("start each of them again soon");
    }
    // Until then, nothing changes.
    assert!(takes(&one, &token) && takes(&two, &token));
    first.stop();
    second.stop();
    let (first, second) = (one.start(), two.start());
    let token = one.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&two, &token).then_some(true)));
    let (ok, list) = two.run(&["instance", "list"]);
    assert!(ok && list.matches(" goes by it").count() == 2, "{list}");
    // A command does something at one of them, which is off for that time.
    first.stop();
    let (ok, said) = all.approve(&one, &["let-in", "--no-email", "alice"]);
    assert!(ok, "{said}");
    // The other one hears within seconds that it was one of this instance.
    soon_in(|| {
        let refused = two.sign_in(PASSWORD, None).unwrap_err();
        refused.contains(WRONG).then_some(())
    });
    second.stop();
    for site in [&one, &two] {
        assert_eq!(site.count("system.operators_set", "success"), 2);
        assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
    }
    // One that was off when it was given up has to ask the others whether it still counts.
    let first = one.start();
    let (ok, said) = all.say(&one, "remove", &[&key_of(&two)]);
    assert!(ok, "{said}");
    first.stop();
    let (ok, said) = two.run(&["replace-master-key", "--nobody-was-in"]);
    assert!(
        !ok && said.contains("haven't approved this instance itself"),
        "{said}"
    );
    assert!(!said.contains("iams_request_"), "{said}");
    all.end();
}

/// Nobody had operators until now, and then there are some who are to say which instances there
/// are. None of them is the first one then, and all go on until the operators have spoken.
#[test]
fn instances_that_are_there_already_are_not_the_first_one() {
    let Some(all) = Several::new() else { return };
    let mut one = all.first();
    let before = all.sections.split("[operators]").next().unwrap();
    one.sections = before.into();
    let first = one.start();
    let mut two = another_one(&one, before);
    let second = two.start();
    for (site, running) in [(&mut one, first), (&mut two, second)] {
        running.stop();
        site.sections.clone_from(&all.sections);
    }
    let (first, second) = (one.start(), two.start());
    for running in [&first, &second] {
        running.says("has no effect yet");
    }
    // They have to hear of each other first.
    let [at_one, at_two] = [&one, &two].map(|s| soon_in(|| s.sign_in(PASSWORD, None).ok()));
    for (token, other) in [(at_one, &two), (at_two, &one)] {
        assert!(soon_in(|| takes(other, &token).then_some(true)));
    }
    first.stop();
    second.stop();
    all.end();
}

/// All machines are gone but a backup. What the operators have said since it was made is still
/// somewhere, and whoever has it can put it into the new database.
#[test]
fn after_a_backup_was_restored_only_the_new_machine_is_an_instance() {
    let Some(mut all) = Several::new() else {
        return;
    };
    let mut one = all.first();
    let recovery = recovery_key(&mut one);
    all.sections.clone_from(&one.sections);
    let first = one.start();
    let two = another_one(&one, &all.sections);
    let mut second = two.launch();
    second.says(WAITS);
    let (ok, said) = all.say(&one, "add", &[&key_of(&two)]);
    assert!(ok, "{said}");
    second.is_ready("IAMS listening");
    let to = one.folder("backups");
    let (ok, said) = one.run(&["backup", "create", to.to_str().unwrap()]);
    assert!(ok, "{said}");
    let digest = said.split(|c: char| !c.is_ascii_hexdigit());
    let digest = digest
        .into_iter()
        .find(|w| w.len() == 64)
        .unwrap()
        .to_string();
    // There were more of them later on, for which this instance would have to end.
    let other = KeeperSecret::generate().public().to_string();
    for (what, key) in [
        ("remove", &key_of(&two)),
        ("add", &other),
        ("remove", &other),
    ] {
        let (ok, said) = all.say(&one, what, &[key]);
        assert!(ok, "{said}");
    }
    first.stop();
    drop(second);

    let (old, schema) = (all.schema.clone(), format!("iso{}", unique()));
    let sections = all.sections.replace(&old, &schema);
    let mut new = Site::new("trusted_proxies = [\"127.0.0.1\"]", &sections);
    new.env.clone_from(&one.env);
    let backup = fs::read_dir(&to).unwrap().next().unwrap().unwrap().path();
    let key = new.file("recovery.key", fs::read(&recovery).unwrap());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let backup = new.file("backup", fs::read(backup).unwrap());
    let [backup, key] = [&backup, &key].map(|path| path.to_str().unwrap());
    let args = [
        "backup", "restore", backup, "--key", key, "--digest", &digest,
    ];
    let (ok, said) = new.run(&args);
    assert!(ok && said.contains("ok: restored"), "{said}");
    let orders = |schema: &str| {
        let count = format!("SELECT count(*) FROM {schema}.orders");
        sql(&all.url, &count).unwrap()
    };
    assert_eq!((orders(&old), orders(&schema)), ("4".into(), "0".into()));
    let copy = format!(
        "INSERT INTO {schema}.orders (given_at, body) SELECT given_at, body FROM {old}.orders \
         ORDER BY id"
    );
    sql(&all.url, &copy).unwrap();
    let running = new.start();
    std::thread::sleep(Duration::from_secs(6));
    let token = new.sign_in(PASSWORD, None).unwrap();
    let (ok, list) = new.run(&["instance", "list"]);
    assert!(ok && list.contains("is this one"), "{list}");
    assert_eq!(list.matches("iams_keeper_").count(), 1, "{list}");

    // The others need an approval again, and get it.
    let mut three = another_one(&new, &sections);
    three.split();
    let mut third = three.launch();
    third.says(WAITS);
    let (ok, said) = all.say(&new, "add", &[&key_of(&three)]);
    assert!(ok, "{said}");
    third.is_ready("waiting for the machine in front");
    let mut front = three.launch_front("front");
    front.is_ready("IAMS listening");
    assert!(soon_in(|| takes(&three, &token).then_some(true)));
    third.front = Some(front.into());
    third.stop();
    running.stop();
    let (ok, said) = new.run(&["audit", "verify"]);
    assert!(ok && !said.contains("without the operators"), "{said}");
    all.end();
    all.schema = schema;
    all.end();
}

/// A machine with its settings and the password of the database, and nothing else.
pub(super) fn empty_one(one: &Site, sections: &str) -> Site {
    let mut new = Site::new("trusted_proxies = [\"127.0.0.1\"]", sections);
    new.in_front = Some(one.port);
    new.env.clone_from(&one.env);
    new
}

/// Nobody has to carry keys from one machine to another.
#[test]
fn a_new_instance_gets_its_keys_once_an_operator_has_approved_it() {
    let Some(all) = Several::new() else { return };
    let one = all.first();
    let first = one.start();
    let (two, other) = (
        empty_one(&one, &all.sections),
        empty_one(&one, &all.sections),
    );
    let (mut second, mut third) = (two.launch(), other.launch());
    for waiting in [&second, &third] {
        waiting.says(WAITS);
    }
    assert!(!two.data().join("master.key").exists() && !listens(&two));
    let (ok, said) = all.say(&one, "add", &[&key_of(&two)]);
    assert!(ok, "{said}");
    second.is_ready("IAMS listening");
    let token = one.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&two, &token).then_some(true)));
    let at_two = two.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&one, &at_two).then_some(true)));
    // Nobody has to start it again for that.
    let log = second.log();
    assert!(!log.contains("from the next start on"), "{log}");
    let key = |site: &Site| fs::read(site.data().join("master.key")).unwrap();
    assert_eq!(key(&one), key(&two));

    // In the database, they are for nobody else to read. The other one still has nothing.
    let letters = format!("SELECT string_agg(body, ' ') FROM {}.letters", all.schema);
    let letters = sql(&all.url, &letters).unwrap();
    let secret = String::from_utf8(key(&one)).unwrap();
    assert!(
        !letters.is_empty() && !letters.contains(secret.trim()),
        "{letters}"
    );
    assert_eq!(third.child.try_wait().unwrap(), None);
    assert!(!other.data().join("master.key").exists() && !listens(&other));
    second.stop();
    // Everything is there from now on.
    let second = two.start();
    assert!(soon_in(|| takes(&two, &token).then_some(true)));
    second.stop();
    first.stop();
    drop(third);
    all.end();
}

/// Somebody has a copy of everything that was on a machine, and the password of the database.
#[test]
fn one_command_makes_a_stolen_master_key_worth_nothing_everywhere() {
    let Some(all) = Several::new() else { return };
    let one = all.first();
    let first = one.start();
    let two = empty_one(&one, &all.sections);
    let mut second = two.launch();
    second.says(WAITS);
    let old_key = key_of(&two);
    let (ok, said) = all.say(&one, "add", &[&old_key]);
    assert!(ok, "{said}");
    second.is_ready("IAMS listening");
    let before = one.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&two, &before).then_some(true)));
    first.stop();

    // One with the audit log and everything else, and one with nothing but the keys.
    let thief = empty_one(&one, &all.sections);
    fs::remove_dir_all(thief.data()).ok();
    let mut cp = Command::new("cp");
    let copied = cp.arg("-a").args([one.data(), thief.data()]).status();
    assert!(copied.unwrap().success());
    let careless = all.sections.split("[operators]").next().unwrap();
    let robber = another_one(&one, careless);

    // One person at one machine, and the operators.
    let replace = ["replace-master-key", "--nobody-was-in"];
    let (ok, said) = all.approve(&one, &replace);
    assert!(ok && said.contains("has a new master key"), "{said}");
    assert!(!second.ended().success());
    assert!(second.log().contains("replaced"), "{}", second.log());
    let first = one.start();
    assert!(!takes(&one, &before));
    let token = one.sign_in(PASSWORD, None).unwrap();
    assert!(takes(&one, &token));

    // Whoever looks after the other machine starts it again, or systemd does. It is like a new
    // one, and has put away what it had.
    let mut second = two.launch();
    second.says(WAITS);
    let new_key = key_of(&two);
    assert_ne!(new_key, old_key);
    assert!(!two.data().join("master.key").exists() && !listens(&two));
    let (ok, list) = one.run(&["instance", "list"]);
    assert!(ok && list.contains("is this one"), "{list}");
    assert!(!list.contains(&old_key), "{list}");
    let (ok, said) = all.say(&one, "add", &[&new_key]);
    assert!(ok, "{said}");
    second.is_ready("IAMS listening");
    assert!(soon_in(|| takes(&two, &token).then_some(true)));
    let at_two = two.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&one, &at_two).then_some(true)));

    // With the copy, the thief is somebody new at best.
    let stolen = thief.launch();
    stolen.says(WAITS);
    assert!(!listens(&thief) && ![&new_key, &key_of(&one)].contains(&&key_of(&thief)));
    // And if nobody tells them to wait, there is nobody whom they could sign in.
    let running = robber.launch();
    running.says("1 account(s), 1 role(s) and 1 application(s) in the store are not signed");
    soon_in(|| listens(&robber).then_some(()));
    let login = format!("client_id=app&username=alice&password={PASSWORD}");
    assert!(!robber.send("POST", "/login", "", &login).ok());
    std::thread::sleep(Duration::from_secs(6));
    for site in [&one, &two] {
        assert!(takes(site, &token) && takes(site, &at_two));
        site.sign_in(PASSWORD, None).unwrap();
    }
    drop((running, stolen));
    first.stop();
    second.stop();
    for site in [&one, &two] {
        let (ok, said) = site.run(&["audit", "verify"]);
        assert!(ok && !said.contains("without the operators"), "{said}");
    }
    all.end();
}

/// The machine where somebody was is not the one to run a command at.
#[test]
fn any_instance_can_replace_the_master_key_for_all() {
    let Some(all) = Several::new() else { return };
    let one = all.first();
    let mut first = one.start();
    let two = empty_one(&one, &all.sections);
    let mut second = two.launch();
    second.says(WAITS);
    let (ok, said) = all.say(&one, "add", &[&key_of(&two)]);
    assert!(ok, "{said}");
    second.is_ready("IAMS listening");
    let token = one.sign_in(PASSWORD, None).unwrap();
    assert!(soon_in(|| takes(&two, &token).then_some(true)));
    second.stop();

    // It only knows from the other one what that has signed.
    let (ok, said) = all.approve(&two, &["replace-master-key", "--nobody-was-in"]);
    assert!(ok && said.contains("has a new master key"), "{said}");
    assert!(!first.ended().success());
    let second = two.start();
    assert!(!takes(&two, &token));
    let token = two.sign_in(PASSWORD, None).unwrap();
    assert!(takes(&two, &token));
    // The first one of all is like any other now.
    let first = one.launch();
    first.says(WAITS);
    assert!(!listens(&one));
    drop(first);
    second.stop();
    all.end();
}
