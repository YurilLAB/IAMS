//! Everything that protects IAMS is switched on, on several machines at once.

use super::instances::{Several, WAITS, empty_one, key_of, takes};
use super::*;

use iams_saml::request::AuthnRequest;

/// Who signs in, and what their browser remembers. Each request goes to the next machine.
struct Person<'a> {
    name: &'static str,
    inbox: &'a Inbox,
    cookies: BTreeMap<String, String>,
    /// Where they are, if it isn't here.
    from: &'static str,
    /// The seed of their authenticator app, and the last moment that it has shown a code for.
    app: Option<(Vec<u8>, u64)>,
}

impl<'a> Person<'a> {
    fn new(name: &'static str, inbox: &'a Inbox) -> Self {
        Self {
            name,
            inbox,
            cookies: BTreeMap::new(),
            from: "",
            app: None,
        }
    }

    fn send(&mut self, site: &Site, method: &str, path: &str, body: &str) -> Reply {
        let cookies = self
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"));
        let cookies = cookies.collect::<Vec<_>>().join("; ");
        let form = if method == "POST" { FORM } else { "" };
        let headers = format!("cookie: {cookies}\r\n{form}{}", self.from);
        let reply = site.send(method, path, &headers, body);
        let set = |line: &str| {
            let (name, value) = line.split_once(": ")?;
            let value = name.eq_ignore_ascii_case("set-cookie").then_some(value)?;
            let (name, more) = value.split_once('=')?;
            let value = more.split(';').next()?;
            Some((
                name.to_string(),
                value.to_string(),
                more.contains("Max-Age=0"),
            ))
        };
        for (name, value, is_over) in reply.original_head.lines().filter_map(set) {
            match is_over {
                true => self.cookies.remove(&name),
                false => self.cookies.insert(name, value),
            };
        }
        reply
    }

    /// Open this page of an application, and do what the pages say. Returns where that leads, or
    /// the page that goes no further.
    fn open(&mut self, site: &Site, path: &str) -> Result<String, String> {
        let mut page = self.send(site, "GET", path, "");
        for _ in 0..4 {
            if let Some(to) = page.header("location") {
                return Ok(to);
            }
            let Some((_, form)) = page.body.split_once("name=\"pending\" value=\"") else {
                return Err(page.body);
            };
            let pending = form.split('"').next().unwrap();
            let body = &page.body;
            page = if body.contains("/login/continue") {
                self.send(
                    site,
                    "POST",
                    "/login/continue",
                    &format!("pending={pending}"),
                )
            } else if body.contains("/login/code") {
                let to = format!("To: {}@", self.name);
                let code = wait_for("code", || {
                    let mut inbox = self.inbox.lock().unwrap();
                    let is_it = |m: &String| m.contains(&to) && m.contains("Code: ");
                    let mail = inbox.iter().position(is_it)?;
                    Some(between(&inbox.remove(mail), "Code: ", "\n").to_string())
                });
                let form = format!("pending={pending}&code={}", code.trim());
                self.send(site, "POST", "/login/code", &form)
            } else if body.contains("/login/mfa") {
                let code = self.code();
                let form = format!("pending={pending}&code={code}");
                self.send(site, "POST", "/login/mfa", &form)
            } else if body.contains("data-key=\"") && !body.contains("role=\"alert\"") {
                let key = b64::decode(between(body, "data-key=\"", "\"")).unwrap();
                let challenge = between(body, "data-for=\"", "\"");
                let text = json!({ "password": PASSWORD }).to_string();
                let sealed = seal(&key, TYPED_PASSWORD, challenge.as_bytes(), text.as_bytes());
                let (name, sealed) = (self.name, b64::encode(sealed));
                let form = format!("pending={pending}&username={name}&sealed={sealed}");
                self.send(site, "POST", "/login", &form)
            } else {
                return Err(page.body);
            };
        }
        Err(page.body)
    }

    /// They protect their account with an authenticator app.
    fn adds_an_app(&mut self, site: &Site) {
        let token = self.token(site, "app", "iams:account").unwrap();
        let made = site.account("/mfa/totp/enroll", &token, &json!({})).json();
        let seed = totp::decode_secret(made["secret"].as_str().unwrap()).unwrap();
        self.app = Some((seed, 0));
        let code = json!({ "code": self.code() });
        let confirmed = site.account("/mfa/totp/confirm", &token, &code);
        assert!(confirmed.ok(), "{}", confirmed.body);
    }

    /// The next code of the authenticator app. Each counts once.
    fn code(&mut self) -> String {
        let (seed, last) = self.app.as_mut().expect("an authenticator app");
        let next = wait_for("the next code", || {
            (now() / 30 >= *last).then(|| now() / 30 + 1)
        });
        *last = next;
        totp::code_at(seed, next * 30, &TotpConfig::default())
    }

    /// An access token for an application with these permissions.
    fn token(&mut self, site: &Site, client: &str, scope: &str) -> Result<String, String> {
        let to = self.open(site, &page_of(client, "http://localhost:9/cb", scope))?;
        let code = between(&to, "code=", "&");
        let exchange = format!(
            "grant_type=authorization_code&client_id={client}&code={code}\
             &redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
             &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        );
        let tokens = self.send(site, "POST", "/token", &exchange).json();
        Ok(tokens["access_token"].as_str().unwrap().to_string())
    }

    /// What the application that only knows SAML hears: whose address, and which certificate
    /// belongs to the key that has signed it.
    fn statement(&mut self, site: &Site) -> Result<(String, String), String> {
        let request = AuthnRequest {
            id: format!("_{}", unique()),
            issuer: ENTITY.into(),
            answer_to: None,
            destination: None,
            force: false,
            passive: false,
            name_format: None,
            contexts: Vec::new(),
        };
        let request = url::form_urlencoded::byte_serialize(request.for_address().as_bytes())
            .collect::<String>();
        let to = self.open(site, &format!("/saml/old/sso?SAMLRequest={request}"))?;
        let path = to.split_once("/saml/").expect("IAMS itself").1;
        let page = self.send(site, "GET", &format!("/saml/{path}"), "");
        let Some((_, answer)) = page.body.split_once("name=\"SAMLResponse\" value=\"") else {
            return Err(page.body);
        };
        let answer = answer.split('"').next().unwrap();
        let answer = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, answer);
        let answer = String::from_utf8(answer.unwrap()).unwrap();
        let said = |name: &str| {
            let (_, rest) = answer.split_once(&format!("{name}>")).expect(&answer);
            rest.split('<').next().unwrap().to_string()
        };
        assert!(answer.contains("status:Success"), "{answer}");
        Ok((said("AttributeValue"), said("X509Certificate")))
    }
}

const ENTITY: &str = "https://old.acme.example/metadata";

/// The first page of a sign-in.
fn page_of(client: &str, uri: &str, scope: &str) -> String {
    let uri = uri.replace(':', "%3A").replace('/', "%2F");
    format!(
        "/authorize?response_type=code&client_id={client}&redirect_uri={uri}\
         &scope=openid%20{scope}&code_challenge_method=S256\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )
}

/// What a monitoring system reads at this port.
fn number(port: u16, name: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        stream,
        "GET /metrics HTTP/1.1\r\nhost: monitoring\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    between(&text, &format!("\n{name} "), "\n").into()
}

/// One more of these machines, with its own addresses, two machines in front and a place for its
/// audit log. Returns where the two show their numbers.
fn switch_on(site: &mut Site, collector: &Collector, name: &str, console: &str) -> [u16; 2] {
    let [bind, numbers, other_bind, others] = std::array::from_fn(|_| free_port());
    site.sections += &format!(
        "[console]\nbind = \"127.0.0.1:{bind}\"\nurl = \"{console}\"\n\
         [metrics]\nbind = \"127.0.0.1:{numbers}\"\n"
    );
    site.split_in_two();
    let second = fs::read_to_string(site.path("second/front.toml")).unwrap();
    let binds = format!(
        "console_bind = \"127.0.0.1:{other_bind}\"\nmetrics_bind = \"127.0.0.1:{others}\"\n"
    );
    site.file("second/front.toml", format!("{second}\n{binds}"));
    collector.is_named_by(site, name);
    [numbers, others]
}

/// The machines in front get to know the key that the one behind them has now.
fn connect(site: &Site) {
    let key = site.link_key(&site.data().join("link.key"));
    for folder in ["front", "second"] {
        let name = format!("{folder}/front.toml");
        let file = fs::read_to_string(site.path(&name)).unwrap();
        let before = between(&file, "back_key = \"", "\"").to_string();
        site.file(&name, file.replace(&before, &key));
    }
}

/// An operator lets this one join the others, and the machines in front of it start.
fn join(all: &Several, other: &Site, site: &Site) -> Running {
    let mut back = site.launch();
    back.says(WAITS);
    let (ok, said) = all.say(other, "add", &[&key_of(site)]);
    assert!(ok, "{said}");
    back.is_ready("waiting for the machine in front");
    connect(site);
    let mut front = site.launch_front("front");
    front.is_ready("IAMS listening");
    let mut second = site.launch_front("second");
    second.is_ready("IAMS listening");
    front.front = Some(second.into());
    back.front = Some(front.into());
    back
}

/// How many mails say that. One can say several things that have happened at once.
fn mails(inbox: &Inbox, what: &str) -> usize {
    let inbox = inbox.lock().unwrap();
    let says = |m: &&String| m.replace("=\n", "").contains(what);
    inbox.iter().filter(says).count()
}

#[test]
fn all_protections_work_together_on_several_machines() {
    let (smtp, inbox) = mail_server();
    let Some(mut all) = Several::new() else {
        return;
    };
    let (shop_port, heard) = application(&["200 OK"; 8]);
    let console = format!("http://localhost:{}", free_port());
    let server = format!("trusted_proxies = [\"127.0.0.1\"]\napp_ports = [{shop_port}]");
    let mut one = Site::new(&server, "");
    one.folder("lists");
    let list = one.list("lists/pwned.list", &[LEAKED]);
    all.sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{}\"\n\
         [security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\nrate_limit_burst = 500\n\
         breached_passwords_file = {list:?}\nsession_max_secs = 3600\nbait = true\n\
         admin_require_approval = true\n{}security_contacts = [\"it@acme.example\"]\n\
         [operators]\nkeys = [\"{}\"]\ninstances = true\nadministrators = true\n",
        all.schema,
        email(smtp),
        all.operator.public(),
    );
    one.sections.clone_from(&all.sections);
    one.env.insert("DB".into(), all.url.clone());
    let made = Command::new(env!("CARGO_BIN_EXE_iams"))
        .args(["new-provisioning-token", "hr"])
        .output();
    let made = String::from_utf8(made.unwrap().stdout).unwrap();
    let hr = between(&made, "token = ", " ").to_string();
    let source = &made[made.find("[[tenants.provisioning]]").unwrap()..];
    let people = ["helen", "greg", "bob", "carol"].map(|name| {
        let is_admin = ["helen", "greg"].contains(&name);
        let role = if is_admin { "\"staff\"" } else { "" };
        format!(
            "[[tenants.users]]\nusername = \"{name}\"\nemail = \"{name}@acme.example\"\n\
             password_hash = {}\nroles = [{role}]\n",
            plain_hash(PASSWORD)
        )
    });
    one.more = format!(
        "[[tenants.roles]]\nname = \"staff\"\npermissions = [\"iams:*\"]\n{}{}\
         [[tenants.clients]]\nclient_id = \"console\"\nname = \"Console\"\n\
         redirect_uris = [\"http://localhost:9/cb\"]\nscopes = [\"openid\", \"iams:admin\"]\n\
         [[tenants.clients]]\nclient_id = \"old\"\nname = \"Old\"\n\
         redirect_uris = [\"https://old.acme.example/acs\"]\n\
         saml = {{ entity_id = \"{ENTITY}\", attributes = {{ mail = \"email\" }} }}\n\
         [[tenants.policies]]\nname = \"Only from here\"\nfor.applications = [\"old\"]\n\
         require.networks = [\"127.0.0.0/8\"]\n{}",
        people.join(""),
        shop(shop_port),
        source.replace("example.com", "acme.example"),
    );
    let mut collector = Collector::new();
    let numbers_of_one = switch_on(&mut one, &collector, "one", &console);
    collector.config += &Collector::entry_of(&one);
    let mut outside = collector.start();

    // The first instance, and the administrators that the operators know of.
    let first = one.start();
    first.says("2 of 2 administrators don't have the approval");
    first.stop();
    let (ok, said) = all.approve(&one, &["administrators", "--accept"]);
    assert!(ok && said.contains("have approved 2 account(s)"), "{said}");
    let first = one.start();

    // The second one has nothing but its settings, and gets its keys from the first.
    let mut two = empty_one(&one, &all.sections);
    (two.server, two.more) = (one.server.clone(), one.more.clone());
    let numbers_of_two = switch_on(&mut two, &collector, "two", &console);
    let second = join(&all, &one, &two);
    end(outside);
    collector.config += &Collector::entry_of(&two);
    outside = collector.start();
    let numbers = || [numbers_of_one, numbers_of_two].concat().into_iter();

    // Alice signs in once. Everything that she opens afterwards may be anywhere.
    let mut alice = Person::new("alice", &inbox);
    let token = alice.token(&one, "app", "iams:account").unwrap();
    assert!(soon_in(|| takes(&two, &token).then_some(true)));
    let shop = page_of("shop", &format!("http://localhost:{shop_port}/cb"), "");
    assert!(alice.open(&two, &shop).unwrap().contains("code="));
    let (mail, certificate) = alice.statement(&two).unwrap();
    assert_eq!(mail, "alice@acme.example");
    assert_eq!(alice.statement(&one).unwrap(), (mail, certificate.clone()));
    for site in [&one, &two] {
        let metadata = site.send("GET", "/saml/old/metadata", "", "");
        assert!(metadata.body.contains(&certificate), "{}", metadata.body);
    }
    // From elsewhere, the policy says no to everybody, and both know it.
    for site in [&one, &two] {
        let mut alice = Person::new("alice", &inbox);
        alice.from = "x-forwarded-for: 198.51.100.9\r\n";
        let refused = alice.statement(site).unwrap_err();
        assert!(refused.contains("Only from here"), "{refused}");
    }

    // Two administrators, each with a second factor and at another machine.
    let [mut helen, mut greg] = ["helen", "greg"].map(|name| Person::new(name, &inbox));
    for who in [&mut helen, &mut greg] {
        who.adds_an_app(&one);
    }
    let mut helens = helen;
    let helen = helens.token(&one, "console", "iams:admin:users").unwrap();
    let greg = greg.token(&two, "console", "iams:admin:users").unwrap();
    let as_admin = |site: &Site, token: &str, method: &str, path: &str, body: &Value| {
        let json = "content-type: application/json\r\n";
        let headers = format!("{json}authorization: Bearer {token}\r\n");
        site.send(
            method,
            &format!("/admin/v1{path}"),
            &headers,
            &body.to_string(),
        )
    };
    let both = |method: &str, path: &str, body: &Value| {
        let asked = as_admin(&one, &helen, method, path, body);
        assert!(asked.head.starts_with("http/1.1 202"), "{}", asked.body);
        let id = asked.json()["request"]["id"].as_str().unwrap().to_string();
        let approve = format!("/approvals/{id}/approve");
        let done = as_admin(&two, &greg, "POST", &approve, &json!({}));
        assert!(done.ok(), "{} {}", done.head, done.body);
    };
    let users = as_admin(&one, &helen, "GET", "/users", &json!({})).json();
    let mut users = users.as_array().unwrap().iter();
    let bobs = users.find(|u| u["username"] == "bob").unwrap()["id"].clone();
    let bobs = bobs.as_str().unwrap();
    let address = json!({ "email": "bob@sales.acme.example" });
    both("PUT", &format!("/users/{bobs}/email"), &address);
    let path = format!("/users/{bobs}/provisioned-by");
    let done = as_admin(&one, &helen, "PUT", &path, &json!({ "source": "hr" }));
    assert!(done.ok(), "{}", done.body);

    // Bob works at one machine and is dismissed at the other.
    let mut bob = Person::new("bob", &inbox);
    let his = bob.token(&one, "app", "iams:account").unwrap();
    assert!(bob.open(&two, &shop).unwrap().contains("code="));
    assert_eq!(bob.statement(&one).unwrap().0, "bob@sales.acme.example");
    let sql = |statement: String| sql(&all.url, &statement).unwrap();
    let schema = &all.schema;
    let may = sql(format!(
        "SELECT data->>'allowed_scopes' FROM {schema}.clients WHERE data->>'client_id' = 'old'"
    ));
    assert_eq!(may, "[\"openid\"]");
    sql(format!(
        "CREATE TABLE {schema}.kept AS SELECT id, data FROM {schema}.users"
    ));
    let left = json!({ "Operations": [{ "op": "replace", "path": "active", "value": false }] });
    let headers = format!("content-type: application/scim+json\r\nauthorization: Bearer {hr}\r\n");
    let path = format!("/scim/v2/Users/{bobs}");
    let left = two.send("PATCH", &path, &headers, &left.to_string());
    assert!(left.ok(), "{}", left.body);
    let told = wait_for("word at the shop", || {
        heard.lock().unwrap().first().cloned()
    });
    assert!(told.starts_with("logout_token="), "{told}");
    assert!(!takes(&two, &his));
    wait_for("word at the other one", || {
        (!takes(&one, &his)).then_some(())
    });
    wait_for("its key keeper", || {
        let mut events = one.events().into_iter();
        let heard = events.find(|e| {
            let changes = e["details"]["changes"].as_str();
            e["action"] == "record.signed_elsewhere"
                && e["target"] == bobs
                && changes.is_some_and(|changes| changes.contains("disabled"))
        });
        heard.map(drop)
    });
    // Not even with the record that he had before, which IAMS has signed itself.
    sql(format!(
        "UPDATE {schema}.users u SET data = jsonb_set(k.data, '{{version}}', to_jsonb(u.version)) \
         FROM {schema}.kept k WHERE k.id = u.id AND u.id = '{bobs}'"
    ));
    for site in [&one, &two] {
        assert!(!takes(site, &his));
        assert!(bob.statement(site).is_err());
        let mut elsewhere = Person::new("bob", &inbox);
        // The first time, this puts right what the database has.
        let refused = elsewhere.token(site, "app", "").unwrap_err();
        let says = [WRONG, "start again"]
            .iter()
            .any(|says| refused.contains(says));
        assert!(says, "{refused}");
    }
    // Nobody has missed anything, and whoever has started twice is still one.
    wait_for("numbers", || {
        let mut numbers =
            numbers().map(|at| ["", "_behind"].map(|n| number(at, &format!("iams_instances{n}"))));
        numbers.all(|n| n == ["2", "0"]).then_some(())
    });

    // Somebody tries passwords at all four machines. Everybody knows, and one of them says it.
    for n in 0..30 {
        let site = if n % 4 < 2 { &one } else { &two };
        assert!(site.guess(n).body.contains(WRONG));
    }
    wait_for("the alarm of all four", || {
        numbers()
            .all(|at| number(at, "iams_under_attack") == "1")
            .then_some(())
    });
    assert_eq!(alice.statement(&two).unwrap().0, "alice@acme.example");
    // They find a secret that was made at one machine, and use it at another one.
    let (ok, decoy) = one.run(&["decoy", "secret", "--place", "old-wiki"]);
    assert!(ok, "{decoy}");
    let login = format!(
        "grant_type=refresh_token&client_id=app&client_secret={}",
        decoy.trim()
    );
    let refused = two.send("POST", "/token", FORM, &login);
    assert!(refused.head.starts_with("http/1.1 401"), "{}", refused.head);
    let reported = [
        "wrong passwords for 30 accounts",
        "It was left at: old-wiki",
    ];
    for what in reported {
        wait_for(what, || (mails(&inbox, what) > 0).then_some(()));
    }
    for (site, name) in [(&one, "one"), (&two, "two")] {
        assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
        collector.has_all(name, site);
    }
    assert_eq!(reported.map(|what| mails(&inbox, what)), [1, 1]);

    // Somebody is in the server of the first one. Nobody can let anybody in any more, at neither.
    first.stop();
    let since = now();
    there_was_an_alarm(&one, since);
    let first = one.start();
    wait_for("word of it", || {
        (two.count("system.keeper_alarm_elsewhere", "denied") == 1).then_some(())
    });
    for (site, token) in [(&one, &helen), (&two, &greg)] {
        let refused = as_admin(site, token, "POST", "/users", &json!({ "username": "eve" }));
        assert_eq!(refused.json()["error"], "on_hold", "{}", refused.body);
    }
    // Whoever types a password there now has given it away. Only that machine knows who did, and
    // the collector.
    let mut carol = Person::new("carol", &inbox);
    carol.token(&one, "app", "iams:account").unwrap();
    assert_eq!(alice.statement(&one).unwrap().0, "alice@acme.example");
    collector.has_all("one", &one);

    // So the other machine gets a new master key, which makes the old one worthless everywhere.
    // Nobody has to go to the first one for its audit log.
    first.stop();
    second.stop();
    let since = jiff::Timestamp::from_second(since.try_into().unwrap())
        .unwrap()
        .to_string();
    let log = two.file("one.jsonl", collector.has_all("one", &one));
    let replace = [
        "replace-master-key",
        "--intruder-since",
        &since,
        "--log",
        log.to_str().unwrap(),
    ];
    let (ok, said) = all.approve(&two, &replace);
    assert!(ok && said.contains("has a new master key"), "{said}");
    for what in [
        "account \"carol\"",
        "iams collector instance",
        "iams link-key",
        "shows the new ones: \"Old\"",
    ] {
        assert!(said.contains(what), "{what}: {said}");
    }

    // It says what there is to do. Both are new at the collector, which keeps what it had.
    end(outside);
    for (site, name) in [(&mut one, "one"), (&mut two, "two")] {
        let (before, after) = (
            format!("instance = \"{name}\""),
            format!("instance = \"new-{name}\""),
        );
        site.sections = site.sections.replace(&before, &after);
    }
    collector.config += &Collector::entry_of(&two);
    let outside = collector.start();
    connect(&two);
    let second = two.start();
    let first = join(&all, &two, &one);
    end(outside);
    collector.config += &Collector::entry_of(&one);
    let outside = collector.start();

    // Nothing from before counts, and whoever is still there goes on at both.
    for site in [&one, &two] {
        assert!(!takes(site, &token) && !takes(site, &his));
        for name in ["bob", "carol"] {
            let refused = Person::new(name, &inbox).token(site, "app", "");
            assert!(refused.unwrap_err().contains(WRONG), "{name}");
        }
    }
    let mut alice = Person::new("alice", &inbox);
    let token = alice.token(&two, "app", "iams:account").unwrap();
    assert!(soon_in(|| takes(&one, &token).then_some(true)));
    let (mail, new) = alice.statement(&one).unwrap();
    assert!(mail == "alice@acme.example" && new != certificate);
    assert_eq!(alice.statement(&two).unwrap(), (mail, new));
    let helen = {
        let mut again = Person::new("helen", &inbox);
        again.app = helens.app.take();
        again.token(&one, "console", "iams:admin:users").unwrap()
    };
    let made = as_admin(
        &one,
        &helen,
        "POST",
        "/users",
        &json!({ "username": "dana" }),
    );
    assert!(made.head.starts_with("http/1.1 201"), "{}", made.body);
    wait_for("numbers", || {
        let mut numbers =
            numbers().map(|at| ["", "_behind"].map(|n| number(at, &format!("iams_instances{n}"))));
        numbers.all(|n| n == ["2", "0"]).then_some(())
    });
    first.stop();
    second.stop();
    for (site, name) in [(&one, "one"), (&two, "two")] {
        let (ok, said) = site.run(&["audit", "verify"]);
        assert!(ok && !said.contains("without the operators"), "{said}");
        collector.has_all(&format!("new-{name}"), site);
        for name in [name, &format!("new-{name}")] {
            let (ok, said) = collector.read(name);
            let remarks = collector.site.said.lock().unwrap();
            assert!(ok, "{name}: {remarks} {said}");
        }
        for what in [
            "system.keeper_alarm",
            "system.instance_behind",
            "system.record_refused",
        ] {
            assert_eq!(site.count(what, "denied"), 0, "{what}");
        }
    }
    end(outside);
    all.end();
    iams_core::conformance::observed("pg-together");
}
