//! What a front machine gets to see of the configuration file.
//!
//! It has the hashes of passwords in it, says who the administrators are, where the
//! database is and where the keys come from. A server on the same machine is confined
//! before anybody can reach it, and never looks again. A front machine may be somebody
//! else's by the time it asks.

use serde_json::{Map, Value, json};

use crate::config::StorageConfig;

/// What a server needs. These sections have nothing in them that would help somebody
/// who has the front machine.
const SEEN: &[(&str, &[&str])] = &[
    (
        "server",
        &[
            "issuer",
            "bind",
            "admin_bind",
            "admin_url",
            "trusted_proxies",
            "managed_device_header",
            "isolation",
            "app_ports",
            "leave_secs",
        ],
    ),
    (
        "security",
        &[
            "access_token_ttl_secs",
            "id_token_ttl_secs",
            "refresh_token_ttl_secs",
            "password_recheck_secs",
            "code_ttl_secs",
            "login_ttl_secs",
            "step_up_max_age_secs",
            "admin_require_mfa",
            "admin_session_max_age_secs",
            "admin_require_passkey",
            "admin_require_dpop",
            "admin_require_approval",
            "admin_role_max_hours",
            "admin_same_network",
            "localhost_codes",
            "admin_idle_max_secs",
            "session_max_secs",
            "session_idle_secs",
            "session_same_network",
            "admin_changes_per_hour",
            "login_min_response_ms",
            "rate_limit_per_minute",
            "rate_limit_burst",
            "max_attempts_per_login",
            "lockout_max_failures",
            "lockout_secs",
            "new_browser_code",
            "new_sign_in_method_wait_secs",
            "attack_accounts",
            "bait",
            "sign_ins_since",
            "alarm_hold_secs",
            "alarms_since",
            "unused_accounts_days",
            "passkeys",
            "password_min_length",
            "breached_passwords",
            "argon2_memory_kib",
            "argon2_iterations",
            "argon2_parallelism",
        ],
    ),
    ("storage", &["backend", "max_connections"]),
    ("email", &["sign_in_alerts", "time_zone"]),
    ("metrics", &["bind"]),
    ("console", &["bind", "url"]),
    ("tenants", &["slug", "name"]),
];

/// What stays here. Whoever adds a setting has to decide where it belongs.
#[cfg(test)]
const KEPT: &[(&str, &[&str])] = &[
    ("", &["backup", "back", "audit_collector", "operators"]),
    (
        "server",
        &[
            "data_dir",
            "master_key",
            "master_key_command",
            "keeper_key",
            "scan_errands",
            "keeper_quorum",
            "signing_agent",
            "signing_key",
            "signing_alg",
            "audit_fsync",
            "isolation_read",
        ],
    ),
    (
        "security",
        &[
            "breached_passwords_url",
            "breached_passwords_file",
            "stop_after_alarm",
        ],
    ),
    ("storage", &["database_url_env", "schema", "only_instance"]),
    (
        "email",
        &[
            "smtp_host",
            "smtp_port",
            "security",
            "username",
            "password_env",
            "from",
            "security_contacts",
            "audit_log_mail_days",
        ],
    ),
    ("metrics", &["token_env"]),
    (
        "tenants",
        &["roles", "users", "clients", "provisioning", "policies"],
    ),
];

fn only(section: &Value, seen: &[&str]) -> Map<String, Value> {
    let known = section.as_object().into_iter().flatten();
    let known = known.filter(|(name, _)| seen.contains(&name.as_str()));
    known.map(|(n, v)| (n.clone(), v.clone())).collect()
}

/// The part of this configuration file (TOML) that each of so many front machines gets.
pub fn of(file: &str, fronts: usize) -> Result<Value, toml::de::Error> {
    let all: Map<String, Value> = toml::from_str(file)?;
    let mut view = Map::new();
    for (name, seen) in SEEN {
        let Some(section) = all.get(*name) else {
            continue;
        };
        let part = match section {
            Value::Array(several) => several.iter().map(|one| only(one, seen)).collect(),
            one => Value::Object(only(one, seen)),
        };
        view.insert((*name).into(), part);
    }
    // Whether there is a list matters there, but not which one.
    let has_list = all
        .get("security")
        .is_some_and(|s| s.get("breached_passwords_file").is_some());
    if has_list && let Some(Value::Object(security)) = view.get_mut("security") {
        security.insert("breached_passwords".into(), json!("online"));
    }
    // Each of them decides for itself which requests may ask the database next. Together they
    // must not ask for more than it answers at the same time, or all would wait in one queue.
    if fronts > 1
        && let Some(Value::Object(storage)) = view.get_mut("storage")
    {
        let all = storage.get("max_connections").and_then(Value::as_u64);
        let all = all.unwrap_or(StorageConfig::default().max_connections.into());
        let share = all / u64::try_from(fronts).unwrap_or(1);
        storage.insert("max_connections".into(), json!(share.max(1)));
    }
    // Nobody there sends mail, but it has to look as if.
    if let Some(Value::Object(email)) = view.get_mut("email") {
        email.insert("smtp_host".into(), json!("on-the-back-machine"));
        email.insert("from".into(), json!("nobody@localhost"));
    }
    Ok(Value::Object(view))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::config::{Backend, BreachedPasswordsMode, Config};

    /// The names that serde would have expected instead of a wrong one.
    fn settings(section: &str, with: &str) -> BTreeSet<String> {
        let text = match section {
            "" => "no_such_setting = 1\n[server]\nissuer = \"https://id.example.com\"".to_string(),
            "tenants" => format!("[[tenants]]\n{with}\nno_such_setting = 1"),
            _ => format!("[{section}]\n{with}\nno_such_setting = 1"),
        };
        let error = Config::parse(&text).unwrap_err().to_string();
        let (_, names) = error.split_once("`, expected ").expect(&error);
        let names = names.lines().next().unwrap();
        let names = names.split('`').skip(1).step_by(2);
        names.map(String::from).collect()
    }

    /// A new one must not get there because nobody has thought of it, and not be
    /// missing there, either.
    #[test]
    fn somebody_has_decided_about_every_setting() {
        let sections: BTreeSet<_> = SEEN.iter().map(|(name, _)| (*name).to_string()).collect();
        let kept = |section: &str| {
            let here = KEPT.iter().filter(|(name, _)| *name == section);
            here.flat_map(|(_, names)| names.iter().map(|n| (*n).to_string()))
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(settings("", ""), &sections | &kept(""));
        for (section, seen) in SEEN {
            let seen: BTreeSet<_> = seen.iter().map(|n| (*n).to_string()).collect();
            assert!(seen.is_disjoint(&kept(section)));
            assert_eq!(settings(section, ""), &seen | &kept(section), "{section}");
        }
    }

    const FILE: &str = r#"
        [server]
        issuer = "https://id.example.com"
        bind = "0.0.0.0:8443"
        data_dir = "/var/lib/secret-place"
        master_key_command = ["/usr/bin/secret-kms"]
        keeper_key = "/var/lib/secret-keeper"
        scan_errands = true
        keeper_quorum = false
        isolation = "require"

        [back]
        listen = "10.0.0.5:7443"
        front = "iams-link:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

        [security]
        breached_passwords = "off"
        breached_passwords_file = "/var/lib/secret-list"
        rate_limit_per_minute = 7

        [storage]
        backend = "postgres"
        database_url_env = "SECRET_URL"

        [email]
        smtp_host = "secret.example.com"
        username = "secret-user"
        from = "secret@example.com"
        security_contacts = ["secret-contact@example.com"]
        sign_in_alerts = "off"
        time_zone = "Australia/Sydney"

        [metrics]
        bind = "127.0.0.1:9000"
        token_env = "SECRET_TOKEN"

        [backup]
        recovery_keys = ["secret"]

        [[tenants]]
        slug = "acme"
        name = "Acme"

        [[tenants.users]]
        username = "secret-administrator"
        password_hash = "$argon2id$secret"
    "#;

    #[test]
    fn a_front_machine_sees_no_secrets_and_the_same_rules() {
        let view = of(FILE, 1).unwrap();
        let text = view.to_string();
        assert!(!text.to_lowercase().contains("secret"), "{text}");
        let cfg = Config::from_view(view).unwrap();
        assert_eq!(cfg.server.issuer, "https://id.example.com");
        assert_eq!(cfg.server.bind.port(), 8443);
        assert!(!cfg.server.scan_errands);
        assert!(!cfg.server.keeper_quorum);
        assert_eq!(cfg.security.rate_limit_per_minute, 7);
        assert_eq!(cfg.storage.backend, Backend::Postgres);
        // There is one, wherever it is.
        assert_eq!(
            cfg.security.breached_passwords,
            BreachedPasswordsMode::Online
        );
        let email = cfg.email.unwrap();
        assert_eq!(email.time_zone, "Australia/Sydney");
        assert_eq!(cfg.tenants[0].slug, "acme");
        assert!(cfg.back.is_none() && cfg.backup.is_none());

        let small = of("[server]\nissuer = \"https://id.example.com\"", 1).unwrap();
        let cfg = Config::from_view(small).unwrap();
        assert!(cfg.email.is_none() && cfg.metrics.is_none() && cfg.console.is_none());
    }

    #[test]
    fn several_front_machines_share_the_database() {
        let share = |file: &str, fronts| {
            let cfg = Config::from_view(of(file, fronts).unwrap()).unwrap();
            cfg.storage.max_connections
        };
        let most = |n| {
            FILE.replace(
                "database_url_env",
                &format!("max_connections = {n}\ndatabase_url_env"),
            )
        };
        assert_eq!((share(FILE, 1), share(FILE, 2)), (10, 5));
        assert_eq!((share(&most(50), 1), share(&most(50), 3)), (50, 16));
        assert_eq!(share(&most(3), 8), 1, "without any, it could do nothing");
    }
}
