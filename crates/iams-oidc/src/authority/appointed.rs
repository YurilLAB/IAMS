//! Administrators whom enough operators have approved.
//!
//! Whoever has the master key can sign any account, and with that make anybody an
//! administrator. With `[operators] administrators = true` that is worth nothing: a role for
//! administrators counts only together with the signatures of as many operators as it takes,
//! three of five for example. They make them on computers of their own, for this person, this
//! role and this end, and the signatures stay with the account. Everybody who reads it can
//! check them, and nobody can make them who has all that is on the machines of IAMS.
//!
//! It takes new ones for more power in the same role, for another end, and for getting the
//! role back after it was taken away. Getting into the account of somebody who is an
//! administrator already, by way of another one, takes the operators as well: that would be
//! a new administrator by another name.
//!
//! Taking a role away, or disabling an account, takes nobody. That can't wait.

use std::collections::BTreeSet;

use iams_core::model::{Opening, Role, User};
use iams_core::{Permission, RoleId, TenantId, UserId, rbac};
use iams_crypto::operator::{self, OperatorKey, Signed};
use iams_crypto::{b64, random};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// How everything begins as text that operators are asked to approve.
pub const REQUEST: &str = "iams_request_";
/// So long a request to operators is good for.
pub const GOOD_FOR_SECS: u64 = 24 * 60 * 60;
/// Clocks of two machines are never quite the same.
pub const LEEWAY_SECS: u64 = 5 * 60;

/// Somebody who is to be an administrator, or to stay one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Appointment {
    /// Short name of the organisation.
    pub organisation: String,
    /// Which one that is.
    pub tenant: TenantId,
    /// Who.
    pub user: UserId,
    /// What they sign in with.
    pub username: String,
    /// Where their mail goes.
    pub email: Option<String>,
    /// Which role.
    pub role: RoleId,
    /// What that is called.
    pub role_name: String,
    /// What it allows in IAMS itself.
    pub permissions: BTreeSet<Permission>,
    /// When it ends, as Unix time.
    pub until: Option<u64>,
}

impl Appointment {
    /// That `user` has `role`, for as long as the account says.
    pub fn of(user: &User, role: &Role, organisation: &str) -> Self {
        Self {
            organisation: organisation.into(),
            tenant: user.tenant_id,
            user: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            role: role.id,
            role_name: role.name.clone(),
            permissions: rbac::for_admins(role).cloned().collect(),
            until: user.role_ends.get(&role.id).copied(),
        }
    }

    /// Whether this is about `user` having `role` as both are now. The mail may go somewhere
    /// else since then.
    fn is_for(&self, user: &User, role: &Role) -> bool {
        let is_covered = |p: &Permission| self.permissions.iter().any(|own| own.covers(p));
        let ends_in_time = match (self.until, user.role_ends.get(&role.id)) {
            (None, _) => true,
            (Some(end), Some(is)) => *is <= end,
            (Some(_), None) => false,
        };
        (self.tenant, self.tenant, self.user, self.role)
            == (user.tenant_id, role.tenant_id, user.id, role.id)
            && ends_in_time
            && rbac::for_admins(role).all(is_covered)
    }
}

/// What operators approve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Matter {
    /// These may be administrators.
    Administrators(Vec<Appointment>),
    /// Somebody changes the account of an administrator so that others can get into it.
    Account {
        /// Short name of the organisation.
        organisation: String,
        /// Whose account.
        user: UserId,
        /// What they sign in with.
        username: String,
        /// What becomes of it.
        change: Opening,
    },
}

/// What operators see and sign, as text. It has nothing in common with what they approve for a
/// command, so neither can be taken for the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Appointing {
    /// The address of the installation.
    pub issuer: String,
    /// Unix time.
    pub at: u64,
    /// No two are the same.
    pub nonce: String,
    /// The administrator who asks. Nothing if it is somebody at the machine.
    pub asked_by: Option<String>,
    /// What it is about.
    pub approve: Matter,
}

impl Appointing {
    /// A new request.
    pub fn new(issuer: &str, at: u64, asked_by: Option<String>, approve: Matter) -> Self {
        Self {
            issuer: issuer.into(),
            at,
            nonce: b64::encode(*random::bytes::<16>()),
            asked_by,
            approve,
        }
    }

    /// As it goes to the operators.
    pub fn text(&self) -> String {
        let json = serde_json::to_vec(self).expect("nothing in it can fail");
        format!("{REQUEST}{}", b64::encode(json))
    }

    /// Read that. Nothing if it is something else.
    pub fn read(text: &str) -> Option<Self> {
        let json = text.trim().strip_prefix(REQUEST).and_then(b64::decode)?;
        serde_json::from_slice(&json).ok()
    }

    /// Whether somebody can still approve it then.
    pub fn is_good_at(&self, now: u64) -> Result<(), String> {
        if self.at > now.saturating_add(LEEWAY_SECS) {
            return Err("the request is from a time to come; are both clocks right?".into());
        }
        if now >= self.at.saturating_add(GOOD_FOR_SECS) {
            return Err("the request is more than a day old; ask again".into());
        }
        Ok(())
    }

    /// Who may be an administrator then.
    pub fn appointments(&self) -> &[Appointment] {
        match &self.approve {
            Matter::Administrators(all) => all,
            Matter::Account { .. } => &[],
        }
    }
}

/// Whose approval it takes to be an administrator: public halves of keys that aren't on any
/// machine of IAMS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Appointers {
    #[serde(serialize_with = "as_text", deserialize_with = "from_text")]
    keys: BTreeSet<OperatorKey>,
    needed: usize,
    issuer: String,
}

fn as_text<S: Serializer>(keys: &BTreeSet<OperatorKey>, to: S) -> Result<S::Ok, S::Error> {
    to.collect_seq(keys.iter().map(ToString::to_string))
}

fn from_text<'de, D: Deserializer<'de>>(from: D) -> Result<BTreeSet<OperatorKey>, D::Error> {
    let keys = Vec::<String>::deserialize(from)?;
    let keys = keys.iter().map(|key| key.parse());
    keys.collect::<Result<_, String>>()
        .map_err(serde::de::Error::custom)
}

impl Appointers {
    /// `needed` of these, and at least one, for the installation at the address `issuer`.
    pub fn new(keys: BTreeSet<OperatorKey>, needed: usize, issuer: &str) -> Self {
        Self {
            keys,
            needed: needed.max(1),
            issuer: issuer.into(),
        }
    }

    /// How many it takes.
    pub fn needed(&self) -> usize {
        self.needed
    }

    /// What the keys are called.
    pub fn names(&self) -> Vec<String> {
        self.keys.iter().map(OperatorKey::name).collect()
    }

    /// The names of those who have signed `request`. Fails if somebody else has, or if there
    /// are too few of them.
    pub fn have_approved(
        &self,
        request: &str,
        signatures: &[String],
    ) -> Result<Vec<String>, String> {
        let mut by = BTreeSet::new();
        for signature in signatures {
            match operator::signed_by(&self.keys, request.as_bytes(), signature) {
                Signed::By(key) => drop(by.insert(key.name())),
                Signed::Wrongly(name) => return Err(format!("the signature of {name} is wrong")),
                Signed::ByStranger(name) => {
                    return Err(format!("{} is no operator here", name.escape_debug()));
                }
            }
        }
        let by: Vec<_> = by.into_iter().collect();
        if by.len() < self.needed {
            return Err(format!(
                "{} of {} operators have approved this{}",
                by.len(),
                self.needed,
                match by.is_empty() {
                    true => String::new(),
                    false => format!(" ({})", by.join(", ")),
                }
            ));
        }
        Ok(by)
    }

    /// The names of those operators who have approved that `user` has `role`. Whoever was one
    /// at that time and isn't any more doesn't count. Nothing that was asked for before
    /// `since` does: the role was taken away then. Nor does what they have approved for
    /// another installation: a copy to try things out on has the same accounts, with the same IDs.
    pub fn who_approved(&self, user: &User, role: &Role, since: u64) -> Vec<String> {
        let Some(kept) = user.appointments.get(&role.id) else {
            return Vec::new();
        };
        let mut parts = kept.split(' ');
        let request = parts.next().unwrap_or_default();
        let fits = |asked: Appointing| {
            asked.issuer == self.issuer
                && asked.at >= since
                && asked.appointments().iter().any(|a| a.is_for(user, role))
        };
        if !Appointing::read(request).is_some_and(fits) {
            return Vec::new();
        }
        let names = parts.filter_map(|signature| {
            match operator::signed_by(&self.keys, request.as_bytes(), signature) {
                Signed::By(key) => Some(key.name()),
                _ => None,
            }
        });
        names.collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// Whether enough of them have.
    pub fn have_appointed(&self, user: &User, role: &Role, since: u64) -> bool {
        self.who_approved(user, role, since).len() >= self.needed
    }

    /// The roles for administrators among `roles` that `user` has without enough operators
    /// having approved it.
    pub fn not_approved<'a>(
        &'a self,
        user: &'a User,
        roles: &'a [Role],
        since: impl Fn(RoleId) -> u64 + 'a,
    ) -> impl Iterator<Item = &'a Role> + 'a {
        roles.iter().filter(move |role| {
            user.roles.contains(&role.id)
                && rbac::is_for_admins(role)
                && !self.have_appointed(user, role, since(role.id))
        })
    }
}

/// What an account keeps of it.
pub fn to_keep(request: &str, signatures: &[String]) -> String {
    let mut kept = request.to_string();
    for signature in signatures {
        kept.push(' ');
        kept.push_str(signature);
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::model::Card;
    use iams_crypto::operator::OperatorSecret;

    const NOW: u64 = 1_800_000_000;
    const HERE: &str = "https://id.acme.example";

    fn helen() -> (User, Role) {
        let tenant = TenantId::generate();
        let names = ["iams:users:read", "iams:users:write", "docs:read"];
        let role = Role {
            id: RoleId::generate(),
            tenant_id: tenant,
            name: "helpdesk".into(),
            description: None,
            permissions: names.map(|p| Permission::parse(p).unwrap()).into(),
            created_at: NOW,
            card: Card::default(),
        };
        let mut user = User::new(tenant, "helen".into(), NOW);
        user.email = Some("helen@acme.example".into());
        user.give_role(role.id, None);
        (user, role)
    }

    fn asked(user: &User, role: &Role, at: u64) -> Appointing {
        let all = vec![Appointment::of(user, role, "acme")];
        Appointing::new(HERE, at, None, Matter::Administrators(all))
    }

    #[test]
    fn a_request_says_all_that_matters_and_can_be_read() {
        let (user, role) = helen();
        let request = asked(&user, &role, NOW);
        let text = request.text();
        assert_eq!(
            Appointing::read(&format!(" {text}\n")),
            Some(request.clone())
        );
        // What the role allows elsewhere is up to administrators.
        let names: Vec<_> = request.appointments()[0].permissions.iter().collect();
        let names: Vec<_> = names.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["iams:users:read", "iams:users:write"]);
        // Two for the same aren't the same, or one approval would count for both.
        assert_ne!(asked(&user, &role, NOW).text(), text);

        let of = |json: serde_json::Value| format!("{REQUEST}{}", b64::encode(json.to_string()));
        let good = serde_json::to_value(&request).unwrap();
        assert!(Appointing::read(&of(good.clone())).is_some());
        // An operator with an older program has to hear of whatever it doesn't know.
        let mut more = good.clone();
        more["and"] = "make mallory one".into();
        let mut inside = good.clone();
        inside["approve"]["administrators"][0]["and"] = "mallory".into();
        let mut less = good;
        less.as_object_mut().unwrap().remove("nonce");
        for wrong in [more, inside, less, serde_json::json!({})] {
            assert_eq!(Appointing::read(&of(wrong.clone())), None, "{wrong}");
        }
        for wrong in ["", REQUEST, "x", &text[1..], &text[..200]] {
            assert_eq!(Appointing::read(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_request_is_good_for_a_day() {
        let (user, role) = helen();
        let request = asked(&user, &role, NOW);
        for now in [NOW - LEEWAY_SECS, NOW, NOW + GOOD_FOR_SECS - 1] {
            assert_eq!(request.is_good_at(now), Ok(()), "{now}");
        }
        for now in [0, NOW - LEEWAY_SECS - 1, NOW + GOOD_FOR_SECS, u64::MAX] {
            assert!(request.is_good_at(now).is_err(), "{now}");
        }
        let never = Appointing {
            at: u64::MAX,
            ..request
        };
        assert!(never.is_good_at(NOW).is_err());
    }

    #[test]
    fn an_approval_is_for_one_person_and_one_role() {
        let (mut user, role) = helen();
        let operators: Vec<_> = (0..3).map(|_| OperatorSecret::generate()).collect();
        let keys = operators.iter().map(OperatorSecret::public).collect();
        let two = Appointers::new(keys, 2, HERE);
        let by = |many: usize, text: &str| {
            let each = operators[..many].iter();
            let each = each.map(|o| o.sign_by_name(text.as_bytes()));
            to_keep(text, &each.collect::<Vec<_>>())
        };
        let text = asked(&user, &role, NOW).text();
        let put = |user: &mut User, kept: String| {
            user.appointments.insert(role.id, kept);
        };
        assert!(!two.have_appointed(&user, &role, 0));
        for many in 0..=3 {
            put(&mut user, by(many, &text));
            assert_eq!(two.who_approved(&user, &role, 0).len(), many);
            assert_eq!(two.have_appointed(&user, &role, 0), many >= 2);
        }
        // The same one twice is one.
        let one = operators[0].sign_by_name(text.as_bytes());
        put(&mut user, to_keep(&text, &[one.clone(), one.clone()]));
        assert_eq!(two.who_approved(&user, &role, 0).len(), 1);
        assert!(two.have_approved(&text, &[one.clone(), one]).is_err());

        // A copy of the installation has the same IDs.
        let mut copy = asked(&user, &role, NOW);
        copy.issuer = "https://id.test.example".into();
        put(&mut user, by(3, &copy.text()));
        assert!(!two.have_appointed(&user, &role, 0));

        put(&mut user, by(2, &text));
        // Not from before the role was taken away.
        assert!(two.have_appointed(&user, &role, NOW));
        assert!(!two.have_appointed(&user, &role, NOW + 1));
        // They may have another address and another name by now. Everything else is somebody
        // else, or something else.
        let good: [fn(&mut User, &mut Role); 5] = [
            |u, _| u.email = None,
            |_, r| r.name = "first line".into(),
            |u, r| u.role_ends.extend([(r.id, NOW + 9)]),
            |_, r| drop(r.permissions.pop_last()),
            |_, r| {
                r.permissions
                    .insert(Permission::parse("docs:write").unwrap());
            },
        ];
        let bad: [fn(&mut User, &mut Role); 6] = [
            |u, _| u.id = UserId::generate(),
            |u, r| {
                let kept = u.appointments.remove(&r.id).unwrap();
                r.id = RoleId::generate();
                u.give_role(r.id, None);
                u.appointments.insert(r.id, kept);
            },
            |u, r| (u.tenant_id, r.tenant_id) = (TenantId::generate(), r.tenant_id),
            |_, r| r.tenant_id = TenantId::generate(),
            |_, r| r.permissions = [Permission::parse("iams:users:*").unwrap()].into(),
            |_, r| r.permissions = [Permission::parse("iams:roles:read").unwrap()].into(),
        ];
        for (is_good, changes) in [(true, &good[..]), (false, &bad[..])] {
            for (i, change) in changes.iter().enumerate() {
                let (mut user, mut role) = (user.clone(), role.clone());
                change(&mut user, &mut role);
                let counts = two.have_appointed(&user, &role, 0);
                assert_eq!(counts, is_good, "{is_good} {i}");
            }
        }
        // A role with an end ends then, and not later.
        user.role_ends.insert(role.id, NOW + 9);
        let text = asked(&user, &role, NOW).text();
        put(&mut user, by(2, &text));
        for (end, counts) in [(NOW + 8, true), (NOW + 9, true), (NOW + 10, false)] {
            user.role_ends.insert(role.id, end);
            assert_eq!(two.have_appointed(&user, &role, 0), counts, "{end}");
        }
        user.role_ends.clear();
        assert!(!two.have_appointed(&user, &role, 0));
        // It isn't about a role at all.
        let matter = Matter::Account {
            organisation: "acme".into(),
            user: user.id,
            username: user.username.clone(),
            change: Opening::MfaReset,
        };
        let text = Appointing::new(HERE, NOW, None, matter).text();
        put(&mut user, by(3, &text));
        assert!(!two.have_appointed(&user, &role, 0));
    }

    /// The server goes by the same people as the key keeper, which tells it.
    #[test]
    fn the_operators_can_be_told_to_another_process() {
        let keys: BTreeSet<_> = (0..3)
            .map(|_| OperatorSecret::generate().public())
            .collect();
        let two = Appointers::new(keys.clone(), 2, HERE);
        let json = serde_json::to_string(&two).unwrap();
        assert_eq!(serde_json::from_str::<Appointers>(&json).unwrap(), two);
        assert!(serde_json::from_str::<Appointers>(&json.replace("operator", "x")).is_err());
        assert_eq!((two.needed(), two.names().len()), (2, 3));
        // Nobody at all is never enough.
        let none = Appointers::new(keys, 0, HERE);
        assert_eq!(none.needed(), 1);
        assert!(none.have_approved("x", &[]).is_err());
    }
}
