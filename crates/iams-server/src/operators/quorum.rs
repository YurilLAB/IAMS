//! Experimental authorization for a single, independently provisioned role
//! grant. There is deliberately no production activation path yet.
pub mod collect;
mod evidence;
pub mod holds;
pub mod issuer;
pub mod journal;
pub mod membership;
pub mod order;
#[cfg(target_os = "linux")]
pub mod private;
mod question;
use question::Action;
pub use question::{Context, Question};
#[cfg(target_os = "linux")]
pub mod readiness;
pub mod receipt;
pub mod revoke;
#[cfg(target_os = "linux")]
pub mod signing;
#[cfg(target_os = "linux")]
pub(crate) mod wire;
pub use evidence::{Access, Snapshot};

use super::{MOST_OPERATORS, Operators};
use iams_core::{
    RoleId, TenantId, UserId,
    model::{Role, User},
};
use iams_crypto::{
    hash::sha256,
    keeper::{
        KeeperSecret,
        vote::{Ballot, Checkpoint, Roster, Vote},
    },
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Seek, Write},
};
use zeroize::Zeroizing;

type Digest = [u8; 32];
const TTL: u64 = 30;
const MAX_LOG: u64 = 8 * 1024 * 1024;
/// More than any entry in the journal of a voter takes.
const LONGEST_ENTRY: u64 = 32 * 1024;

/// The only outbound effect of the experimental grant. A fixed message
/// for the target's tenant-local security inbox, never a caller-supplied
/// address, URL or arbitrary text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub inbox: Digest,
    pub body: Digest,
}

impl Notice {
    fn derive(tenant: TenantId, target: UserId, role: RoleId, revision: u64) -> Self {
        let inbox = sha256(
            [
                b"iams security inbox v1\0".as_slice(),
                tenant.as_bytes(),
                target.as_bytes(),
            ]
            .concat(),
        );
        let body = sha256(
            [
                b"iams role added v1\0".as_slice(),
                &inbox,
                role.as_bytes(),
                &revision.to_be_bytes(),
            ]
            .concat(),
        );
        Self { inbox, body }
    }
}

/// Independently authenticated snapshot. Only digests and public IDs go to voters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub tenant: TenantId,
    pub actor: UserId,
    pub target: UserId,
    pub role: RoleId,
    pub role_digest: Digest,
    pub revision: u64,
    pub before: Digest,
    pub after: Digest,
    pub evidence: Digest,
    pub notice: Notice,
}

pub(crate) fn fingerprint(value: &impl Serialize) -> Option<Digest> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).ok()?);
    Some(sha256(&*bytes))
}

impl Grant {
    /// Derive the only allowed outcome from authoritative records. Never
    /// accept a caller-supplied replacement user.
    pub fn derive(
        actor: UserId,
        user: &User,
        role: &Role,
        evidence: Digest,
    ) -> Option<(Self, User)> {
        if actor == user.id
            || !user.is_active()
            || user.tenant_id != role.tenant_id
            || user.roles.contains(&role.id)
        {
            return None;
        }
        let mut next = user.clone();
        next.give_role(role.id, None);
        next.version = next.version.checked_add(1)?;
        Some((
            Self {
                tenant: user.tenant_id,
                actor,
                target: user.id,
                role: role.id,
                role_digest: fingerprint(role)?,
                revision: user.version,
                before: fingerprint(user)?,
                after: fingerprint(&next)?,
                evidence,
                notice: Notice::derive(user.tenant_id, user.id, role.id, user.version),
            },
            next,
        ))
    }
}

pub use iams_crypto::keeper::vote::Domain;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub domain: Domain,
    pub id: [u8; 16],
    pub grant: Grant,
    pub issued: u64,
    pub expires: u64,
}

impl Proposal {
    /// Fixed-width, big-endian fields. Operation and schema in the prefix.
    pub fn bytes(&self) -> Vec<u8> {
        let d = &self.domain;
        let g = &self.grant;
        [
            b"iams role grant v1\0".as_slice(),
            &d.cluster,
            &d.epoch.to_be_bytes(),
            &d.roster,
            &d.policy,
            &d.executor,
            &self.id,
            g.tenant.as_bytes(),
            g.actor.as_bytes(),
            g.target.as_bytes(),
            g.role.as_bytes(),
            &g.role_digest,
            &g.revision.to_be_bytes(),
            &g.before,
            &g.after,
            &g.evidence,
            &self.issued.to_be_bytes(),
            &self.expires.to_be_bytes(),
            &d.ordering,
            &g.notice.inbox,
            &g.notice.body,
        ]
        .concat()
    }
    pub fn ballot(&self) -> Ballot {
        Ballot {
            digest: sha256(self.bytes()),
            epoch: self.domain.epoch,
            expires: self.expires,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub intent: String,
    pub proposal: Proposal,
    pub approvals: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request").finish_non_exhaustive()
    }
}

fn approved(ops: &Operators, bytes: &[u8], sigs: &[Vec<u8>]) -> bool {
    sigs.len() <= MOST_OPERATORS
        && ops
            .keys
            .iter()
            .filter(|key| sigs.iter().any(|sig| key.has_signed(bytes, sig)))
            .take(ops.needed)
            .count()
            == ops.needed
}

/// Pin the operator and recovery rules in addition to the role policy.
/// Membership is separately bound to the roster and epoch.
pub fn grant_policy(ops: &Operators) -> Option<Digest> {
    let mut rules = ops.clone();
    rules.keepers.clear();
    Some(sha256(
        [
            b"iams nonadmin permanent role grant v1\0".as_slice(),
            &fingerprint(&rules)?,
        ]
        .concat(),
    ))
}

/// One trusted view, provisioned outside the coordinator. The operator list
/// must come from recorded state. Its expiry also bounds disconnected use.
#[derive(Clone, Debug)]
pub struct View {
    access: Access,
    domain: Domain,
    grant: Grant,
    roster: Roster,
    operators: Operators,
    live: std::ops::Range<u64>,
    since: u64,
    until: u64,
}

impl View {
    fn new(
        domain: Domain,
        grant: Grant,
        operators: Operators,
        access: Access,
        until: u64,
    ) -> Option<Self> {
        let roster = membership::roster(&operators)?;
        if domain.policy != grant_policy(&operators)?
            || grant.notice
                != Notice::derive(grant.tenant, grant.target, grant.role, grant.revision)
            || !access.covers(&grant)
            || domain.epoch == 0
            || domain.roster != roster.digest()
        {
            return None;
        }
        Some(Self {
            access,
            domain,
            grant,
            operators,
            live: 0..until,
            since: 0,
            roster,
            until,
        })
    }
    pub fn current(&self, domain: &Domain, operators: &Operators) -> bool {
        self.domain == *domain && self.operators == *operators
    }

    pub(crate) fn accepts(&self, r: &Request, now: u64) -> bool {
        let p = &r.proposal;
        self.live.contains(&now)
            && p.domain == self.domain
            && p.grant == self.grant
            && p.id != [0; 16]
            && self.since <= p.issued
            && p.issued <= now
            && now < p.expires
            && p.expires <= self.until
            && p.expires - p.issued <= TTL
            && self.access.confirms(p, &r.intent, now)
            && approved(&self.operators, &p.bytes(), &r.approvals)
    }
    pub fn permits(&self, r: &Request, votes: &[Vote], now: u64) -> bool {
        self.accepts(r, now) && self.roster.approves(r.proposal.ballot(), votes, now)
    }
    #[cfg(target_os = "linux")]
    /// Compare the complete candidate, including fields outside the role
    /// list. Store update calls carry the original concurrency version.
    pub(crate) fn exact(&self, candidate: &User) -> bool {
        if candidate.version != self.grant.revision {
            return false;
        }
        let Some(version) = candidate.version.checked_add(1) else {
            return false;
        };
        let mut after = candidate.clone();
        after.version = version;
        fingerprint(&after) == Some(self.grant.after)
    }

    /// Recheck the orderer's committed selection as well as the proposal at
    /// the signing boundary. Never use the coordinator's view as trusted state.
    pub fn release(
        &self,
        r: &Request,
        votes: &[Vote],
        now: u64,
        user: &User,
        role: &Role,
        (reservation, challenge): (&receipt::Receipt, &Digest),
    ) -> Option<User> {
        if !reservation.reserved(&self.domain, &r.proposal, now, challenge) {
            return None;
        }
        self.apply(r, votes, now, user, role)
    }

    /// Called separately at ordering and at release against freshly read state.
    pub fn apply(
        &self,
        r: &Request,
        votes: &[Vote],
        now: u64,
        user: &User,
        role: &Role,
    ) -> Option<User> {
        if self.access.username != user.username || !self.permits(r, votes, now) {
            return None;
        }
        let (grant, next) = Grant::derive(self.grant.actor, user, role, self.grant.evidence)?;
        (grant == self.grant).then_some(next)
    }
}

/// A single writer owns the journal for this identity. Refuse torn, corrupt
/// or oversized histories. See [`journal`] for what to do about them.
pub struct Voter {
    key: KeeperSecret,
    file: File,
    past: journal::Past,
    records: Vec<(Action, Vote)>,
    head: Option<Checkpoint>,
    healthy: bool,
}
impl std::fmt::Debug for Voter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Voter").finish_non_exhaustive()
    }
}
impl Voter {
    /// Require the independently retained head on restart. None authorizes
    /// only an empty, newly provisioned journal.
    pub fn open(key: KeeperSecret, file: File, expected: Option<&Checkpoint>) -> io::Result<Self> {
        file.try_lock().map_err(io::Error::from)?;
        Self::load_locked(key, file, expected)
    }

    fn load_locked(
        key: KeeperSecret,
        mut file: File,
        expected: Option<&Checkpoint>,
    ) -> io::Result<Self> {
        let data = journal::content(&mut file)?;
        let read = journal::read(&data, &key.public());
        if !read.is_complete || !read.is_at(expected) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            head: read.head,
            key,
            file,
            past: read.past,
            records: read.records,
            healthy: true,
        })
    }

    /// Where the last decision belongs to, however long ago it was. The last one that is still in
    /// the journal can be an older one.
    fn last_domain(&self) -> Option<&Domain> {
        self.past.domain.as_ref()
    }

    /// Whether one more vote fits into the journal. A voter that has no room left goes on
    /// answering for the votes that it has given, and says that it is not there for others.
    fn has_room(&self) -> bool {
        // It is always at the end. In here, nobody may ask for more about a file.
        let used = (&self.file).stream_position();
        used.is_ok_and(|n| n + LONGEST_ENTRY <= MAX_LOG)
    }

    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        self.head.as_ref()
    }

    /// A failed durable write poisons this instance. Expired locks do not
    /// block new proposals, but their IDs remain consumed.
    pub fn decide(&mut self, view: &View, r: &Request, now: u64) -> io::Result<Option<Vote>> {
        self.answer(
            Context::Grants(view),
            &Question::Grant(Box::new(r.clone())),
            now,
        )
    }

    pub fn answer(
        &mut self,
        view: Context<'_>,
        r: &Question,
        now: u64,
    ) -> io::Result<Option<Vote>> {
        if !self.healthy
            || self.head.as_ref().is_some_and(|c| c.at > now)
            || !view.roster().contains(&self.key.public())
            || !r.accepts(view, now)
        {
            return Ok(None);
        }
        let p = r.action();
        // Consult the most recent epoch before looking up a retry. Never
        // revive a signed vote from an earlier epoch after restart.
        let domain = p.domain();
        if self.last_domain().is_some_and(|last| {
            last.cluster != domain.cluster
                || last.epoch > domain.epoch
                || (last.epoch == domain.epoch && last != domain)
        }) || self.past.has_used(p.id())
        {
            return Ok(None);
        }
        let mut yes = true;
        for (old, v) in &self.records {
            if old.id() == p.id() {
                return Ok((*old == p).then(|| v.clone()));
            }
            if v.yes && v.ballot.expires > now && old.excludes(&p, view) {
                yes = false;
            }
        }
        if !self.has_room() {
            return Ok(None);
        }
        let v = p.ballot().sign(&self.key, yes);
        let checkpoint = Checkpoint::next(&self.key, self.head.as_ref(), &v, now)
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut line = serde_json::to_vec(&(&p, &v, &checkpoint))?;
        line.push(b'\n');
        self.healthy = false;
        if self.file.stream_position()? + line.len() as u64 > MAX_LOG {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.file.write_all(&line)?;
        self.file.sync_all()?;
        self.head = Some(checkpoint);
        self.past.domain = Some(p.domain().clone());
        self.records.push((p, v.clone()));
        self.healthy = true;
        Ok(Some(v))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use iams_crypto::operator::OperatorSecret;

    pub(super) fn vector() -> Proposal {
        Proposal {
            domain: Domain {
                cluster: [1; 16],
                epoch: 2,
                roster: [3; 32],
                policy: [4; 32],
                executor: [5; 32],
                ordering: [18; 32],
            },
            id: [6; 16],
            grant: Grant {
                tenant: TenantId::from_slice(&[7; 16]).unwrap(),
                actor: UserId::from_slice(&[8; 16]).unwrap(),
                target: UserId::from_slice(&[9; 16]).unwrap(),
                role: RoleId::from_slice(&[10; 16]).unwrap(),
                role_digest: [11; 32],
                revision: 12,
                before: [13; 32],
                after: [14; 32],
                evidence: [15; 32],
                notice: Notice {
                    inbox: [19; 32],
                    body: [20; 32],
                },
            },
            issued: 16,
            expires: 17,
        }
    }

    #[test]
    fn stable_v1_encoding_and_every_field_is_bound() {
        let p = vector();
        // Independently construct the wire vector without a struct serializer.
        let mut expected = b"iams role grant v1\0".to_vec();
        for (i, n) in [
            16, 8, 32, 32, 32, 16, 16, 16, 16, 16, 32, 8, 32, 32, 32, 8, 8, 32, 32, 32,
        ]
        .into_iter()
        .enumerate()
        {
            if n == 8 {
                expected.extend([0; 7]);
                expected.push(i as u8 + 1)
            } else {
                expected.extend(std::iter::repeat_n(i as u8 + 1, n))
            }
        }
        assert_eq!(p.bytes(), expected);
        let key = KeeperSecret::generate();
        let vote = p.ballot().sign(&key, true);
        let mutations: [fn(&mut Proposal); 20] = [
            |p| p.domain.cluster[0] ^= 1,
            |p| p.domain.epoch += 1,
            |p| p.domain.roster[0] ^= 1,
            |p| p.domain.policy[0] ^= 1,
            |p| p.domain.executor[0] ^= 1,
            |p| p.id[0] ^= 1,
            |p| p.grant.tenant = TenantId::generate(),
            |p| p.grant.actor = UserId::generate(),
            |p| p.grant.target = UserId::generate(),
            |p| p.grant.role = RoleId::generate(),
            |p| p.grant.role_digest[0] ^= 1,
            |p| p.grant.revision += 1,
            |p| p.grant.before[0] ^= 1,
            |p| p.grant.after[0] ^= 1,
            |p| p.grant.evidence[0] ^= 1,
            |p| p.issued -= 1,
            |p| p.expires += 1,
            |p| p.domain.ordering[0] ^= 1,
            |p| p.grant.notice.inbox[0] ^= 1,
            |p| p.grant.notice.body[0] ^= 1,
        ];
        for mutate in mutations {
            let mut altered = p.clone();
            mutate(&mut altered);
            let mut copy = vote.clone();
            copy.ballot = altered.ballot();
            assert!(!copy.authentic(&key.public()));
        }
    }

    #[test]
    fn the_orderer_binds_reservation_and_outcome_separately() {
        use super::receipt::Receipt;
        use iams_core::model::Card;
        use iams_crypto::{Algorithm, SigningKey};
        let key = SigningKey::generate(Algorithm::EdDSA);
        let mut p = vector();
        p.domain.ordering = key.verifying_key().to_bytes().try_into().unwrap();
        let reservation = Receipt::reserve(&key, &p, 16, [1; 32]).unwrap();
        assert!(reservation.reserved(&p.domain, &p, 16, &[1; 32]));
        assert!(!reservation.reserved(&p.domain, &p, 17, &[1; 32]));
        assert!(!reservation.reserved(&p.domain, &p, 15, &[1; 32]));
        assert!(!reservation.reserved(&p.domain, &p, 16, &[2; 32]));
        let mut card = Card::default();
        let mut record = User::new(p.grant.tenant, "sample".into(), 10);
        record.id = p.grant.target;
        record.version = p.grant.revision + 1;
        record.card = card.clone();
        let outcome = Receipt::complete(&key, &p, 16, &record).unwrap();
        assert!(outcome.matches_record(&p.domain, &p, &record));
        record.display_name = Some("other".into());
        assert!(!outcome.matches_record(&p.domain, &p, &record));
        assert!(outcome.completed(&p.domain, &p, &card));
        assert!(!outcome.reserved(&p.domain, &p, 16, &[1; 32]));
        assert!(!reservation.completed(&p.domain, &p, &card));
        card.serial += 1;
        assert!(!outcome.completed(&p.domain, &p, &card));
        let mut forged = outcome;
        forged.card = None;
        assert!(!forged.reserved(&p.domain, &p, 16, &[1; 32]));
        p.id[0] ^= 1;
        assert!(!reservation.reserved(&p.domain, &p, 16, &[1; 32]));
        p.domain.ordering = [0; 32];
        assert!(Receipt::reserve(&key, &p, 16, [1; 32]).is_none());
    }

    #[test]
    fn restart_fences_earlier_epoch_and_expiry_releases_the_lock() {
        let _turn = crate::turns::locks_of_files_count();
        let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
        let operator = OperatorSecret::generate();
        let mut ops = Operators::new(vec![operator.public()], 1).unwrap();
        ops.keepers = keys.iter().map(KeeperSecret::public).collect();
        let mut p = vector();
        p.domain.roster = membership::roster(&ops).unwrap().digest();
        p.domain.policy = grant_policy(&ops).unwrap();
        let app = iams_crypto::dpop::testing::App::new(iams_crypto::Algorithm::EdDSA);
        let role = Role {
            id: p.grant.role,
            tenant_id: p.grant.tenant,
            name: "reader".into(),
            description: None,
            permissions: Default::default(),
            created_at: 1,
            card: Default::default(),
        };
        p.grant.role_digest = fingerprint(&role).unwrap();
        p.grant.notice = Notice::derive(
            p.grant.tenant,
            p.grant.target,
            p.grant.role,
            p.grant.revision,
        );
        let access = Access {
            actor: p.grant.actor,
            tenant: p.grant.tenant,
            actor_revision: 1,
            session: [2; 32],
            verified_mfa_at: 15,
            scope: "iams:admin:roles".into(),
            permissions: [iams_core::Permission::parse("iams:roles:assign").unwrap()].into(),
            device: app.0.kid().into(),
            origin: "https://id.example".into(),
            username: "alice".into(),
            role,
        };
        p.grant.evidence = access.digest().unwrap();
        let view = |p: &Proposal| {
            View::new(
                p.domain.clone(),
                p.grant.clone(),
                ops.clone(),
                access.clone(),
                90,
            )
            .unwrap()
        };
        let request = |p: &Proposal| {
            Request {
            intent:app.sign(&app.header(),&serde_json::json!({"htm":"POST","htu":access.url(&p.grant),"iat":p.issued,"jti":iams_crypto::b64::encode(p.ballot().digest),"iams_change":{"user":"alice","role":"reader"}})),
            proposal: p.clone(),
            approvals: vec![operator.sign(&p.bytes())],
        }
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        File::create_new(&path).unwrap();
        let open = |head: Option<&Checkpoint>| {
            Voter::open(
                KeeperSecret::from_text(&keys[0].to_text()).unwrap(),
                File::options().read(true).append(true).open(&path).unwrap(),
                head,
            )
        };
        let mut keeper = open(None).unwrap();
        assert!(open(None).is_err());
        let old = request(&p);
        assert!(keeper.decide(&view(&p), &old, 16).unwrap().unwrap().yes);
        let prefix = std::fs::read(&path).unwrap();
        let first = keeper.checkpoint().unwrap().clone();
        let mut next = p.clone();
        next.id[0] += 1;
        next.expires = 20;
        let no = keeper
            .decide(&view(&p), &request(&next), 16)
            .unwrap()
            .unwrap();
        assert!(!no.yes);
        assert_eq!(
            keeper
                .decide(&view(&p), &request(&next), 17)
                .unwrap()
                .unwrap(),
            no
        );
        next.id[0] += 1;
        next.domain.epoch += 1;
        assert!(
            keeper
                .decide(&view(&next), &request(&next), 17)
                .unwrap()
                .unwrap()
                .yes
        );
        // Nobody gets an answer for the epoch before any more.
        let mut late = next.clone();
        late.id[0] += 1;
        late.domain.epoch -= 1;
        let vote = keeper.decide(&view(&late), &request(&late), 17).unwrap();
        assert!(vote.is_none());
        let head = keeper.checkpoint().unwrap().clone();
        // No room for another one. It goes on, and says no to nothing that it has said yes to.
        let used = keeper.file.stream_position().unwrap();
        let mut journal = keeper.file.try_clone().unwrap();
        let mut is_at = |at| assert_eq!(journal.seek(io::SeekFrom::Start(at)).unwrap(), at);
        is_at(MAX_LOG - LONGEST_ENTRY + 1);
        let mut last = next.clone();
        last.id[0] += 1;
        last.grant.target = p.grant.target;
        let mut ask = |r: &Proposal| keeper.decide(&view(&next), &request(r), 17).unwrap();
        assert!(ask(&last).is_none());
        assert!(ask(&next).unwrap().yes);
        is_at(MAX_LOG - LONGEST_ENTRY);
        #[cfg(target_os = "linux")]
        {
            let probe = readiness::Probe { observe: [9; 32] };
            let presence = |k: &Voter| {
                let v = view(&next);
                k.presence(Context::Grants(&v), [8; 32], probe, 17, 60)
            };
            assert!(presence(&keeper).is_some());
            is_at(MAX_LOG - LONGEST_ENTRY + 1);
            assert!(presence(&keeper).is_none());
        }
        is_at(used);
        drop(journal);
        drop(keeper);
        assert!(open(None).is_err());
        assert!(open(Some(&first)).is_err());
        let mut recovered = open(Some(&head)).unwrap();
        assert!(
            recovered
                .decide(&view(&next), &request(&next), 16)
                .unwrap()
                .is_none()
        );
        assert!(recovered.decide(&view(&p), &old, 16).unwrap().is_none());
        drop(recovered);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let complete = std::fs::read(&path).unwrap();
            let private = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&path, private).unwrap();
            let done = journal::shorten(&path, &keys[0], Some(&head), 17).unwrap();
            assert_eq!(done.gone, 1);
            let mut shorter = open(Some(&done.head)).unwrap();
            let mut ask = |r: &Proposal, now| {
                let answer = shorter.decide(&view(r), &request(r), now);
                answer.unwrap().map(|vote| vote.yes)
            };
            // The last answer stays what it was, and so does the epoch.
            assert_eq!(ask(&next, 17), Some(true));
            let mut other = next.clone();
            other.id[0] += 9;
            assert_eq!(ask(&other, 18), Some(false));
            other.id[0] += 1;
            other.domain.epoch -= 1;
            assert_eq!(ask(&other, 18), None);
            // What is over has used its ID.
            let mut again = next.clone();
            (again.id, again.issued, again.expires) = (p.id, 18, 21);
            assert_eq!(ask(&again, 18), None);
            again.id = [77; 16];
            assert_eq!(ask(&again, 20), Some(true));
            let head = shorter.checkpoint().unwrap().clone();
            drop(shorter);
            assert!(open(Some(&done.head)).is_err());
            // Also if nothing is left but where it was: two that were left before, and two since.
            let done = journal::shorten(&path, &keys[0], Some(&head), 60).unwrap();
            assert_eq!(done.gone, 4);
            let mut shorter = open(Some(&done.head)).unwrap();
            (other.issued, other.expires) = (60, 61);
            for (epoch, vote) in [(p.domain.epoch, None), (next.domain.epoch, Some(true))] {
                (other.id, other.domain.epoch) = ([78; 16], epoch);
                let answer = shorter.decide(&view(&other), &request(&other), 60);
                assert_eq!(answer.unwrap().map(|vote| vote.yes), vote, "{epoch}");
            }
            drop(shorter);
            std::fs::write(&path, complete).unwrap();
        }
        let complete = std::fs::read(&path).unwrap();
        std::fs::write(&path, &prefix).unwrap();
        assert!(open(Some(&head)).is_err());
        std::fs::write(&path, &complete[prefix.len()..]).unwrap();
        assert!(open(Some(&head)).is_err());
        std::fs::write(&path, complete).unwrap();
        File::options()
            .append(true)
            .open(path.as_path())
            .unwrap()
            .write_all(b"{")
            .unwrap();
        assert!(open(Some(&head)).is_err());
    }
}
