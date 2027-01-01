//! `iams` command-line entry point.

use std::alloc::System;
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use clap::builder::PossibleValue;
use clap::{Parser, Subcommand, ValueEnum};
use iams_audit::{End, Fit, Outline};
use iams_core::breached::{self, BreachedPasswords};
use iams_core::password::{HashError, PasswordHasher};
use iams_core::policy::PasswordPolicy;
use iams_core::{Clock, SystemClock, validate};
use iams_crypto::issued::Kind;
use iams_crypto::keeper::KeeperKey;
use iams_crypto::locked::PublicHalf;
use iams_crypto::{client_key, hash};
use iams_oidc::authority::decoy::{Decoys, LONGEST_PLACE, Place};
use iams_oidc::defence::NewBrowserCode;
use iams_oidc::queue::NETWORKS;
use iams_server::accept::{self, Accepted};
use iams_server::anchor::Anchor;
use iams_server::ask;
use iams_server::backup::{self, Backup, How, NewKey, Said};
use iams_server::config::{
    Backend, BreachedPasswordsMode, Config, Isolation, SecurityConfig, parse_moment,
};
use iams_server::confine::attempts::{Attempt, Service};
use iams_server::confine::{self, Needs, Role};
use iams_server::connections::{self, Connections, Limits};
use iams_server::console::{self, Settings};
use iams_server::enroll::{self, Change};
use iams_server::harden::{self, Protection};
use iams_server::hardware::{self, Machine, Timing};
use iams_server::hibp::{self, DownloadOptions};
use iams_server::instances::{self, Exchange};
use iams_server::isolation::{self, Outside};
use iams_server::keystore::MasterKeyFrom;
use iams_server::let_in::{self, Whom};
use iams_server::link::LinkKey;
use iams_server::mail::Mailer;
use iams_server::mail::Post;
use iams_server::metrics::{self, Token};
use iams_server::mistakes::{self, Mistakes};
use iams_server::notices::{LOOK_AROUND_EVERY, Notices, UnusedReport, log_unused};
use iams_server::operators::{self, Operators, Standing};
use iams_server::others::Others;
use iams_server::plain::plain;
use iams_server::runtime::{Found, Held, StartupError};
use iams_server::sending::{self, Way};
use iams_server::{
    admin_router, administrators, collector, files, find, keystore, ready, router, runtime, stock,
    takeback,
};
use jiff::tz::TimeZone;
use tokio::time::MissedTickBehavior;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;
use zeroizing_alloc::ZeroAlloc;

#[derive(Debug, Parser)]
#[command(
    name = "iams",
    version,
    about = "IAMS - open-source identity and access management"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the identity provider.
    Serve {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// It has started another process for connections, and left all secrets
        /// behind.
        #[arg(long, hide = true)]
        with_porter: bool,
        /// Experimental grant-only backend. Requires a separate profile,
        /// authenticated launch and inherited Linux supervisor channels.
        #[arg(
            long,
            conflicts_with = "with_porter",
            allow_hyphen_values = true,
            value_name = "PLAN_PIN"
        )]
        quorum_grants: Option<String>,
        /// Supervised experimental personal OIDC listener. Requires
        /// independent enrollment and inherited Linux service channels.
        #[arg(long, conflicts_with_all=["with_porter","quorum_grants"],allow_hyphen_values=true,value_name="PLAN_PIN")]
        quorum_issuer: Option<String>,
    },
    /// The process that has the administrator console. The server starts it.
    #[command(hide = true)]
    Console {
        /// Who has started it.
        parent: u32,
    },
    /// Answer the internet for an IAMS on another machine, which has a `[back]` section in
    /// its configuration file. This one has no keys, no database and no mail.
    Front {
        /// Its own, small configuration file.
        #[arg(short, long, default_value = "front.toml")]
        config: PathBuf,
    },
    /// Create a private identity for just this backend. Prints its public half for operators.keepers.
    KeeperKey {
        /// A new file for server.keeper_key, outside the shared data and backups.
        file: PathBuf,
    },
    /// Show the public key of this machine for the connection between a front and a back
    /// machine, which the other one has to know. Makes the key if there is none.
    LinkKey {
        /// The file with the private part.
        file: PathBuf,
    },
    /// Which instances of IAMS there are, if several use one database. With `instances =
    /// true` in `[operators]`, only those count that the operators have approved: whoever has
    /// the master key and the password of the database can't add one of their own.
    Instance {
        #[command(subcommand)]
        command: InstanceCommand,
    },
    /// Wait until the operators have approved this instance. `serve` starts it.
    #[command(hide = true)]
    Enter {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// The process that has this connection, started by `front`.
    #[command(hide = true)]
    Cable {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Report local quorum capability without opening any private keys.
    QuorumStatus {
        /// Local configuration, default iams.toml. Omit for offline lease verification.
        #[arg(short, long, conflicts_with = "root")]
        config: Option<PathBuf>,
        /// Verify a signed membership lease on stdin with this independent bootstrap pin.
        #[arg(long, requires_all = ["domain", "challenge"], allow_hyphen_values = true)]
        root: Option<String>,
        /// Independently retained pin of the expected domain, including the epoch.
        #[arg(long, requires = "root", allow_hyphen_values = true)]
        domain: Option<String>,
        /// Fresh challenge for the membership lease or a supervised
        /// readiness proof on stdin with a grant or issuer profile (-c).
        #[arg(long, allow_hyphen_values = true)]
        challenge: Option<String>,
        /// Emit redacted Prometheus samples from a verified service proof.
        #[arg(long, requires_all = ["config", "challenge"])]
        metrics: bool,
    },
    /// Validate a configuration file and exit.
    CheckConfig {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
    /// Read a password from stdin and print its Argon2id hash for the config file.
    HashPassword,
    /// Generate a client secret and its Argon2id hash.
    NewClientSecret,
    /// Generate a key for an application, which it signs in with instead of a
    /// secret. Run this where the application runs: IAMS needs only the public
    /// part, which is printed.
    NewClientKey {
        /// File to create for the private part (PEM).
        output: PathBuf,
    },
    /// Generate a token for the system that says who works there, such as the
    /// personnel system or a directory, and what goes into the configuration file.
    /// It is good for a year.
    NewProvisioningToken {
        /// What to call that system.
        name: String,
    },
    /// Download the whole Have I Been Pwned password list, free, for
    /// `security.breached_passwords_file`: about 12 GB, or 450 MB with
    /// `--min-count 100`. If it is interrupted, run it again to carry on.
    DownloadBreachedPasswords {
        /// File to create.
        output: PathBuf,
        /// Leave out passwords seen fewer times than this. 100 makes a much
        /// smaller file that still has the ones attackers try first.
        #[arg(long, default_value_t = 1)]
        min_count: u64,
        /// Downloads at the same time.
        #[arg(long, default_value_t = 64)]
        workers: usize,
        /// Where to download from.
        #[arg(long, default_value = hibp::DEFAULT_URL)]
        url: String,
    },
    /// Send a test message using the `[email]` settings.
    TestEmail {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Recipient.
        #[arg(long)]
        to: String,
    },
    /// Convert a list of leaked passwords for
    /// `security.breached_passwords_file`: either plain passwords, one per
    /// line, or the text file of Have I Been Pwned's own downloader, which
    /// becomes seven times smaller and much faster to search.
    ImportBreachedPasswords {
        /// Text list.
        input: PathBuf,
        /// File to create.
        output: PathBuf,
    },
    /// Signing key management.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Secrets and accounts that nobody has a reason to use. Whoever does has
    /// broken in somewhere, and gives themselves away.
    Decoy {
        #[command(subcommand)]
        command: DecoyCommand,
    },
    /// Audit log tools.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Everything that IAMS needs to go on somewhere else, in one encrypted file.
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Keep the audit log on another machine as well, where nobody can change it who takes
    /// over this one: run a collector there, connect IAMS to it, read and check what it
    /// has.
    Collector {
        #[command(subcommand)]
        command: collector::Command,
    },
    /// Create or update the tables in PostgreSQL, and give the role that
    /// `serve` will use only the rights it needs. Run it once, and again
    /// after each upgrade, with the owner of the tables in the database URL.
    PrepareDatabase {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// The role for `serve`, which must exist already. Create it with:
        /// CREATE ROLE iams_app LOGIN PASSWORD '...'
        #[arg(long)]
        role: String,
    },
    /// Show accounts, roles and applications in the store that IAMS has not
    /// written, which it therefore ignores, and those of the configuration file
    /// that are missing. You need this after restoring a backup from before
    /// version 0.3, updating without the audit log, or losing `master.key`. Stop
    /// the server first.
    SignRecords {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Sign all of them, so that they count again, and create what is
        /// missing.
        #[arg(long)]
        accept: bool,
        /// What an operator has sent back, if the command asks for their approval. Can be
        /// given more than once.
        #[arg(long)]
        approval: Vec<String>,
        /// Do it although other instances are using the same database.
        #[arg(long)]
        while_others_run: bool,
        /// Leave the passwords and keys of accounts as they are that somebody else than IAMS
        /// has signed. They may know them.
        #[arg(long)]
        with_sign_in_methods: bool,
    },
    /// Let somebody sign in again whose account is disabled, or switched off
    /// because nobody used it. For the day when there is no administrator left
    /// who could do it. Stop the server first.
    EnableAccount {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// The organisation (its `slug`), if there is more than one.
        #[arg(long)]
        tenant: Option<String>,
        /// Whose account.
        username: String,
        /// What an operator has sent back, if the command asks for their approval. Can be
        /// given more than once.
        #[arg(long)]
        approval: Vec<String>,
    },
    /// Who is an administrator, and which operators have approved it. With `administrators =
    /// true` in `[operators]`, such a role counts for nothing without them. This asks them about
    /// everybody who has one without: whoever was an administrator before, comes from the
    /// configuration file, or was approved by operators who aren't any more. Stop the server
    /// first.
    Administrators {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// They are to stay administrators: print what the operators have to approve.
        #[arg(long)]
        accept: bool,
        /// What an operator has sent back. Can be given more than once: it takes enough of
        /// them at the same time.
        #[arg(long)]
        approval: Vec<String>,
    },
    /// Let somebody into their account who can't get in any more, for example the last
    /// administrator. Takes every password, passkey, app and recovery code from the account,
    /// ends its sign-ins, enables it if it is off, and prints a link with which they choose a
    /// new password. The security contacts hear of it. Stop IAMS first.
    LetIn {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// The organisation (its `slug`), if there is more than one.
        #[arg(long)]
        tenant: Option<String>,
        /// Where e-mail about this account goes from now on.
        #[arg(long, conflicts_with = "no_email")]
        email: Option<String>,
        /// It doesn't go anywhere.
        #[arg(long)]
        no_email: bool,
        /// Give them this role as well.
        #[arg(long)]
        role: Option<String>,
        /// Take every role from all others with which they could change something in IAMS.
        #[arg(long)]
        nobody_else: bool,
        /// Whose account.
        username: String,
        /// What an operator has sent back, if the command asks for their approval. Can be
        /// given more than once.
        #[arg(long)]
        approval: Vec<String>,
    },
    /// After a break-in: list what was done since then, and undo what may have been the
    /// intruder's. New roles, passkeys and other ways to sign in are taken away, accounts
    /// that were made or changed in another way are switched off, new roles and
    /// applications are of no use any more, and everybody who was there has to sign in
    /// again. Without --accept, it only lists them. Nothing is deleted. Stop the server
    /// first, at every instance. If the machine is lost, or somebody was root there, use
    /// iams backup restore instead.
    TakeBack {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Since when somebody else may have been in, such as 2026-12-26T14:30:00+11:00.
        #[arg(long, value_parser = parse_moment)]
        intruder_since: u64,
        /// Do it.
        #[arg(long)]
        accept: bool,
        /// An account, a role or an application that is in order, as it is listed. Can be
        /// given several times.
        #[arg(long, value_name = "NAME")]
        keep: Vec<String>,
        /// An administrator, or a system that says who works there, whose changes were
        /// their own. Can be given several times.
        #[arg(long, value_name = "NAME")]
        keep_by: Vec<String>,
        /// A copy of the audit log of another instance. Can be given several times.
        #[arg(long, value_name = "FILE")]
        log: Vec<PathBuf>,
        /// What an operator has sent back, if the command asks for their approval. Can be
        /// given more than once.
        #[arg(long)]
        approval: Vec<String>,
        /// Do it although other instances are using the same database.
        #[arg(long)]
        while_others_run: bool,
    },
    /// Somebody has a copy of the master key: go on with a new one here, and make every
    /// instance stop trusting the old one. All others end, and wait until they are approved
    /// again (iams instance add). Everything in the store is signed and sealed anew, and
    /// everybody has to sign in again. Stop the server here first. If it is interrupted, run the
    /// same command again. Run it at a machine that nobody else was in. If there is none, use
    /// iams backup restore on a new one instead.
    ReplaceMasterKey {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Since when somebody else may have been in, at any machine, such as
        /// 2026-12-26T14:30:00+11:00. Accounts that were made or changed since are switched off,
        /// such roles and applications left out, and passwords that were typed since don't
        /// count any more.
        #[arg(long, value_parser = parse_moment)]
        intruder_since: Option<u64>,
        /// Nobody was in, and only the key may have been seen by somebody.
        #[arg(long, conflicts_with = "intruder_since")]
        nobody_was_in: bool,
        /// No password counts any more, no authenticator app and no recovery code. Passkeys
        /// do; everybody else is to be invited.
        #[arg(long)]
        forget_passwords: bool,
        /// Keep what is signed with the master key, although the log doesn't say that IAMS
        /// has done that. Only if you know where all of it comes from.
        #[arg(long)]
        keep_unexplained: bool,
        /// A copy of the audit log of another instance. Can be given several times.
        #[arg(long, value_name = "FILE")]
        log: Vec<PathBuf>,
        /// Write the new master key to this file, and not into the data folder: for one that
        /// comes from a TPM, a KMS or an HSM. You put it there.
        #[arg(long)]
        new_key_to: Option<PathBuf>,
        /// What an operator has sent back, if the command asks for their approval. Can be
        /// given more than once.
        #[arg(long)]
        approval: Vec<String>,
        /// Do it, if there are no operators.
        #[arg(long)]
        accept: bool,
        /// Don't wait until other instances have stopped using the database.
        #[arg(long)]
        while_others_run: bool,
    },
    /// People whose approval it takes to use commands that give power away, on computers of
    /// their own.
    Operator {
        #[command(subcommand)]
        command: OperatorCommand,
    },
    /// Look for secrets where they don't belong: in logs, backups, scripts,
    /// source code. Finds those of IAMS, API keys and tokens of well-known
    /// services, private keys, and addresses with a password in them. Never
    /// prints them. Fails if it finds any. Doesn't look into compressed files.
    FindSecrets {
        /// Files or folders, or - for what is piped in.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Try what an intruder in the running server would try, and show what
    /// this machine allows. Changes nothing. Run it as the same user as IAMS.
    CheckIsolation {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
    /// Show what this machine has, how long checking a password takes on it,
    /// and which of the equally strong settings for that suits it best.
    CheckHardware {
        /// Configuration file. Without one, the defaults are measured.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// One attempt, for `check-isolation`.
    #[command(hide = true)]
    Attempt {
        #[arg(short, long)]
        config: PathBuf,
        role: Role,
        attempt: Attempt,
        /// The socket file of another service.
        service: Option<PathBuf>,
    },
    /// The process that holds the keys, started by `serve`.
    #[command(hide = true)]
    Keeper,
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    Scanner {
        #[arg(long)]
        supervised: bool,
    },
    /// Pinned network endpoint started by an independent voting supervisor.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    VoteRelay {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        local: String,
        #[arg(long)]
        coordinator: String,
    },
    /// Private, offline experimental voter started by an independent supervisor.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    Voter {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long, allow_hyphen_values = true)]
        pin: String,
    },
    /// Create an experimental signer key once on the independent signing host.
    #[cfg(target_os = "linux")]
    QuorumKey {
        /// New private file. Never place this with the backend or voting keys.
        file: PathBuf,
        #[arg(long, value_enum)]
        purpose: operators::quorum::signing::Purpose,
    },
    /// Experimental: shorten the journal of a stopped voter, or repair a journal after a crash.
    /// Prints the new checkpoint. Keep that where the last one was.
    #[cfg(target_os = "linux")]
    QuorumJournal {
        /// The journal.
        journal: PathBuf,
        /// The file with the identity of the voter. Without it, this is a journal of local
        /// refusals, which can only be repaired.
        #[arg(long)]
        key: Option<PathBuf>,
        /// The last checkpoint that somebody has kept elsewhere. Without it, there was none.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// The journal may be ahead of the checkpoint, and end in the middle of an entry. For a
        /// voter, this waits for half a minute, until nothing that it has said counts any more.
        #[arg(long)]
        after_a_crash: bool,
    },
    /// Local journal and read-only OIDC family checks. No signing keys.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    FamilyHolds {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long, allow_hyphen_values = true)]
        pin: String,
    },
    /// Private credential verifier. No local token key or network.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    IssuerVerifier {
        #[arg(long)]
        audit: PathBuf,
        #[arg(long, allow_hyphen_values = true)]
        pin: String,
    },
    /// Internal sign-in evidence only, with a separate credential scanner.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    EvidencePorter {
        #[arg(long, allow_hyphen_values = true)]
        pin: String,
    },
    /// Restricted OIDC credential writer behind an inherited scanner.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    CredentialPorter {
        #[arg(long, allow_hyphen_values = true)]
        pin: String,
    },
    /// Private OIDC ordering worker with a dedicated JWT signer channel.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    TokenOrderer {
        #[arg(long)]
        key: PathBuf,
        /// Accept family termination commands only, without the JWT signer.
        #[arg(long)]
        recovery_only: bool,
        #[arg(long, allow_hyphen_values = true)]
        pin: String,
    },
    /// Restricted grant worker for the independent ordering host.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    GrantOrderer {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        holds: PathBuf,
        #[arg(long, allow_hyphen_values = true)]
        pin: String,
    },
    /// Single-purpose signing service, requires a trusted launch channel.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    QuorumSigner {
        #[arg(long)]
        key: PathBuf,
        #[arg(long, allow_hyphen_values = true)]
        root: String,
        #[arg(long, allow_hyphen_values = true)]
        domain: String,
    },
    /// The process that makes connections, started by `serve`.
    #[command(hide = true)]
    Porter {
        #[arg(short, long)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum InstanceCommand {
    /// Show the key of this instance, which the operators get to see. Makes one if there is
    /// none. The private half stays on this machine.
    Key {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
    /// Which instances the operators have approved, and which of them are there and go by the
    /// last order.
    List {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
    /// Approve one more, or several. Run this at an instance that counts already, which can go
    /// on in the meantime. All of them hear of it within seconds.
    Add {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// What `iams instance key` says at the new one.
        #[arg(required = true)]
        keys: Vec<KeeperKey>,
        /// What an operator has sent back. Can be given more than once.
        #[arg(long)]
        approval: Vec<String>,
    },
    /// The others stop believing what this one says and signs, within seconds, and it ends.
    Remove {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Its key, as `iams instance list` shows it.
        #[arg(required = true)]
        keys: Vec<KeeperKey>,
        /// What an operator has sent back. Can be given more than once.
        #[arg(long)]
        approval: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum OperatorCommand {
    /// Make a key for an operator, on their own computer: never on the machine that IAMS
    /// runs on, which only needs the public half. That is printed. Asks for a passphrase,
    /// which it takes from then on to use the key.
    NewKey {
        /// File to create for the key.
        output: PathBuf,
        /// Whoever has the file can use it. For one that goes into a password manager.
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Show what somebody at the machine of IAMS wants to do, in plain words, and approve it
    /// if you say yes. Run this on the operator's own computer.
    Approve {
        /// File with the operator's key, or - to type it in or pipe it from a password
        /// manager.
        #[arg(long)]
        key: PathBuf,
        /// What the command has printed there. Without it, it is read from stdin.
        request: Option<String>,
        /// Don't ask. Only for a program that shows somebody the request itself.
        #[arg(long)]
        yes: bool,
    },
    /// Whose approval it takes now, and what the configuration file says.
    List {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
    /// Go by the operators in the configuration file from now on. Takes the approval of
    /// those before them. Stop IAMS first.
    Change {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// What an operator has sent back, if the command asks for their approval. Can be
        /// given more than once.
        #[arg(long)]
        approval: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// Make a recovery key, which opens backups. Best on another machine than the one
    /// that IAMS runs on: that one needs only the public half, which is printed.
    NewKey {
        /// File to create for the key. Keep it away from IAMS and from the backups.
        output: PathBuf,
        /// Ask for a passphrase, which it takes from then on to use the key. If all who know
        /// it have forgotten it, the backups for this key are worth nothing.
        #[arg(long)]
        passphrase: bool,
    },
    /// Make a backup for the keys in `backup.recovery_keys`: accounts, roles,
    /// applications, keys, the audit log and the settings. The server can go on in the
    /// meantime. Passwords in environment variables are not in it, and nor are keys that
    /// a signing agent has.
    Create {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// A new file, or a folder, where it gets a name with the time.
        to: PathBuf,
    },
    /// Open a backup, check everything in it, and say what is in it and what isn't.
    /// Changes nothing, and needs neither the server nor its settings.
    Check {
        #[command(flatten)]
        backup: WhichBackup,
        /// Write the configuration file that is in the backup to this new file.
        #[arg(long)]
        settings_to: Option<PathBuf>,
    },
    /// Go on from a backup, in an empty data folder and an empty store. Everybody has to
    /// sign in again. If it is interrupted, run the same command again.
    Restore {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        #[command(flatten)]
        backup: WhichBackup,
        /// The digest of the backup, from somewhere else: what `iams backup create` said, or
        /// a mail from IAMS. Nobody can make a false backup that has it.
        #[arg(long, value_name = "SHA256")]
        digest: Option<String>,
        /// Go on although nothing shows that this backup is a real one: a later log says
        /// nothing about it, or there is no digest to compare it with.
        #[arg(long)]
        not_on_record: bool,
        /// Keep what is signed with the master key, although the log doesn't say that IAMS
        /// has done that. Only if you know where all of it comes from.
        #[arg(long)]
        keep_unexplained: bool,
        /// Seal and sign everything with a new master key. If somebody was root on the old
        /// machine, they may have the old one.
        #[arg(long)]
        new_master_key: bool,
        /// Write the new master key to this file, and not into the data folder: for one that
        /// comes from a TPM, a KMS or an HSM. You put it there.
        #[arg(long, requires = "new_master_key")]
        new_key_to: Option<PathBuf>,
        /// No password counts any more, no authenticator app and no recovery code. Passkeys
        /// do; everybody else is to be invited.
        #[arg(long, requires = "new_master_key")]
        forget_passwords: bool,
        /// Nobody was in the old machine, and only the key may have been seen by somebody.
        #[arg(long, requires = "new_master_key", conflicts_with = "intruder_since")]
        nobody_was_in: bool,
        /// Go by the operators in the configuration file from now on, whoever they were
        /// before.
        #[arg(long)]
        operators_anew: bool,
    },
}

/// A backup, and what else is known.
#[derive(Debug, clap::Args)]
struct WhichBackup {
    /// The backup.
    file: PathBuf,
    /// File with a recovery key, or - to type it in.
    #[arg(long)]
    key: PathBuf,
    /// A later copy of the audit log, or that of another instance. What was taken away
    /// since the backup is then taken away again: disabled accounts, roles, sign-ins.
    /// Can be given more than once.
    #[arg(long)]
    log: Vec<PathBuf>,
    /// Since when somebody else may have been in, such as 2026-12-26T14:30:00+11:00.
    /// Accounts that were made or changed since are switched off, and such roles and
    /// applications left out.
    #[arg(long, value_parser = parse_moment)]
    intruder_since: Option<u64>,
}

impl WhichBackup {
    fn open(&self) -> Result<Backup, String> {
        let failed = |path: &Path| {
            let path = path.display().to_string();
            move |e: std::io::Error| format!("{path}: {e}")
        };
        let key = read_key_file(&self.key, "the recovery key")?;
        let key = backup::read_key(&key, passphrase)?;
        let locked = std::fs::read(&self.file).map_err(failed(&self.file))?;
        let opened = Backup::open(&locked, &key);
        let mut opened = opened.map_err(|e| format!("{}: {e}", self.file.display()))?;
        for path in &self.log {
            let copy = std::fs::read(path).map_err(failed(path))?;
            let is = opened.add_log(&copy);
            let is = is.map_err(|e| format!("{}: {e}", path.display()))?;
            println!("log:          {} {is}", path.display());
        }
        Ok(opened)
    }
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Generate a new active signing key. Restart to apply. Older keys then
    /// lose their secret half, and stay trusted for a week.
    Rotate {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Somebody may have a copy of an older key: trust none of them any more
        /// after the restart. Everybody gets new tokens then.
        #[arg(long)]
        forget_older: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DecoyCommand {
    /// Print a secret that raises an alarm when somebody tries it. Leave it
    /// where intruders look for secrets: in a script, an old configuration
    /// file, a wiki, a mailbox, a password manager. Tell those who work there.
    Secret {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Where you are going to leave it, so that the alarm can say so: up to
        /// 16 letters, digits and signs. The same place gets the same secret.
        #[arg(long)]
        place: String,
        /// Make it look like a refresh token, not like a client secret.
        #[arg(long)]
        refresh_token: bool,
    },
    /// Show which accounts are decoys. Create one with POST /admin/v1/users
    /// and "decoy": true; nothing in the store or the admin API tells it apart.
    Accounts {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Verify the audit log's hash chain.
    Verify {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Where the log ended at some time, from an e-mail or the system's log. Fails
        /// if it has lost records since. Can be given more than once.
        #[arg(long)]
        end: Vec<End>,
    },
}

/// `iams decoy accounts`
async fn decoy_accounts(cfg: &Config) -> Result<(), String> {
    let decoys = Decoys::new(load_secrets(cfg)?.decoys);
    let store = runtime::open_store(cfg, None).await;
    let store = store.map_err(|e| e.to_string())?;
    let mut found = 0;
    for tenant in store.list_tenants().await.map_err(|e| e.to_string())? {
        let users = store.list_users(tenant.id).await;
        for user in users.map_err(|e| e.to_string())? {
            if decoys.is_account(user.id) {
                found += 1;
                show(&format!("{}/{}  {}", tenant.slug, user.username, user.id));
            }
        }
    }
    if found == 0 {
        println!("there are none");
    }
    Ok(())
}

/// Wipes memory whenever any of it is given back. A password that arrives in a
/// request leaves copies in every parser and buffer it goes through.
#[global_allocator]
static WIPING: ZeroAlloc<System> = ZeroAlloc(System);

fn main() -> ExitCode {
    iams_fault::install();
    let protection = harden::protect_memory();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        // Nobody may be reading the log. That is no reason to stop, as it would
        // be if there were no way to report the problem either.
        .log_internal_errors(false)
        .init();
    let result = run(Cli::parse(), protection);
    if let Err(e) = &result {
        let _ = writeln!(std::io::stderr(), "error: {}", plain(e));
    }
    #[cfg(target_os = "linux")]
    iams_server::output::finish();
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Something with names in it, which are other people's input.
fn show(text: &str) {
    println!("{}", plain(text));
}

fn load(config: &Path) -> Result<Config, String> {
    let cfg = Config::load(config).map_err(|e| e.to_string())?;
    if let Some(advice) = &cfg.advice {
        tracing::warn!("{advice}");
    }
    Ok(cfg)
}

/// For a command that works with the data of a server.
fn load_for_data(config: &Path) -> Result<Config, String> {
    let cfg = load(config)?;
    let data = &cfg.server.data_dir;
    // If it isn't there, somebody else says so.
    if data.exists()
        && let Some(user) = files::act_for_owner(data)?
    {
        eprintln!(
            "note: going on as the user with ID {user}, whom {} belongs to",
            data.display()
        );
    }
    Ok(cfg)
}

fn run(cli: Cli, protection: Protection) -> Result<(), String> {
    match cli.command {
        Command::Serve {
            config,
            with_porter,
            quorum_grants,
            quorum_issuer,
        } => {
            if let Some(_pin) = quorum_issuer {
                #[cfg(target_os = "linux")]
                return operators::quorum::issuer::entry::serve(&config, &_pin)
                    .map_err(|_| "supervised issuer stopped".into());
                #[cfg(not(target_os = "linux"))]
                return Err("supervised issuer requires Linux".into());
            }
            if let Some(_pin) = quorum_grants {
                #[cfg(target_os = "linux")]
                return iams_server::porter::grant::process::run(&config, &_pin)
                    .map_err(|_| "grant Porter stopped".into());
                #[cfg(not(target_os = "linux"))]
                return Err("supervised grants require Linux".into());
            }
            let cfg = load(&config)?;
            let is_set = |name: &str| std::env::var(name).ok();
            let metrics = cfg.metrics.as_ref();
            let token = metrics.map(|m| Token::configured(m, with_porter, is_set));
            let token = token.transpose().map_err(|e| e.to_string())?.flatten();
            if !with_porter && enroll::is_needed(&cfg) {
                enroll::wait(&config)?;
            }
            #[cfg(target_os = "linux")]
            if cfg.server.isolation != Isolation::Off && !with_porter {
                if cfg.back.is_none() {
                    launch_console(&cfg)?;
                }
                let metrics = metrics.zip(token.as_ref());
                let Err(e) = iams_server::porter::launch(&config, metrics);
                tracing::warn!("cannot start a process for connections: {e}");
            }
            if cfg.back.is_some() {
                return serve_front(&config, &cfg, token.as_ref(), protection, with_porter);
            }
            for problem in files::check(&config, &cfg.server.data_dir) {
                tracing::warn!("{problem}");
            }
            serve(cfg, token, protection, with_porter)
        }
        Command::Collector {
            command: collector::Command::Instance { config },
        } => {
            let entry = collector::instance_entry(&load_for_data(&config)?)?;
            print!("{entry}");
            Ok(())
        }
        Command::Collector { command } => collector::run(command, shutdown_requested),
        #[cfg(target_os = "linux")]
        Command::Front { config } => serve_as_front(&config, protection),
        Command::KeeperKey { file } => {
            let folder = file.parent().filter(|f| !f.as_os_str().is_empty());
            files::act_for_owner(folder.unwrap_or(Path::new(".")))?;
            let key = iams_crypto::keeper::KeeperSecret::generate();
            keystore::write_private(&file, key.to_text().as_bytes()).map_err(|e| e.to_string())?;
            println!("{}", key.public());
            Ok(())
        }
        Command::Instance { command } => run_instance(command),
        Command::Enter { config } => {
            #[cfg(target_os = "linux")]
            iams_server::enroll::end_with_the_parent()?;
            let cfg = load(&config)?;
            let from = master_key(&cfg)?;
            block_on(enroll::enter(&cfg, &from))
        }
        Command::LinkKey { file } => {
            let folder = file.parent().filter(|f| !f.as_os_str().is_empty());
            files::act_for_owner(folder.unwrap_or(Path::new(".")))?;
            let key = LinkKey::open(&file).map_err(|e| e.to_string())?;
            println!("{}", key.public());
            Ok(())
        }
        #[cfg(target_os = "linux")]
        Command::Cable { config } => iams_server::link::front::run(&config),
        #[cfg(target_os = "linux")]
        Command::Keeper => iams_server::keeper::run(),
        #[cfg(target_os = "linux")]
        Command::Scanner { supervised } => {
            iams_server::scanner::run(supervised).map_err(|_| "scanner stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::QuorumKey { file, purpose } => {
            let parent = file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            files::act_for_owner(parent)?;
            let key = operators::quorum::signing::create(&file, purpose)
                .map_err(|_| "signer key creation failed".to_string())?;
            println!("{key}");
            Ok(())
        }
        #[cfg(target_os = "linux")]
        Command::QuorumJournal {
            journal,
            key,
            checkpoint,
            after_a_crash,
        } => {
            // Whoever starts them needs it. Root only does what they could do.
            let folder = journal.parent().filter(|p| !p.as_os_str().is_empty());
            files::act_for_owner(folder.unwrap_or(Path::new(".")))?;
            let done = operators::quorum::journal::command(
                &journal,
                key.as_deref(),
                checkpoint.as_deref(),
                after_a_crash,
            )?;
            println!("{}", done.checkpoint);
            eprintln!("{}", done.summary);
            Ok(())
        }
        #[cfg(target_os = "linux")]
        Command::FamilyHolds { journal, pin } => {
            operators::quorum::holds::family::run(&journal, &pin)
                .map_err(|_| "family journal stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::IssuerVerifier { audit, pin } => {
            operators::quorum::issuer::entry::verifier(&audit, &pin)
                .map_err(|_| "issuer verifier stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::EvidencePorter { pin } => {
            operators::quorum::order::tokens::process::credentials::run_evidence(&pin)
                .map_err(|_| "evidence Porter stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::CredentialPorter { pin } => {
            operators::quorum::order::tokens::process::credentials::run(&pin)
                .map_err(|_| "credential Porter stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::TokenOrderer {
            key,
            pin,
            recovery_only,
        } => {
            use operators::quorum::order::tokens::process;
            if recovery_only {
                process::recover(&key, &pin)
            } else {
                process::run(&key, &pin)
            }
            .map_err(|_| "token ordering service stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::GrantOrderer { key, holds, pin } => {
            operators::quorum::order::process::run(&key, &holds, &pin)
                .map_err(|_| "ordering service stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::QuorumSigner { key, root, domain } => {
            operators::quorum::signing::run(&key, &root, &domain)
                .map_err(|_| "signer stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::VoteRelay {
            key,
            local,
            coordinator,
        } => iams_server::link::votes::process::run(&key, local, coordinator)
            .map_err(|_| "voting relay stopped".into()),
        #[cfg(target_os = "linux")]
        Command::Voter { key, journal, pin } => {
            iams_server::operators::quorum::private::run(&key, &journal, &pin)
                .map_err(|_| "voter stopped".into())
        }
        #[cfg(target_os = "linux")]
        Command::Console { parent } => console::run(parent),
        #[cfg(target_os = "linux")]
        Command::Porter { config } => {
            iams_server::porter::run(Config::load(&config).map_err(|e| e.to_string())?)
        }
        #[cfg(not(target_os = "linux"))]
        Command::Keeper
        | Command::Porter { .. }
        | Command::Console { .. }
        | Command::Front { .. }
        | Command::Cable { .. } => Err("only available on Linux".into()),
        Command::PrepareDatabase { config, role } => {
            let cfg = load(&config)?;
            if cfg.storage.backend != Backend::Postgres {
                return Err("storage.backend is not \"postgres\"".into());
            }
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    let database = runtime::open_database(&cfg, None).await?;
                    database.grant(&role).await?;
                    database.close().await;
                    Ok::<_, StartupError>(())
                })
                .map_err(|e| e.to_string())?;
            println!(
                "ok: the tables are up to date; now put role {role} in ${} and start the server",
                cfg.storage.database_url_env
            );
            Ok(())
        }
        Command::SignRecords {
            config,
            accept,
            approval,
            while_others_run,
            with_sign_in_methods,
        } => {
            let cfg = load_for_data(&config)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(accept::sign_records(
                    &cfg,
                    master_key(&cfg)?,
                    &Accepted {
                        accept,
                        approvals: approval,
                        while_others_run,
                        with_ways_in: with_sign_in_methods,
                    },
                    &mut |line| show(&line),
                ))
        }
        Command::EnableAccount {
            config,
            tenant,
            username,
            approval,
        } => {
            let cfg = load_for_data(&config)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(accept::enable_account(
                    &cfg,
                    master_key(&cfg)?,
                    tenant.as_deref(),
                    &username,
                    &approval,
                ))
                .map(|said| show(&format!("ok: {said}")))
        }
        Command::Administrators {
            config,
            accept,
            approval,
        } => {
            let cfg = load_for_data(&config)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(administrators::administrators(
                    &cfg,
                    master_key(&cfg)?,
                    &administrators::Accepted {
                        accept,
                        approvals: approval,
                    },
                    &mut |line| show(&line),
                ))
        }
        Command::LetIn {
            config,
            tenant,
            email,
            no_email,
            role,
            nobody_else,
            username,
            approval,
        } => {
            let cfg = load_for_data(&config)?;
            let whom = Whom {
                tenant,
                username,
                email: no_email.then_some(None).or(email.map(Some)),
                role,
                nobody_else,
                approvals: approval,
            };
            let let_in = block_on(let_in::let_in(&cfg, master_key(&cfg)?, &whom))?;
            show(&format!(
                "ok: {}\n\n{}",
                let_in.link,
                let_in.says.trim_end()
            ));
            Ok(())
        }
        Command::TakeBack {
            config,
            intruder_since,
            accept,
            keep,
            keep_by,
            log,
            approval,
            while_others_run,
        } => {
            let cfg = load_for_data(&config)?;
            let wanted = takeback::Wanted {
                since: intruder_since,
                accept,
                approvals: approval,
                while_others_run,
                keep: keep.into_iter().collect(),
                keep_by: keep_by.into_iter().collect(),
                logs: log,
            };
            let master_key = master_key(&cfg)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(takeback::run(&cfg, master_key, &wanted, &mut |line| {
                    show(&line);
                }))
        }
        Command::ReplaceMasterKey {
            config,
            intruder_since,
            nobody_was_in,
            forget_passwords,
            keep_unexplained,
            log,
            new_key_to,
            approval,
            accept,
            while_others_run,
        } => {
            let cfg = load_for_data(&config)?;
            let wanted = backup::Wanted {
                how: How {
                    intruder_since,
                    new_master_key: Some(new_key_to.map_or(NewKey::InDataFolder, NewKey::To)),
                    forget_passwords,
                    operators_anew: false,
                },
                nobody_was_in,
                keep_unexplained,
                logs: log,
                approvals: approval,
                accept,
                while_others_run,
            };
            let from = master_key(&cfg)?;
            block_on(backup::replace_master_key(
                &cfg,
                from,
                &wanted,
                &mut |line| show(line.trim_end()),
            ))
        }
        Command::Operator { command } => run_operator(command),
        Command::FindSecrets { paths } => find_secrets(&paths),
        Command::CheckIsolation { config } => check_isolation(&config),
        Command::CheckHardware { config } => {
            let cfg = config.map(|c| Config::load(&c)).transpose();
            let security = cfg.map_err(|e| e.to_string())?.map(|c| c.security);
            check_hardware(&security.unwrap_or_default()).map_err(|e| e.to_string())
        }
        Command::Attempt {
            config,
            role,
            attempt,
            service,
        } => {
            // Whoever has started this has been given advice already.
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            let needs = needs_of(role, &cfg);
            let data_dir = &cfg.server.data_dir;
            let master_key = match master_key(&cfg)? {
                MasterKeyFrom::File(path) => Some(path),
                MasterKeyFrom::Folder | MasterKeyFrom::Command(_) => None,
            };
            let target = service.or_else(|| attempt.target(data_dir, master_key));
            if target.as_ref().is_some_and(|t| !t.exists()) {
                println!("{NOTHING_THERE}");
                return Ok(());
            }
            if cfg.server.isolation != Isolation::Off {
                confine::confine(&needs)?;
            }
            if let Err(e) = attempt.make(&target.unwrap_or_default(), &needs) {
                println!("{e}");
            }
            Ok(())
        }
        Command::QuorumStatus {
            config,
            root: Some(root),
            domain,
            challenge,
            ..
        } => {
            use iams_server::operators::quorum::membership::lease::Lease;
            const INVALID: &str = "membership proof rejected";
            let pin = |value: Option<String>| {
                value
                    .filter(|s| s.len() == 43)
                    .and_then(|s| iams_crypto::b64::decode(&s))
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(INVALID)
            };
            if config.is_some() {
                return Err(INVALID.to_string());
            }
            let (epoch, until) = Lease::inspect(
                std::io::stdin().lock(),
                pin(Some(root))?,
                pin(domain)?,
                pin(challenge)?,
                &SystemClock,
            )
            .ok_or(INVALID)?;
            println!(
                "membership_verified=true confirmed_epoch={epoch} enrolled=5 lease_until={until} quorum_enforced=false activation_available=false active_epoch=none eligible_voters=0"
            );
            Ok(())
        }
        Command::QuorumStatus {
            config,
            challenge: Some(_challenge),
            metrics: _metrics,
            ..
        } => {
            #[cfg(target_os = "linux")]
            {
                use iams_server::operators::quorum::readiness::Profile;
                const INVALID: &str = "grant readiness proof rejected";
                let profile = Profile::load(&config.ok_or(INVALID)?).map_err(|_| INVALID)?;
                let scope = profile.scope();
                let rejected = if profile.issuer() {
                    "issuer readiness proof rejected"
                } else {
                    INVALID
                };
                if _metrics {
                    let samples = profile
                        .metrics(std::io::stdin().lock(), &_challenge, &SystemClock)
                        .ok_or(rejected)?;
                    print!("{samples}");
                    return Ok(());
                }
                let report = profile
                    .report(std::io::stdin().lock(), &_challenge, &SystemClock)
                    .ok_or(rejected)?;
                let reachability = match report.responding {
                    Some(n) => format!("responding_voters={n} threshold_observed={}", n >= 3),
                    None => "reachability=unknown".to_string(),
                };
                println!(
                    "scope={scope} signer_and_orderer_verified=true active_epoch={} eligible_voters=5 threshold=3 proof_until={} {reachability} service_wide_enforcement=false",
                    report.epoch, report.until
                );
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                drop(config);
                Err("supervised grants require Linux".into())
            }
        }
        Command::QuorumStatus { config, .. } => {
            let config = config.unwrap_or_else(|| "iams.toml".into());
            #[cfg(target_os = "linux")]
            if let Ok(profile) = iams_server::operators::quorum::readiness::Profile::load(&config) {
                let scope = profile.scope();
                println!(
                    "scope={scope} profile_configured=true live_proof=false active_epoch=unknown eligible_voters=unknown scanner_required=true service_wide_enforcement=false"
                );
                return Ok(());
            }
            let cfg = Config::load(&config).map_err(|_| "configuration rejected".to_string())?;
            let count = cfg.operators.as_ref().map_or(0, |ops| ops.keepers().len());
            println!(
                "quorum_enforced=false activation_available=false active_epoch=none eligible_voters=0 configured_identities={count} scanner_configured={}",
                cfg.server.scan_errands
            );
            Ok(())
        }
        Command::CheckConfig { config } => {
            #[cfg(target_os = "linux")]
            if let Ok(profile) = iams_server::operators::quorum::readiness::Profile::load(&config) {
                let kind = if profile.issuer() {
                    "OIDC issuer"
                } else {
                    "grant"
                };
                println!(
                    "valid supervised {kind} profile, requires an independent launcher and live proofs"
                );
                return Ok(());
            }
            let cfg = load(&config)?;
            // What it logs is about something that nobody keeps.
            let quietly =
                tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::new());
            let tried = block_on(async { Ok(runtime::try_out(&cfg).await) })?;
            drop(quietly);
            let elsewhere =
                tried.map_err(|e| format!("IAMS would not start with this file: {e}"))?;
            println!(
                "ok: issuer {} with {} tenant(s)",
                cfg.server.issuer,
                cfg.tenants.len()
            );
            if let Some(to_do) = cfg.operators().and_then(|o| administrators::what_to_do(&o)) {
                println!("note: {to_do}");
            }
            for role in elsewhere {
                println!(
                    "note: an account has the role {role}, which isn't in this file; IAMS only \
                     starts if that role is there already"
                );
            }
            if !cfg.is_https() {
                println!("warning: issuer is not HTTPS - development use only");
            }
            if !cfg.supports_passkeys() {
                println!("warning: passkeys need an issuer with a domain name, not an IP address");
            }
            runtime::password_screen(&cfg).map_err(|e| e.to_string())?;
            match (
                &cfg.security.breached_passwords_file,
                cfg.security.breached_passwords,
            ) {
                (Some(path), _) => {
                    let about = BreachedPasswords::open(path)
                        .and_then(|list| list.describe())
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    println!(
                        "leaked passwords: refused, using {} ({about})",
                        path.display()
                    );
                    if let Some(advice) = runtime::outdated_list(&cfg, SystemTime::now()) {
                        println!("warning: {advice}");
                    }
                }
                (None, BreachedPasswordsMode::Online) => println!(
                    "leaked passwords: refused, asking {} (it is never told the password)",
                    cfg.security.breached_passwords_url
                ),
                (None, BreachedPasswordsMode::Off) => {
                    println!("warning: leaked passwords are not refused");
                }
            }
            match &cfg.email {
                Some(e) => println!(
                    "alerts: by e-mail through {}:{} (try it: iams test-email --to you@example.com)",
                    e.smtp_host,
                    e.port()
                ),
                None => println!("warning: no [email] section; nobody is told about break-ins"),
            }
            match &cfg.email {
                Some(e) if e.security_contacts.is_empty() => println!(
                    "warning: no email.security_contacts; attacks are only reported in the \
                     system's log"
                ),
                Some(e) => println!("attacks: reported to {}", e.security_contacts.join(", ")),
                None => {}
            }
            match cfg.operators() {
                Some(operators) => println!(
                    "commands that give power away: with the approval of {}",
                    operators.describe()
                ),
                None => println!(
                    "note: no [operators]; whoever can run commands as IAMS needs nobody's \
                     approval to let somebody in or take changes back (see `iams operator --help`)"
                ),
            }
            if let Some(command) = &cfg.server.master_key_command {
                println!("master key: printed by {}", command[0]);
            }
            if let Some(agent) = cfg.server.signing_agent() {
                let socket = agent.socket.display();
                println!("tokens: signed with the key {} in {socket}", agent.key);
            }
            for policy in cfg.tenants.iter().flat_map(|t| &t.policies) {
                println!("{}", policy.describe(SystemClock.now()));
            }
            if enroll::is_needed(&cfg) {
                println!(
                    "instances: only those that the operators have approved (see `iams instance \
                     list`)"
                );
            } else if let Some(path) = &keystore::keeper_key(&cfg.server) {
                // The service has to be able to read it, and root could read any.
                let data = Some(&*cfg.server.data_dir).filter(|data| data.exists());
                if let Some(folder) = data.or(path.parent()) {
                    files::act_for_owner(folder)?;
                }
                let public = keystore::keeper_secret(path, cfg.operators.as_ref())
                    .map_err(|e| e.to_string())?
                    .public();
                println!("keeper identity: {public} (listed in the configuration file)");
            } else if !cfg.storage.is_alone() {
                println!(
                    "note: other instances may use the same database. If this is the only one, \
                     say so with only_instance = true under [storage]: then nothing counts that \
                     somebody else signs with a copy of the master key, whoever they say they are"
                );
            }
            for weakness in cfg.weaknesses() {
                println!("warning: {weakness}");
            }
            if cfg.security.attack_accounts == 0 {
                println!("warning: attack_accounts = 0; attacks on many accounts go unnoticed");
            }
            if cfg.security.unused_accounts_days == 0 {
                println!(
                    "warning: unused_accounts_days = 0; the accounts of people who have left work \
                     until somebody disables them"
                );
            }
            if cfg.security.new_browser_code == NewBrowserCode::Never {
                println!("warning: a stolen password is enough to sign in from anywhere");
            } else if cfg.email.is_none() && cfg.security.attack_accounts > 0 {
                println!(
                    "note: without [email], new browsers get no codes. If somebody has the \
                     password of an account without a second factor during an attack, the account \
                     only opens in browsers that it knows until an administrator unlocks it"
                );
            }
            match cfg.security.rate_limit_per_minute {
                0 => println!(
                    "warning: rate_limit_per_minute = 0; one address can keep the server busy"
                ),
                n => {
                    let most = |(bits, times): (u32, u32)| {
                        let tries = runtime::network_tries(n).saturating_mul(times);
                        format!("{tries} from a /{bits}")
                    };
                    println!(
                        "limits: {n} requests a minute from one address; passwords from new \
                         browsers in larger IPv6 networks: {}",
                        NETWORKS.map(most).join(", ")
                    );
                }
            }
            for source in cfg.tenants.iter().flat_map(|t| &t.provisioning) {
                println!(
                    "provisioning: {} says who works there, until {}",
                    source.name, source.expires
                );
            }
            if !cfg.security.admin_require_mfa {
                println!("warning: the admin API accepts sign-ins with only a password");
            } else if !cfg.security.admin_require_passkey {
                println!(
                    "note: a fake sign-in page can still collect what administrators type; once \
                     each of them has a passkey, set admin_require_passkey = true"
                );
            }
            for (role, users) in cfg.all_powerful_roles() {
                println!(
                    "note: role {role} ({users} user(s)) reaches every area of the admin API; \
                     keep it for emergencies and give everyday administrators narrower roles"
                );
            }
            Ok(())
        }
        Command::HashPassword => {
            let password =
                ask::secret("Enter the password and press Enter (input is read from stdin)")?;
            if password.is_empty() {
                return Err("empty password".into());
            }
            if let Err(problem) = PasswordPolicy::default().check(&password, "") {
                eprintln!("warning: {problem}");
            }
            let hash = PasswordHasher::recommended()
                .hash(&password)
                .map_err(|e| e.to_string())?;
            println!("{hash}");
            Ok(())
        }
        Command::NewClientSecret => {
            let secret = Kind::ClientSecret.generate();
            let hash = PasswordHasher::recommended()
                .hash(&secret)
                .map_err(|e| e.to_string())?;
            println!("client_secret = {secret}   # give this to the application, then discard");
            println!("secret_hash   = \"{hash}\"   # put this in iams.toml");
            Ok(())
        }
        Command::NewProvisioningToken { name } => {
            validate::slug(&name).map_err(|e| e.to_string())?;
            let token = Kind::ProvisioningToken.generate();
            let today = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
            let day = today.date();
            let expires = day.checked_add(jiff::Span::new().days(365));
            println!("token = {token}   # give this to {name}, then discard");
            println!();
            println!("# put this in iams.toml, below the [[tenants]] that it is for");
            println!("[[tenants.provisioning]]");
            println!("name = {name:?}");
            println!("token_hash = {:?}", hash::fingerprint(&token));
            println!("expires = \"{}\"", expires.map_err(|e| e.to_string())?);
            println!("email_domains = [\"example.com\"]   # where new accounts have their address");
            println!("# networks = [\"203.0.113.0/24\"]   # the only ones the token is good in");
            Ok(())
        }
        Command::NewClientKey { output } => {
            let (private, public) = client_key::new_key();
            keystore::write_private(&output, private.as_bytes()).map_err(|e| e.to_string())?;
            let jwk = public.jwk();
            let fields: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(jwk).map_err(|e| e.to_string())?;
            let fields: Vec<_> = fields.iter().map(|(k, v)| format!("{k} = {v}")).collect();
            println!(
                "The private key is in {}. Only the application may read it.\n",
                output.display()
            );
            println!("Put this in iams.toml, in place of secret_hash:");
            println!("keys = [{{ {} }}]\n", fields.join(", "));
            println!("or send this to PUT /admin/v1/clients/<client_id>/jwks:");
            println!("{{\"keys\":[{jwk}]}}");
            Ok(())
        }
        Command::DownloadBreachedPasswords {
            output,
            min_count,
            workers,
            url,
        } => download_list(
            &output,
            &DownloadOptions {
                url,
                workers,
                min_count,
                ranges: breached::PREFIXES,
                attempts: 8,
            },
        ),
        Command::TestEmail { config, to } => {
            let cfg = load(&config)?;
            let email = cfg.email.as_ref().ok_or("there is no [email] section")?;
            let unused = Arc::new(iams_audit::AuditLog::new(
                [0; 32],
                Box::new(Arc::new(iams_audit::MemorySink::default())),
                None,
            ));
            let clock = Arc::new(iams_core::SystemClock);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    Mailer::new(email, &cfg.server.issuer, unused, clock)?
                        .send_test(&to)
                        .await
                })
                .map_err(|e| e.to_string())?;
            println!("ok: the mail server accepted the message; check that it arrived");
            Ok(())
        }
        Command::ImportBreachedPasswords { input, output } => {
            let describe = |p: &PathBuf, e: std::io::Error| format!("{}: {e}", p.display());
            let from = std::fs::File::open(&input).map_err(|e| describe(&input, e))?;
            // Never overwrite: `output` may be a list already in use.
            let to = std::fs::File::create_new(&output).map_err(|e| describe(&output, e))?;
            let len = from.metadata().map_err(|e| describe(&input, e))?.len();
            let passwords = breached::import(from, len, to).map_err(|e| {
                // Only what was created here, and it is of no use.
                let _ = std::fs::remove_file(&output);
                describe(&input, e)
            })?;
            println!(
                "ok: {passwords} passwords; set security.breached_passwords_file = {output:?}"
            );
            Ok(())
        }
        Command::Keys {
            command:
                KeysCommand::Rotate {
                    config,
                    forget_older,
                },
        } => {
            let cfg = load_for_data(&config)?;
            if cfg.server.signing_agent.is_some() {
                return Err(
                    "the key for tokens is in the signing agent: put a new one there, its \
                     fingerprint in server.signing_key, and restart iams. The old one stays \
                     trusted for a week, unless you delete its file in the folder signing before \
                     that"
                        .into(),
                );
            }
            let secrets = load_secrets(&cfg)?;
            let kid = keystore::generate_signing_key(
                &cfg.server.data_dir,
                &secrets,
                cfg.server.signing_alg,
                iams_core::SystemClock.now(),
            )
            .map_err(|e| e.to_string())?;
            println!(
                "new {} signing key {kid}; restart iams to start using it",
                cfg.server.signing_alg
            );
            if forget_older {
                let data = &cfg.server.data_dir;
                let older = keystore::forget_other_signing_keys(data, &secrets, &kid);
                let older = older.map_err(|e| {
                    format!("cannot delete the older keys in the folder signing: {e}")
                })?;
                println!("older keys that nobody trusts from then on: {older}");
            }
            Ok(())
        }
        Command::Decoy {
            command:
                DecoyCommand::Secret {
                    config,
                    place,
                    refresh_token,
                },
        } => {
            let cfg = load_for_data(&config)?;
            let place = Place::named(&place).ok_or_else(|| {
                format!("--place takes up to {LONGEST_PLACE} letters, digits and signs, no spaces")
            })?;
            let kind = if refresh_token {
                Kind::RefreshToken
            } else {
                Kind::ClientSecret
            };
            let decoys = Decoys::new(load_secrets(&cfg)?.decoys);
            println!("{}", decoys.secret(kind, &place));
            Ok(())
        }
        Command::Decoy {
            command: DecoyCommand::Accounts { config },
        } => {
            let cfg = load_for_data(&config)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(decoy_accounts(&cfg))
        }
        Command::Backup { command } => run_backup(command),
        Command::Audit {
            command: AuditCommand::Verify { config, end: ends },
        } => {
            let cfg = load_for_data(&config)?;
            let secrets = load_secrets(&cfg)?;
            let path = runtime::audit_path(&cfg.server.data_dir);
            std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let (log, v) = secrets
                .audit_key
                .with(|key| iams_audit::verify_jsonl(key, &path))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if v.count == 0 {
                // Every start of the server is on record.
                return Err(format!("there is nothing in {}", path.display()));
            }
            let outline = Outline::of(&log);
            for end in ends {
                let had = end.records();
                let problem = match outline.fits(&end) {
                    Fit::Yes => {
                        println!("ok: {end} is part of it");
                        continue;
                    }
                    Fit::CutOff(left) => format!(
                        "records are missing: there were {had} once, and now there are {left}"
                    ),
                    Fit::Rewritten => format!(
                        "records were replaced: the one that was number {had} once is another one"
                    ),
                    Fit::AnotherLog => format!("{end} is about another log"),
                };
                return Err(format!("{}: {problem}", path.display()));
            }
            println!(
                "ok: {} record(s) in {} verified; it ends at {}",
                v.count,
                path.display(),
                outline
                    .end()
                    .map_or_else(|| "-".into(), |end| end.to_string())
            );
            if let Some(note) = runtime::unfinished_records(&v) {
                println!("{note}");
            }
            let standing = Standing::of(&log);
            if let Some(operators) = &standing.operators {
                println!("operators: {}", operators.in_full());
            }
            let zone = runtime::time_zone(&cfg);
            match standing.report(&log, &zone) {
                Some(report) => Err(report),
                None => Ok(()),
            }
        }
    }
}

fn run_instance(command: InstanceCommand) -> Result<(), String> {
    let (config, change) = match command {
        InstanceCommand::Key { config } => {
            println!("{}", enroll::identity(&load_for_data(&config)?)?);
            return Ok(());
        }
        InstanceCommand::List { config } => {
            let cfg = load_for_data(&config)?;
            let from = master_key(&cfg)?;
            show(&block_on(enroll::list(&cfg, &from))?);
            return Ok(());
        }
        InstanceCommand::Add {
            config,
            keys,
            approval,
        } => {
            let add = keys.into_iter().collect();
            let change = Change {
                add,
                approvals: approval,
                ..Change::default()
            };
            (config, change)
        }
        InstanceCommand::Remove {
            config,
            keys,
            approval,
        } => {
            let remove = keys.into_iter().collect();
            let change = Change {
                remove,
                approvals: approval,
                ..Change::default()
            };
            (config, change)
        }
    };
    let cfg = load_for_data(&config)?;
    let from = master_key(&cfg)?;
    block_on(enroll::change(&cfg, &from, &change, &mut |line| {
        show(&line)
    }))
}

fn run_operator(command: OperatorCommand) -> Result<(), String> {
    let (now, zone) = (SystemClock.now(), TimeZone::system());
    match command {
        OperatorCommand::NewKey {
            output,
            no_passphrase,
        } => {
            let passphrase = (!no_passphrase).then(ask::new_passphrase).transpose()?;
            let passphrase = passphrase.as_ref().map(|p| p.as_str());
            let public = operators::new_key(&output, passphrase)?;
            println!(
                "The operator key {} is in {}. Whoever has it{} can approve commands that give \
                 power away: keep it on your own computer, or in a password manager, and never on \
                 the machine that IAMS runs on.\n",
                public.name(),
                output.display(),
                passphrase.map_or("", |_| " and the passphrase"),
            );
            println!(
                "Put this in iams.toml, with the keys of the other operators:\n\n[operators]\n\
                 keys = [\"{public}\"]\nneeded = 1"
            );
            Ok(())
        }
        OperatorCommand::Approve { key, request, yes } => {
            let secret = read_key_file(&key, "your operator key")?;
            let request = match request {
                Some(request) => request,
                None => ask::line("Paste the request and press Enter")?,
            };
            eprintln!("{}", operators::describe(&request, now, &zone)?);
            if !yes {
                let says = ask::line("Do you approve this? Type yes, and nothing else")?;
                if says.trim() != "yes" {
                    return Err("not approved".into());
                }
            }
            // Until here, nobody could have done anything with the key.
            let secret = operators::read_key(&secret, passphrase)?;
            println!("{}", operators::approve(&request, &secret, now)?);
            Ok(())
        }
        OperatorCommand::List { config } => {
            let cfg = load_for_data(&config)?;
            let secrets = load_secrets(&cfg)?;
            let path = runtime::audit_path(&cfg.server.data_dir);
            let (log, _) = secrets
                .audit_key
                .with(|key| iams_audit::verify_jsonl(key, &path))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let of =
                |all: Option<&Operators>| all.map_or_else(|| "none".into(), Operators::in_full);
            let standing = Standing::of(&log);
            println!("on record:     {}", of(standing.operators.as_ref()));
            let wanted = cfg.operators();
            let wanted = wanted.map(|wanted| wanted.beside(standing.operators.as_ref()));
            println!("in the file:   {}", of(wanted.as_ref()));
            Ok(())
        }
        OperatorCommand::Change { config, approval } => {
            let cfg = load_for_data(&config)?;
            let said = operators::change(&cfg, master_key(&cfg)?, &approval)?;
            show(&format!("ok: {said}"));
            Ok(())
        }
    }
}

/// The text of `file`, or what somebody types in if that is `-`.
fn read_key_file(file: &Path, what: &str) -> Result<Zeroizing<String>, String> {
    if file == Path::new("-") {
        return ask::secret(&format!(
            "Enter {what} and press Enter (it is read from stdin)"
        ));
    }
    let text = std::fs::read_to_string(file);
    text.map(Zeroizing::new)
        .map_err(|e| format!("{}: {e}", file.display()))
}

/// For a key that takes one.
fn passphrase() -> Result<Zeroizing<String>, String> {
    ask::secret("Enter the passphrase of the key and press Enter")
}

fn run_backup(command: BackupCommand) -> Result<(), String> {
    let now = SystemClock.now();
    match command {
        BackupCommand::NewKey { output, passphrase } => {
            let passphrase = passphrase.then(ask::new_passphrase).transpose()?;
            let public = backup::new_key(&output, passphrase.as_ref().map(|p| p.as_str()))?;
            println!(
                "The recovery key {} is in {}. It opens every backup that is made for it: keep it \
                 away from the machine that IAMS runs on and from the backups, and keep a second \
                 one somewhere else.\n",
                public.name(),
                output.display()
            );
            println!("Put this in iams.toml:\n\n[backup]\nrecovery_keys = [\"{public}\"]");
            Ok(())
        }
        BackupCommand::Create { config, to } => {
            let failed = |e: std::io::Error| format!("{}: {e}", config.display());
            let settings = std::fs::read_to_string(&config).map_err(failed)?;
            let cfg = load_for_data(&config)?;
            let master_key = master_key(&cfg)?;
            let made = block_on(backup::make(&cfg, &master_key, settings, &to))?;
            show(made.says.trim_end());
            println!("made for:     {}", made.noted.to.join(", "));
            println!("digest:       {}", made.noted.digest);
            println!(
                "\nok: {} ({} bytes). Now take it to another place, which this machine can't \
                 delete it from.",
                made.path.display(),
                made.noted.bytes
            );
            Ok(())
        }
        BackupCommand::Check {
            backup,
            settings_to,
        } => {
            let opened = backup.open()?;
            let says = opened.describe(backup.intruder_since, now, &TimeZone::system());
            show(says.trim_end());
            if let Some(path) = settings_to {
                let written = keystore::write_private(&path, opened.settings());
                written.map_err(|e| e.to_string())?;
                println!("settings:     in {}", path.display());
            }
            println!("\nok: the backup is whole, and can be restored");
            Ok(())
        }
        BackupCommand::Restore {
            config,
            backup,
            digest,
            not_on_record,
            keep_unexplained,
            new_master_key,
            new_key_to,
            forget_passwords,
            nobody_was_in,
            operators_anew,
        } => {
            // Only the caller may be able to read these, not whom the data belongs to.
            let opened = backup.open()?;
            let cfg = load_for_data(&config)?;
            let zone = runtime::time_zone(&cfg);
            show(&opened.describe(backup.intruder_since, now, &zone));
            opened.is_what(&Said {
                digest,
                not_on_record,
                new_master_key,
                intruder_since: backup.intruder_since,
                nobody_was_in,
            })?;
            let since = backup.intruder_since;
            let kept = opened.unexplained_but_kept(since);
            if !kept.is_empty() && !keep_unexplained {
                return Err(format!(
                    "nothing was restored: {} are signed with the master key, but the log doesn't \
                     say that IAMS has done that, and they would count again (see above). Give the \
                     logs of all other instances with --log. If somebody may have been in, say since \
                     when with --intruder-since. If you know where all of them come from, run this \
                     again with --keep-unexplained",
                    kept.len()
                ));
            }
            let (from, new) = match (new_key_to, new_master_key) {
                // The settings may lead to the old one, or to nothing yet.
                (Some(path), _) => (MasterKeyFrom::Folder, Some(NewKey::To(path))),
                (None, true) => (master_key(&cfg)?, Some(NewKey::InDataFolder)),
                (None, false) => (master_key(&cfg)?, None),
            };
            let how = How {
                intruder_since: since,
                new_master_key: new,
                forget_passwords,
                operators_anew,
            };
            let said = block_on(backup::restore(&opened, &cfg, from, &how))?;
            println!("ok: restored. Nobody is signed in any more.");
            show(said.trim_end());
            let keys = cfg.backup.iter().flat_map(|b| &b.recovery_keys);
            let keys: Vec<_> = keys.map(PublicHalf::name).collect();
            if !keys.is_empty() {
                println!(
                    "Backups from now on can be opened with the recovery key(s) {}. Make sure that \
                     each of them is yours.",
                    keys.join(", ")
                );
            }
            Ok(())
        }
    }
}

fn block_on<T>(work: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    runtime.map_err(|e| e.to_string())?.block_on(work)
}

fn download_list(output: &Path, opts: &DownloadOptions) -> Result<(), String> {
    let started = Instant::now();
    let mut first = None;
    let mut reported = 0;
    let passwords = hibp::download(output, opts, |done| {
        // Speed is measured from here, so resuming does not look fast.
        let first = *first.get_or_insert((done, started.elapsed()));
        let percent = u64::from(done) * 100 / u64::from(opts.ranges);
        if percent > reported {
            reported = percent;
            let ran = (started.elapsed() - first.1).as_secs_f64();
            let rate = f64::from(done - first.0) / ran.max(0.001);
            let left = f64::from(opts.ranges - done) / rate.max(0.001) / 60.0;
            eprintln!("{percent}% done, about {left:.0} min left");
        }
    })
    .map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!(
            "{}: {e}. Choose another name to download it afresh",
            output.display()
        ),
        std::io::ErrorKind::InvalidInput => {
            format!("{}: {e}", hibp::partial_path(output).display())
        }
        _ => format!(
            "{}: {e}. Run the same command again to carry on",
            output.display()
        ),
    })?;
    println!("ok: {passwords} passwords; set security.breached_passwords_file = {output:?}");
    Ok(())
}

/// Ctrl-C, or the signal service managers and containers send. Listens from the
/// moment this is called: until then, these signals end the process.
fn shutdown_requested() -> impl Future<Output = ()> + Send {
    #[cfg(unix)]
    let signals = {
        use tokio::signal::unix::{SignalKind, signal};
        [SignalKind::terminate(), SignalKind::interrupt()].map(signal)
    };
    async move {
        #[cfg(unix)]
        if let [Ok(mut term), Ok(mut int)] = signals {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            return;
        }
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn master_key(cfg: &Config) -> Result<MasterKeyFrom, String> {
    MasterKeyFrom::configured(&cfg.server).map_err(|e| e.to_string())
}

fn load_secrets(cfg: &Config) -> Result<keystore::Secrets, String> {
    let secrets = keystore::load_existing_secrets(&cfg.server.data_dir, &master_key(cfg)?);
    secrets.map_err(|e| e.to_string())
}

const NOTHING_THERE: &str = "nothing there yet";

fn needs_of(role: Role, cfg: &Config) -> Needs {
    match role {
        Role::Server => Needs::of_server(),
        Role::Porter => Needs::of_porter(cfg),
        Role::Keeper => Needs::of_keeper(),
    }
}

/// `iams find-secrets`
fn find_secrets(paths: &[PathBuf]) -> Result<(), String> {
    let now = SystemClock.now();
    let (piped, named): (Vec<PathBuf>, Vec<PathBuf>) =
        paths.iter().cloned().partition(|p| p.as_os_str() == "-");
    let (mut found, mut searched) = (0, 0);
    let mut show = |place: &str, findings: Vec<find::Finding>| {
        found += findings.len();
        searched += 1;
        // A file name can be anything, even something a terminal obeys.
        let place = place.escape_debug();
        for f in findings {
            println!("{place}:{}: {} ({})", f.line, f.what, f.begins);
        }
    };
    let mut skipped = Vec::new();
    if !piped.is_empty() {
        let findings = find::search(std::io::stdin().lock(), now).map_err(|e| e.to_string())?;
        show("-", findings);
    }
    let files = find::Files::under(&named);
    for path in &files.files {
        match find::search_file(path, now) {
            Ok(findings) => show(&path.display().to_string(), findings),
            Err(e) => skipped.push((path.clone(), e.to_string())),
        }
    }
    skipped.extend(files.skipped);
    for (path, why) in &skipped {
        let path = path.display().to_string();
        eprintln!("not searched: {}: {why}", path.escape_debug());
    }
    for path in &files.histories {
        // Not a command with the path in it: that can be anything.
        eprintln!(
            "not searched: {}: the history of git, which keeps what was deleted. Do that in this \
             folder: git cat-file --batch-all-objects --batch | iams find-secrets -",
            path.display().to_string().escape_debug()
        );
    }
    if found > 0 {
        return Err(format!(
            "{found} secret(s) that somebody else could use. Replace each one where it was \
             issued; deleting the file is not enough"
        ));
    }
    if searched == 0 {
        return Err("there was nothing to search".into());
    }
    println!("ok: no secrets found in {searched} file(s)");
    Ok(())
}

/// Start a process for each attempt, because some of them are its end.
fn check_isolation(config: &Path) -> Result<(), String> {
    let cfg = load(config)?;
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    let service = Service::start(&cfg.server.data_dir);
    let service = service.map_err(|e| format!("cannot start a service to try: {e}"))?;
    let mut possible = 0;
    for (role, name) in [
        (Role::Server, "server, which faces the internet"),
        (Role::Porter, "porter, which makes connections"),
        (Role::Keeper, "key keeper"),
    ] {
        println!("{name}:");
        for attempt in Attempt::value_variants() {
            let to_arg = |v: Option<PossibleValue>| v.map(|v| v.get_name().to_string());
            let service = (*attempt == Attempt::ConnectToSocket).then_some(&service.path);
            let run = std::process::Command::new(&program)
                .arg("attempt")
                .arg("--config")
                .arg(config)
                .args(to_arg(role.to_possible_value()))
                .args(to_arg(attempt.to_possible_value()))
                .args(service)
                .stderr(std::process::Stdio::inherit())
                .output()
                .map_err(|e| e.to_string())?;
            let why = String::from_utf8_lossy(&run.stdout);
            let (verdict, why) = match (run.status.code(), why.trim()) {
                (Some(0), "") => {
                    possible += 1;
                    ("POSSIBLE", "")
                }
                (Some(0), NOTHING_THERE) => ("-", NOTHING_THERE),
                (Some(0), why) => ("refused", why),
                // No exit code: it was killed.
                (None, _) => ("refused", "and the process ended"),
                (Some(_), _) => return Err("cannot make an attempt".into()),
            };
            let what = attempt.describe();
            println!("  {verdict:<9} {what}{}", in_brackets(why));
        }
    }
    let needs = Needs::of_porter(&cfg);
    let paths = |paths: &[PathBuf]| {
        let there = paths.iter().filter(|p| p.exists());
        let names: Vec<_> = there.map(|p| p.display().to_string()).collect();
        names.join(", ")
    };
    println!("the porter may still");
    println!("  read      {}", paths(&needs.read));
    println!("  replace   {}", paths(&needs.write));
    println!("  connect   to TCP ports {:?}", needs.connect);
    if !needs.services.is_empty() {
        println!("            to services in {}", paths(&needs.services));
    }
    if possible > 0 {
        return Err(format!("{possible} of these should not be possible"));
    }
    Ok(())
}

/// What a machine is worth, in words and numbers for people.
fn check_hardware(settings: &SecurityConfig) -> Result<(), HashError> {
    let machine = Machine::look();
    let cores = machine.cores;
    println!(
        "processor  {}, {cores} core(s), with instructions for {}",
        machine.processor.as_deref().unwrap_or("unknown"),
        match machine.instructions.join(", ") {
            none if none.is_empty() => "nothing special, which works but is slower".into(),
            some => some,
        }
    );
    let mib = |bytes: u64| bytes / 1024 / 1024;
    match machine.memory {
        Some(bytes) => println!("memory     {} MiB that IAMS may use", mib(bytes)),
        None => println!("memory     unknown"),
    }
    let limits = match hardware::landlock_version() {
        Some(n) if n >= 4 => format!("Landlock version {n} limits files and TCP connections"),
        Some(n) => format!("Landlock version {n} limits files, but not TCP connections"),
        None => "no Landlock; see what is there instead with iams check-isolation".into(),
    };
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    println!("kernel     {}; {limits}", kernel.trim());
    println!(
        "TPM chip   {}",
        match machine.tpm {
            Some(2) => "version 2.0, which can protect the master key (see deploy/iams.service)",
            Some(_) => "there is one, but not of version 2.0 as far as the kernel says",
            None => "none that the kernel knows of",
        }
    );

    println!("\nChecking passwords. All of these are equally hard to crack (OWASP):\n");
    println!("argon2_memory_kib  argon2_iterations  one password  at once    memory  per second");
    let show = |t: &Timing| {
        let at_once = machine.hashes_at_once(t.memory_kib).get();
        println!(
            "{:>17}  {:>17}  {:>9.0} ms  {at_once:>7}  {:>4} MiB  {:>10.0}",
            t.memory_kib,
            t.iterations,
            t.one.as_secs_f64() * 1000.0,
            at_once as u64 * u64::from(t.memory_kib) / 1024,
            at_once as f64 / t.one.as_secs_f64().max(1e-6),
        );
    };
    let timings = hardware::time_equivalents()?;
    timings.iter().for_each(show);
    let (memory, iterations) = (settings.argon2_memory_kib, settings.argon2_iterations);
    let is_mine = |t: &&Timing| (t.memory_kib, t.iterations) == (memory, iterations);
    let mine = match timings.iter().find(is_mine) {
        Some(t) if settings.argon2_parallelism == 1 => *t,
        _ => {
            println!("\nYour settings:");
            let t = hardware::time(memory, iterations, settings.argon2_parallelism)?;
            show(&t);
            t
        }
    };
    println!(
        "\nMore sign-ins than \"at once\" wait for their turn, so that memory doesn't run out."
    );
    let Some(best) = hardware::suggest(&machine, &timings) else {
        return Ok(());
    };
    // Everybody's password is hashed again after a change, so it has to be
    // worth it.
    let fits = machine.hashes_at_once(memory) == cores;
    if fits && mine.one * 2 / 3 <= best.one
        || (best.memory_kib, best.iterations) == (memory, iterations)
    {
        println!(
            "Suggestion: keep argon2_memory_kib = {memory}, argon2_iterations = {iterations}."
        );
    } else {
        println!(
            "Suggestion: in [security], argon2_memory_kib = {}, argon2_iterations = {}.",
            best.memory_kib, best.iterations
        );
    }
    Ok(())
}

fn in_brackets(text: &str) -> String {
    if text.is_empty() {
        String::new()
    } else {
        format!(" ({text})")
    }
}

/// Addresses to listen on.
struct Listeners {
    public: std::net::TcpListener,
    admin: Option<std::net::TcpListener>,
    metrics: Option<(std::net::TcpListener, Option<Token>)>,
    console: Option<std::net::TcpListener>,
}

/// Open the ports, which the server can't do any more once it is isolated. Another
/// process has the console, unless there is none.
fn bind(cfg: &Config, metrics_token: Option<Token>, alone: bool) -> Result<Listeners, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(|e| e.to_string())?;
    let bind = |addr: SocketAddr| {
        runtime
            .block_on(tokio::net::TcpListener::bind(addr))
            .and_then(tokio::net::TcpListener::into_std)
            .map_err(|e| format!("cannot bind {addr}: {e}"))
    };
    let metrics = cfg.metrics.as_ref().map(|m| bind(m.bind)).transpose()?;
    Ok(Listeners {
        public: bind(cfg.server.bind)?,
        admin: cfg.server.admin_bind.map(bind).transpose()?,
        metrics: metrics.map(|listener| (listener, metrics_token)),
        console: match &cfg.console {
            Some(console) if alone => Some(console::bind(console)?),
            _ => None,
        },
    })
}

#[cfg(target_os = "linux")]
fn launch_console(cfg: &Config) -> Result<(), String> {
    if let Some((console, settings)) = cfg.console.as_ref().zip(Settings::of(cfg)) {
        let started = console::launch(console::bind(console)?, &settings);
        started.map_err(|e| format!("cannot start the console: {e}"))?;
    }
    Ok(())
}

/// `iams serve` with a section `[back]`: do the start, and leave the rest to servers on
/// other machines.
#[cfg(target_os = "linux")]
fn serve_front(
    config: &Path,
    cfg: &Config,
    metrics_token: Option<&Token>,
    protection: Protection,
    with_porter: bool,
) -> Result<(), String> {
    use iams_server::link::back::{self, Notes, Workers};
    use iams_server::link::{key_file, view};

    let text = |e: &dyn std::fmt::Display| e.to_string();
    let Some(settings) = cfg.back.as_ref().filter(|_| with_porter) else {
        return Err("a back machine needs a process for connections, and there is none".into());
    };
    warn_of(cfg, protection);
    let view = std::fs::read_to_string(config).map_err(|e| text(&e))?;
    let fronts = settings.all();
    let view = view::of(&view, fronts.len()).map_err(|e| text(&e))?;
    let at = settings.listen;
    let listener = std::net::TcpListener::bind(at);
    let listener = listener.map_err(|e| format!("cannot bind {at}: {e}"))?;
    let machine = Machine::look();
    let at_once = machine.hashes_at_once(cfg.security.argon2_memory_kib);
    harden::open_more_files();
    let mut opened = isolation::open(cfg, at_once, true).map_err(|e| text(&e))?;
    let key = LinkKey::open(&key_file(&cfg.server.data_dir)).map_err(|e| text(&e))?;
    if fronts.contains(&key.public()) {
        return Err(
            "[back] has the key of this machine itself. It needs those of the machines in front \
             of it, which `iams link-key` shows there"
                .into(),
        );
    }
    isolation::enter(cfg, &mut opened).map_err(|e| text(&e))?;
    let keeper = opened.farewell.keeper().cloned();
    let keeper = keeper.ok_or("a back machine needs a key keeper, and there is none")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(machine.cores.get())
        .max_blocking_threads(back::waiting_threads(at_once.get(), fronts.len()))
        .enable_all()
        .build()
        .map_err(|e| text(&e))?;
    let (held, outside) = (opened.held, opened.outside);
    let served = runtime.block_on(async {
        let mut asked_to_stop = Box::pin(shutdown_requested());
        iams_server::pulse::of_this_process("the server").map_err(|e| text(&e))?;
        keeper.keep_in_touch();
        let (found, porter) = tokio::select! {
            done = runtime::set_up_for_another(cfg, &held, outside) => done.map_err(|e| text(&e))?,
            () = &mut asked_to_stop => {
                tracing::info!("asked to stop before the start was complete");
                return Ok(());
            }
        };
        tracing::info!(
            issuer = %cfg.server.issuer,
            listen = %at,
            key = %key.public(),
            fronts = fronts.len(),
            "waiting for the machine in front of this one"
        );
        let notes = Notes {
            config: view,
            metrics: metrics_token.map(Token::hash),
            found: found.for_servers(fronts.len()),
        };
        let workers = (Workers { keeper, porter }, &held);
        back::serve(listener, &key, &fronts, workers, notes, asked_to_stop).await
    });
    drop(runtime);
    drop(opened.farewell);
    served
}

/// `iams front`
#[cfg(target_os = "linux")]
fn serve_as_front(config: &Path, protection: Protection) -> Result<(), String> {
    let mut arrived = iams_server::link::front::connect(config)?;
    let cfg = arrived.cfg;
    if cfg.server.isolation != Isolation::Off {
        launch_console(&cfg)?;
    }
    warn_of(&cfg, protection);
    let machine = Machine::look();
    let listeners = bind(&cfg, arrived.metrics, false)?;
    let proxies = cfg.trusted_proxies().map_err(|e| e.to_string())?;
    let limits = Limits::new(harden::open_more_files(), 0, machine.memory, proxies);
    let mut opened = isolation::from_afar(arrived.held, arrived.porter);
    isolation::enter(&cfg, &mut opened).map_err(|e| e.to_string())?;
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        builder.worker_threads(machine.cores.get());
    }
    let runtime = builder.enable_all().build().map_err(|e| e.to_string())?;
    let server = run_server(
        cfg,
        opened.held,
        (opened.outside, None),
        Some(arrived.found),
        listeners,
        limits,
        arrived.passwords_at_once,
    );
    let result = runtime.block_on(server);
    // In this order: the key keeper may still have to answer.
    drop(runtime);
    arrived.cable.say_goodbye();
    result
}

/// What is not as it should be on this machine.
fn warn_of(cfg: &Config, protection: Protection) {
    if !cfg.is_https() {
        tracing::warn!("issuer is not HTTPS: development mode only (cookies are not Secure)");
    }
    if cfg!(target_os = "linux") && !protection.private {
        tracing::warn!("crash dumps, which would contain passwords, could not be switched off");
    }
    if !protection.locked && harden::has_swap() {
        tracing::warn!(
            "memory, which passwords pass through, may be written to this machine's swap space; \
             allow iams to lock it (LimitMEMLOCK=infinity, or --ulimit memlock=-1)"
        );
    }
}

fn serve(
    cfg: Config,
    metrics_token: Option<Token>,
    protection: Protection,
    with_porter: bool,
) -> Result<(), String> {
    warn_of(&cfg, protection);
    let machine = Machine::look();
    let listeners = bind(&cfg, metrics_token, !with_porter)?;
    let at_once = machine.hashes_at_once(cfg.security.argon2_memory_kib);
    let proxies = cfg.trusted_proxies().map_err(|e| e.to_string())?;
    let database = match cfg.storage.backend {
        Backend::File => 0,
        Backend::Postgres => cfg.storage.max_connections,
    };
    let limits = Limits::new(harden::open_more_files(), database, machine.memory, proxies);
    let mut opened = isolation::open(&cfg, at_once, with_porter).map_err(|e| e.to_string())?;
    // Reads a certificate, which is out of reach later.
    let way = cfg.audit_collector.as_ref().filter(|_| !with_porter);
    let way = way.map(Way::new).transpose()?.map(Arc::new);
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        // The runtime would work this out from files it can't read any more.
        builder.worker_threads(machine.cores.get());
    }
    isolation::enter(&cfg, &mut opened).map_err(|e| e.to_string())?;
    let runtime = builder.enable_all().build().map_err(|e| e.to_string())?;
    let outside = (opened.outside, way);
    let server = run_server(cfg, opened.held, outside, None, listeners, limits, at_once);
    let result = runtime.block_on(async {
        #[cfg(target_os = "linux")]
        if let Some(keeper) = opened.farewell.keeper() {
            keeper.keep_in_touch();
        }
        server.await
    });
    // In this order: whatever is still going on may have to be recorded.
    drop(runtime);
    drop(opened.farewell);
    result
}

/// When the server ends.
const LAST_REQUESTS_WITHIN: Duration = Duration::from_secs(10);
/// For everything that a server does after it was asked to stop. The service manager has a
/// little more patience than that (`TimeoutStopSec`).
#[cfg(target_os = "linux")]
const ENDS_WITHIN: Duration = Duration::from_secs(35);

/// The key keeper doesn't wait for that: nobody can sign in to such an account.
const LOOK_FOR_UNUSED_EVERY: Duration = Duration::from_secs(60 * 60);

async fn run_server(
    cfg: Config,
    held: Held,
    (outside, way): (Outside, Option<Arc<Way>>),
    found: Option<Found>,
    listeners: Listeners,
    mut limits: Limits,
    passwords_at_once: NonZeroUsize,
) -> Result<(), String> {
    let mut asked_to_stop = Box::pin(shutdown_requested());
    #[cfg(target_os = "linux")]
    iams_server::pulse::of_this_process("the server").map_err(|e| e.to_string())?;
    let with_porter = !matches!(outside, Outside::Here(_));
    let running = tokio::select! {
        built = runtime::build(&cfg, held, outside, found, passwords_at_once) => built.map_err(|e| e.to_string())?,
        () = &mut asked_to_stop => {
            tracing::info!("asked to stop before the start was complete");
            return Ok(());
        }
    };
    let state = Arc::new(running.state);
    if !with_porter {
        // A porter has done that already.
        let ends = state.provider.store.audit_ends().await;
        let ends = ends.map_err(|e| e.to_string())?;
        let checked = state.provider.authority.check_audit_ends(ends);
        checked.map_err(|e| e.to_string())?;
        let p = &state.provider;
        stock::take(p.store.as_ref(), &&*p.authority).await?;
    }
    let mail_every = cfg.audit_log_mail_secs();

    let purge_state = state.clone();
    // With a porter, only that gets to see the list, and says so itself.
    let settings = (!with_porter).then(|| cfg.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        let mut minute = 0u64;
        loop {
            tick.tick().await;
            if minute.is_multiple_of(24 * 60)
                && let Some(settings) = &settings
                && let Some(advice) = runtime::outdated_list(settings, SystemTime::now())
            {
                tracing::warn!("{advice}");
            }
            minute += 1;
            let p = &purge_state.provider;
            match p.purge_expired().await {
                Ok(0) => {}
                Ok(n) => tracing::debug!(removed = n, "purged expired records"),
                Err(e) => tracing::error!(error = %e, "purge failed"),
            }
        }
    });

    if !with_porter {
        let state = state.clone();
        tokio::spawn(async move {
            let p = &state.provider;
            let mut pause = stock::SOONEST;
            loop {
                tokio::time::sleep(pause).await;
                pause = stock::take_again(p.store.as_ref(), &&*p.authority).await;
            }
        });
    }

    let owning_up = state.clone();
    tokio::spawn(async move {
        let mistakes = Mistakes::default();
        loop {
            tokio::time::sleep(mistakes::LOOKS_EVERY).await;
            for event in mistakes.new_ones("the server") {
                if let Err(e) = owning_up
                    .provider
                    .audit
                    .record(owning_up.provider.now(), event)
                {
                    tracing::error!(error = %e, "cannot record a mistake");
                }
            }
        }
    });

    let (watching, mailer) = (state.clone(), running.mailer.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(LOOK_AROUND_EVERY);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let (mut notices, mut anchor) = (Notices::default(), Anchor::default());
        let mut others = Others::default();
        loop {
            tick.tick().await;
            if let Err(e) = watching.provider.calm_down().await {
                tracing::error!(error = %e, "cannot finish what is left of an attack");
            }
            if let Err(e) = watching.provider.catch_up().await {
                tracing::error!(error = %e, "cannot save accounts that have been changed");
            }
            if !with_porter {
                let p = &watching.provider;
                let (mailer, now) = (mailer.as_ref().and_then(Post::here), p.now());
                let (end, store) = (p.authority.audit_end(), p.store.as_ref());
                anchor.pass_on(end, store, mailer, mail_every, now).await;
                let ask = || p.authority.notices();
                let new = stock::notices(ask, store, &&*p.authority).await;
                if notices.pass_on(new, mailer, anchor.known()) {
                    anchor.was_mailed(now);
                }
                if p.watch.has_others() {
                    // Whether the store has got a version is for a porter to say.
                    others.go(&&*p.authority, store, vec![], now).await;
                    if let Some(why) = others.ends() {
                        tracing::error!("IAMS ends: {why}");
                        std::process::exit(1);
                    }
                }
            }
            watching.new_accounts.tell(&watching.provider, false).await;
        }
    });

    if let Some(way) = way.clone() {
        let authority = state.provider.authority.clone();
        tokio::spawn(sending::carry(way, authority));
    }

    let (stop, stopped) = tokio::sync::watch::channel(false);
    if state.provider.watch.has_others() {
        let (state, mailer) = (state.clone(), running.mailer.clone());
        let stopped = stopped.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(instances::EVERY);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let (mut exchange, mut works) = (Exchange::new(mailer), true);
            loop {
                tick.tick().await;
                let done = exchange.go(&state).await;
                match &done {
                    Ok(()) if !works => tracing::info!("other instances can be heard again"),
                    // In the end, the other side hangs up in the middle of a question.
                    Err(_) if *stopped.borrow() => {}
                    // Once, and not every second.
                    Err(e) if works => {
                        tracing::error!(error = %e, "cannot hear or tell other instances");
                    }
                    _ => {}
                }
                works = done.is_ok();
            }
        });
    }

    let (tidying, mailer) = (state.clone(), running.mailer.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(LOOK_FOR_UNUSED_EVERY);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut report = UnusedReport::default();
        loop {
            tick.tick().await;
            match tidying.provider.switch_off_unused().await {
                Ok(found) => {
                    log_unused(&found, &tidying.time_zone);
                    report.add(&found, (0, 0), &tidying.time_zone);
                    #[cfg(target_os = "linux")]
                    if let Some(Post::Porter(porter)) = &mailer {
                        porter.tell_of_unused(&(&found).into());
                        report = UnusedReport::default();
                    }
                }
                Err(e) => tracing::error!(error = %e, "cannot look for unused accounts"),
            }
            if let Some(mailer) = mailer.as_ref().and_then(Post::here) {
                report.pass_on(mailer);
            }
        }
    });

    let listen = |l, limits| {
        let listener = tokio::net::TcpListener::from_std(l).map_err(|e| e.to_string())?;
        Ok::<_, String>(Connections::new(listener, limits))
    };
    let admin = listeners.admin.map(|l| listen(l, limits.set_aside()));
    let admin = admin.transpose()?;
    let public = listen(listeners.public, limits)?;
    let metrics = listeners.metrics.map(|(listener, token)| {
        let app = metrics::router(state.clone(), token);
        Ok::<_, String>((listen(listener, Limits::few())?, app))
    });
    let metrics = metrics.transpose()?;
    let known = [("public", Some(&public)), ("admin", admin.as_ref())];
    let known = known.into_iter();
    let known = known.filter_map(|(name, c)| Some((name, Arc::downgrade(&c?.room()))));
    state.metrics.watch(known.collect());
    let others = admin.iter().chain(metrics.iter().map(|(c, _)| c));
    let rooms: Vec<_> = others.chain([&public]).map(|c| c.room()).collect();
    tracing::info!(
        issuer = %cfg.server.issuer,
        bind = %cfg.server.bind,
        admin_bind = ?cfg.server.admin_bind,
        metrics_bind = ?cfg.metrics.as_ref().map(|m| m.bind),
        console = ?cfg.console.as_ref().map(|c| &c.url),
        "IAMS listening"
    );
    let run = |listener: Connections, app: axum::Router| {
        let mut stopped = stopped.clone();
        connections::serve(listener, app, async move {
            let _ = stopped.wait_for(|s| *s).await;
        })
    };
    let looking = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(ready::LOOKS_EVERY);
        loop {
            tick.tick().await;
            looking.ready.look(&looking.provider).await;
        }
    });
    let leaving = state.clone();
    let leaves_after = Duration::from_secs(cfg.server.leave_secs);
    tokio::spawn(async move {
        asked_to_stop.await;
        leaving.ready.leave();
        if !leaves_after.is_zero() {
            tracing::info!(seconds = leaves_after.as_secs(), "asked to stop, soon");
            tokio::time::sleep(leaves_after).await;
        }
        tracing::info!("shutting down");
        #[cfg(target_os = "linux")]
        iams_server::pulse::ends_within(ENDS_WITHIN, "the server");
        let _ = stop.send(true);
        // At once: whoever has created them could keep a request open until
        // somebody loses patience and kills the server.
        let told = &leaving.new_accounts;
        told.tell(&leaving.provider, true).await;
        // Whoever is in the middle of something can finish it, but nobody can
        // keep the server from ending.
        tokio::time::sleep(LAST_REQUESTS_WITHIN).await;
        rooms.iter().for_each(|room| room.close());
    });
    let also = async |at: Option<(Connections, axum::Router)>| {
        if let Some((listener, app)) = at {
            run(listener, app).await;
        }
    };
    if let Some((listener, settings)) = listeners.console.zip(Settings::of(&cfg)) {
        // It has nothing to finish.
        tokio::spawn(console::serve(listener, settings));
    }
    let admin = admin.map(|listener| (listener, admin_router(state.clone())));
    let public = run(public, router(state.clone()));
    tokio::join!(public, also(admin), also(metrics));
    // Also those whose sender has hung up, or a guess would be checked and never counted.
    let _ = tokio::time::timeout(LAST_REQUESTS_WITHIN, state.begun.finished()).await;
    // And those from the last requests.
    state.new_accounts.tell(&state.provider, true).await;
    let mails = async {
        if let Some(mailer) = running.mailer {
            mailer.drain(Duration::from_secs(10)).await;
        }
    };
    let sign_outs = async {
        if let Some(messenger) = running.messenger {
            messenger.drain(Duration::from_secs(10)).await;
        }
    };
    let rest = async {
        if let Some(way) = way {
            let authority = state.provider.authority.clone();
            let _ = authority.say_goodbye();
            sending::carry_rest(way, authority, Duration::from_secs(5)).await;
        }
    };
    tokio::join!(mails, sign_outs, rest);
    Ok(())
}
