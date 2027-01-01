//! A server on a machine of its own.
//!
//! ```text
//!   front machine                            │  back machine
//!                                            │
//!              ┌────────┐      ┌───────┐    TLS    ┌───────┐ ───► keeper: keys, audit log
//! internet ──► │ server │ ───► │ cable │ ═══╪════► │ cable │
//!              └────────┘      └───────┘    │      └───────┘ ───► porter: store, mail
//! ```
//!
//! Server, keeper and porter don't trust each other, but on one machine a hole in its
//! kernel gets around every wall between them. So the one that answers the internet can
//! have a machine of its own, where there is nothing to be had: no master key, no
//! password for the database, no audit log. Whoever becomes root there has what somebody
//! has who has taken over the server, and no more.
//!
//! The back machine makes the only decisions: it has the configuration file, does
//! everything that belongs to a start by itself, and lets the front in afterwards.
//! Whoever has the front machine has it from the first moment on, so nothing that a server
//! may do only while it starts can be left to that one.
//!
//! On both sides, a process with nothing else in it has the connection, and the key for
//! it. The two know each other by these keys alone (RFC 7250), so no authority can vouch
//! for anybody else.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;

use iams_crypto::{Algorithm, SigningKey, b64, hash, random};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keystore::{self, KeystoreError};

#[cfg(target_os = "linux")]
pub mod back;
#[cfg(target_os = "linux")]
mod frames;
#[cfg(target_os = "linux")]
pub mod front;
#[cfg(target_os = "linux")]
pub mod view;
#[cfg(target_os = "linux")]
pub mod votes;

/// Both sides have to speak the same language, and take the same questions for the
/// same thing. Goes up with every change to either.
#[cfg(target_os = "linux")]
const LANGUAGE: u32 = 2;
#[cfg(target_os = "linux")]
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A front says that it is there this often,
#[cfg(target_os = "linux")]
const HEARD_EVERY: Duration = Duration::from_secs(2);
/// and is given up when nothing was heard of it for this long.
#[cfg(target_os = "linux")]
const SILENCE: Duration = Duration::from_secs(10);
/// The porter takes no other time than its own, give or take some minutes.
#[cfg(target_os = "linux")]
const CLOCKS_SECS: u64 = 60;

/// Machines that one back can have in front of it. All of them wait for the same key keeper, and
/// nobody waits for it forever.
pub const MOST_FRONTS: usize = 8;

/// The back machine puts one byte in front of every question that it passes on, which says who
/// has asked. No question begins with one of these by itself: in JSON, and as the length of a
/// name, that would be nonsense.
const ASKED_BY: u8 = 0x80;

/// That byte for the front with this number.
pub(crate) fn asked_by(front: u8) -> u8 {
    ASKED_BY | front
}

/// Who has asked this, if that is a machine in front of this one, and what.
pub(crate) fn who_asks(question: &[u8]) -> (Option<u8>, &[u8]) {
    match question.split_first() {
        Some((first, rest)) if first & ASKED_BY != 0 => (Some(first & !ASKED_BY), rest),
        _ => (None, question),
    }
}

/// What a front says first on each connection.
#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
enum Opening {
    /// Here I am.
    Hello(Hello),
    /// Another line, for this session.
    Line { session: String, what: What },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
struct Hello {
    version: String,
    language: u32,
    now: u64,
}

/// Where a line leads to.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
enum What {
    Keeper(crate::keeper::Lane),
    Porter,
}

/// The answer to a front that has just arrived.
#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
enum Reception {
    Welcome(Box<Welcome>),
    /// Somebody with this key is there.
    Taken,
    /// They have to change something first.
    No(String),
}

/// Everything that a server has to know.
#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
struct Welcome {
    session: String,
    /// How many lines for passwords it gets.
    passwords: usize,
    config: serde_json::Value,
    metrics: Option<String>,
    found: crate::runtime::Found,
    started: crate::keeper::Started,
}

/// Both say so now and then.
#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
enum Sign {
    Here,
    /// A front that ends because it was asked to.
    Leaving,
}

/// In front of an Ed25519 key in the forms that TLS wants (RFC 8410).
const PRIVATE: [u8; 16] = [
    0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
];
const PUBLIC: [u8; 12] = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];

/// The public key of the machine at the other end, as `iams link-key` prints it.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Peer([u8; 32]);

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Peer({self})")
    }
}

impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "iams-link:{}", b64::encode(self.0))
    }
}

impl TryFrom<String> for Peer {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let key = text.trim().strip_prefix("iams-link:").and_then(b64::decode);
        let key = key.and_then(|key| key.try_into().ok()).map(Self);
        key.ok_or_else(|| {
            "this is not the key of another machine, which begins with \"iams-link:\" and is \
             printed there by `iams link-key`"
                .into()
        })
    }
}

impl From<Peer> for String {
    fn from(peer: Peer) -> Self {
        peer.to_string()
    }
}

/// The private key of this machine for the connection to the other one. It is good for
/// nothing else.
#[derive(Clone)]
pub struct LinkKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for LinkKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LinkKey({})", self.public())
    }
}

/// Where the back machine has its own.
pub fn key_file(data_dir: &Path) -> PathBuf {
    data_dir.join("link.key")
}

impl LinkKey {
    /// A new one.
    pub fn generate() -> Self {
        Self(random::bytes())
    }

    /// The one in this file. The first time, it is made.
    pub fn open(path: &Path) -> Result<Self, KeystoreError> {
        match keystore::read_master_key(path) {
            Ok(key) => {
                let mut there = Zeroizing::new([0; 32]);
                there.copy_from_slice(&key);
                Ok(Self(there))
            }
            Err(KeystoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                let key = Self::generate();
                keystore::write_private(path, keystore::print_master_key(&*key.0).as_bytes())?;
                Ok(key)
            }
            Err(e) => Err(e),
        }
    }

    /// What the other machine has to know.
    pub fn public(&self) -> Peer {
        // Any 32 bytes are a key.
        let key = SigningKey::from_secret_bytes(Algorithm::EdDSA, &*self.0);
        let x = |key: SigningKey| b64::decode(key.verifying_key().jwk()["x"].as_str()?);
        let key = key.ok().and_then(x).and_then(|key| key.try_into().ok());
        Peer(key.unwrap_or_default())
    }

    fn certified(&self) -> Result<Arc<CertifiedKey>, Error> {
        let mut private = Zeroizing::new(PRIVATE.to_vec());
        private.extend_from_slice(&*self.0);
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(&**private));
        let signs = rustls::crypto::ring::sign::any_eddsa_type(match &private {
            PrivateKeyDer::Pkcs8(key) => key,
            _ => return Err(Error::General("not a key".into())),
        })?;
        let public = CertificateDer::from(spki(self.public()));
        Ok(Arc::new(CertifiedKey::new(vec![public], signs)))
    }
}

fn spki(peer: Peer) -> Vec<u8> {
    [&PUBLIC[..], &peer.0].concat()
}

/// Which of them has shown this.
fn whose(peers: &[Peer], shown: &CertificateDer<'_>) -> Option<usize> {
    let is_theirs = |peer: &Peer| hash::ct_eq(shown.as_ref(), &spki(*peer));
    peers.iter().position(is_theirs)
}

/// Lets in whoever has one of these keys, and nobody else.
#[derive(Debug)]
struct Only {
    peers: Vec<Peer>,
    provider: Arc<CryptoProvider>,
}

impl Only {
    fn check(&self, shown: &CertificateDer<'_>) -> Result<(), Error> {
        match whose(&self.peers, shown) {
            Some(_) => Ok(()),
            None => Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )),
        }
    }

    fn signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
}

fn never<T>() -> Result<T, Error> {
    Err(Error::General("only TLS 1.3 is good enough".into()))
}

impl ServerCertVerifier for Only {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(end_entity)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        never()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Only {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(end_entity)
            .map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        never()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[allow(
    deprecated,
    reason = "deprecated for lacking post-quantum key exchange, which protects traffic that is \
              worth recording for decades; tokens are good for minutes, and what is worth more \
              is sealed before it gets here"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// For the back machine: only these fronts get in.
pub fn accepts(key: &LinkKey, fronts: &[Peer]) -> Result<ServerConfig, Error> {
    let provider = provider();
    let only = Arc::new(Only {
        peers: fronts.to_vec(),
        provider: provider.clone(),
    });
    let resolver = rustls::server::AlwaysResolvesServerRawPublicKeys::new(key.certified()?);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(only)
        .with_cert_resolver(Arc::new(resolver));
    // Each connection shows both keys, or somebody could go on with an earlier one.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(config)
}

/// For the front machine: it only talks to this back.
pub fn connects(key: &LinkKey, back: Peer) -> Result<ClientConfig, Error> {
    let provider = provider();
    let only = Arc::new(Only {
        peers: vec![back],
        provider: provider.clone(),
    });
    let resolver = rustls::client::AlwaysResolvesClientRawPublicKeys::new(key.certified()?);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(only)
        .with_client_cert_resolver(Arc::new(resolver));
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Nobody looks at it: the key says who that is.
pub fn name() -> io::Result<ServerName<'static>> {
    ServerName::try_from("iams").map_err(io::Error::other)
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    /// Whether one of these gets a message to the other.
    async fn meet(server: ServerConfig, client: ClientConfig) -> Result<(), String> {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let there = tokio::spawn(async move {
            let mut stream = TlsAcceptor::from(Arc::new(server)).accept(theirs).await?;
            let mut said = [0; 5];
            stream.read_exact(&mut said).await?;
            stream.write_all(&said).await?;
            stream.flush().await?;
            Ok::<_, io::Error>(said)
        });
        let client = TlsConnector::from(Arc::new(client));
        let here = async {
            let mut stream = client.connect(name()?, ours).await?;
            stream.write_all(b"hello").await?;
            stream.flush().await?;
            let mut heard = [0; 5];
            stream.read_exact(&mut heard).await?;
            Ok::<_, io::Error>(heard)
        };
        let heard = here.await.map_err(|e| e.to_string());
        let said = there.await.unwrap().map_err(|e| e.to_string());
        assert_eq!(heard.is_ok(), said.is_ok());
        heard.and(said).map(drop)
    }

    #[tokio::test]
    async fn both_ends_accept_one_key_only() {
        let [back, front, eve] = [(); 3].map(|()| LinkKey::generate());
        let accepts = |key: &LinkKey| super::accepts(&back, &[key.public()]).unwrap();
        let connects = |key: &LinkKey, to: &LinkKey| super::connects(key, to.public()).unwrap();
        meet(accepts(&front), connects(&front, &back))
            .await
            .unwrap();
        meet(accepts(&front), connects(&eve, &back))
            .await
            .unwrap_err();
        meet(accepts(&front), connects(&front, &eve))
            .await
            .unwrap_err();
        // The public key of the front is no secret, but showing it is not enough.
        let mut thief = connects(&eve, &back);
        let mut stolen = CertifiedKey::clone(&eve.certified().unwrap());
        stolen.cert = front.certified().unwrap().cert.clone();
        let stolen = rustls::client::AlwaysResolvesClientRawPublicKeys::new(Arc::new(stolen));
        thief.client_auth_cert_resolver = Arc::new(stolen);
        meet(accepts(&front), thief).await.unwrap_err();
        // Nor is coming without any.
        let mut nobody = connects(&front, &back);
        nobody.client_auth_cert_resolver = Arc::new(Nothing);
        meet(accepts(&front), nobody).await.unwrap_err();
    }

    /// Speaks the language, and shows nothing when it is asked.
    #[derive(Debug)]
    struct Nothing;

    impl rustls::client::ResolvesClientCert for Nothing {
        fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
            None
        }

        fn only_raw_public_keys(&self) -> bool {
            true
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_key_is_made_once_and_nobody_else_can_read_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("link.key");
        let made = LinkKey::open(&path).unwrap().public();
        assert_eq!(LinkKey::open(&path).unwrap().public(), made);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(Peer::try_from(made.to_string()), Ok(made));
        assert!(!format!("{:?}", LinkKey::open(&path).unwrap()).contains("Zeroizing"));
        std::fs::write(&path, "short").unwrap();
        assert!(LinkKey::open(&path).is_err());
        for wrong in ["", "iams-link:", "iams-link:AAAA", &made.to_string()[10..]] {
            assert!(Peer::try_from(wrong.to_string()).is_err(), "{wrong}");
        }
    }
}
