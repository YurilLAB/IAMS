//! TLS for the port of a collector. The records in a parcel are encrypted anyway, and it is
//! signed; this hides who sends how much, and has an instance know at once if somebody
//! else answers.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::serve::Listener;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::connections::{Connection, Connections};
use crate::hibp::tls_provider;

/// For agreeing on a key.
const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);

/// Read certificate and key.
pub(super) fn settings(certificate: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    let bad = |path: &Path, e: &str| format!("{}: {e}", path.display());
    let chain = CertificateDer::pem_file_iter(certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| bad(certificate, &e.to_string()))?;
    if chain.is_empty() {
        return Err(bad(certificate, "there is no certificate in it"));
    }
    let secret = PrivateKeyDer::from_pem_file(key).map_err(|e| bad(key, &e.to_string()))?;
    let settings = ServerConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, secret)
        .map_err(|e| bad(certificate, &format!("it does not go with the key: {e}")))?;
    Ok(Arc::new(settings))
}

/// Connections that are encrypted. Whoever is slow to begin keeps nobody else waiting.
#[derive(Debug)]
pub(super) struct Encrypted {
    ready: mpsc::Receiver<(TlsStream<Connection>, SocketAddr)>,
    at: SocketAddr,
}

impl Encrypted {
    /// Call it on the async runtime.
    pub(super) fn new(
        mut connections: Connections,
        settings: Arc<ServerConfig>,
    ) -> io::Result<Self> {
        let at = connections.local_addr()?;
        let (pass_on, ready) = mpsc::channel(16);
        let acceptor = TlsAcceptor::from(settings);
        tokio::spawn(async move {
            while !pass_on.is_closed() {
                let (connection, peer) = connections.accept().await;
                let (acceptor, pass_on) = (acceptor.clone(), pass_on.clone());
                iams_fault::spawn(async move {
                    let begun = acceptor.accept(connection);
                    if let Ok(Ok(begun)) = tokio::time::timeout(HANDSHAKE_WITHIN, begun).await {
                        let _ = pass_on.send((begun, peer)).await;
                    }
                });
            }
        });
        Ok(Self { ready, at })
    }
}

impl Listener for Encrypted {
    type Io = TlsStream<Connection>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, SocketAddr) {
        match self.ready.recv().await {
            Some(ready) => ready,
            // The other task ends with the program.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.at)
    }
}
