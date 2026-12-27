//! For those who look for something that is not there.

use axum::extract::{OriginalUri, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap};
use axum::response::{IntoResponse, Response};

use crate::app::Shared;
use crate::http::ClientIp;
use crate::sites;

/// Files with settings that people leave on web servers by mistake. Every tool
/// that looks for a way in tries them.
pub const BAIT_PATHS: [&str; 4] = ["/.env", "/.env.local", "/.env.production", "/.env.backup"];

/// One of [`BAIT_PATHS`], with a client secret made for this visitor. It is a
/// decoy: using it raises an alarm, wherever they use it from.
pub async fn bait(State(s): State<Shared>, ClientIp(ip): ClientIp) -> Response {
    let ip = ip.unwrap_or_else(|| "::".into());
    let authority = &s.provider.authority;
    let made = authority.bait(ip).and_then(|secret| {
        let client = authority.decoy_client()?;
        Ok((client, secret))
    });
    match made {
        Ok((client, secret)) => {
            let settings = format!(
                "APP_ENV=production\nAPP_DEBUG=false\nOIDC_ISSUER={}\n\
                 OIDC_CLIENT_ID={client}\nOIDC_CLIENT_SECRET={secret}\n",
                s.provider.config.issuer
            );
            ([(header::CONTENT_TYPE, "text/plain")], settings).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot make a decoy");
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

/// Everything that doesn't exist.
pub async fn nowhere(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> StatusCode {
    // Nobody looks around with pictures on the page of somebody else.
    let looks_around = !sites::is_other_site(&headers);
    if looks_around && let Err(e) = s.provider.wandered(uri.path(), ip.as_deref()).await {
        tracing::error!(error = %e, "cannot record it");
    }
    StatusCode::NOT_FOUND
}
