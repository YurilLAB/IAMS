//! Restricted workers and PostgreSQL 16 are colocated in this restricted
//! profile. All other destinations are refused before connection.
use super::*;
use crate::operators::quorum::order::rights::Writer;
use sqlx_postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::{net::IpAddr, time::Duration};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub address: IpAddr,
    pub port: u16,
    pub name: String,
    pub schema: String,
    pub writer: Writer,
}
impl Database {
    pub(in crate::operators::quorum::order) async fn open(
        &self,
        password: &str,
    ) -> io::Result<PgPool> {
        if !self.address.is_loopback()
            || self.port == 0
            || password.is_empty()
            || password.len() > 512
            || [
                &self.name,
                &self.schema,
                &self.writer.login,
                &self.writer.owner,
            ]
            .iter()
            .any(|s| s.is_empty() || s.len() > 63 || s.contains('\0'))
        {
            return Err(invalid());
        }
        let options = PgConnectOptions::new_without_pgpass()
            .host(&self.address.to_string())
            .port(self.port)
            .database(&self.name)
            .username(&self.writer.login)
            .password(password)
            .ssl_mode(PgSslMode::Disable)
            .application_name("iams-quorum-worker");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .max_lifetime(None)
            .idle_timeout(None)
            .connect_with(options)
            .await
            .map_err(|_| invalid())?;
        Ok(pool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn refuses_non_local_and_ambiguous_credentials_before_connecting() {
        let mut db = Database {
            address: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            port: 5432,
            name: "db".into(),
            schema: "q".into(),
            writer: Writer {
                login: "worker".into(),
                owner: "trusted".into(),
            },
        };
        assert!(db.open("temporary").await.is_err());
        db.address = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert!(db.open("").await.is_err());
        db.writer.login.push('\0');
        assert!(db.open("temporary").await.is_err());
    }
}
