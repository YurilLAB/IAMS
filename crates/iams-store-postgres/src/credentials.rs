//! Store operations shared by the ordinary writer and transactions that
//! also consume a specific authorization. The caller owns the transaction,
//! schema pin, authorization checks, commit and serialization retry policy.
use super::{AuthCode, PgExecutor, RefreshToken, Row, USED_TOKENS_KEPT, json, query, ts};
use sqlx_core::{Error, transaction::Transaction};
use sqlx_postgres::Postgres;

/// Insert a one-time code. A duplicate hash is an error.
pub async fn insert_code<'e>(db: impl PgExecutor<'e>, code: &AuthCode) -> Result<(), Error> {
    query("INSERT INTO auth_codes (code_hash, used, expires_at, data) VALUES ($1, $2, $3, $4)")
        .bind(&code.code_hash)
        .bind(code.used)
        .bind(ts(code.expires_at))
        .bind(json(code))
        .execute(db)
        .await?;
    Ok(())
}

/// Take the same family lock as revocation. False means the family has
/// ended. A caller may not report success or return a token in that case.
pub async fn insert_refresh(
    tx: &mut Transaction<'_, Postgres>,
    token: &RefreshToken,
) -> Result<bool, Error> {
    let Some(number) = append_refresh(tx, token).await? else {
        return Ok(false);
    };
    // Somebody may be revoking all tokens of the user: leave theirs for
    // the next time instead of waiting for each other.
    query(
        "DELETE FROM refresh_tokens WHERE token_hash IN (
                 SELECT token_hash FROM refresh_tokens
                 WHERE family_id = $1 AND consumed AND number < $2
                 FOR UPDATE SKIP LOCKED
             )",
    )
    .bind(&token.family_id)
    .bind(number - ts(USED_TOKENS_KEPT))
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

/// Insert only the approved row. Protected issuance does not grant
/// permission to delete older records. The ordinary store also prunes
/// consumed tokens, in the same transaction as before.
pub async fn append_refresh(
    tx: &mut Transaction<'_, Postgres>,
    token: &RefreshToken,
) -> Result<Option<i64>, Error> {
    // Waits for whoever is ending the family, and lets them wait for us.
    let Some(family) = query(
        "INSERT INTO refresh_families AS f (family_id, mark, tokens, expires_at)
             VALUES ($1, $2, 1, $3)
             ON CONFLICT (family_id) DO UPDATE
                 SET mark = EXCLUDED.mark, tokens = f.tokens + 1,
                     expires_at = GREATEST(f.expires_at, EXCLUDED.expires_at)
             WHERE NOT f.ended RETURNING tokens",
    )
    .bind(&token.family_id)
    .bind(&token.mark)
    .bind(ts(token.expires_at))
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(None);
    };
    let number: i64 = family.try_get("tokens")?;
    query(
        "INSERT INTO refresh_tokens
                 (token_hash, family_id, user_id, consumed, revoked, expires_at, data, number)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&token.token_hash)
    .bind(&token.family_id)
    .bind(token.user_id.0)
    .bind(token.consumed)
    .bind(token.revoked)
    .bind(ts(token.expires_at))
    .bind(json(token))
    .bind(number)
    .execute(&mut **tx)
    .await?;
    Ok(Some(number))
}
