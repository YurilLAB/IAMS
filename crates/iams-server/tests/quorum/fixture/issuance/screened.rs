//! Tamper with copies of already approved rows from the test owner.
//! Every submitted mutation travels through both independently screened
//! workers before it can touch the credential tables.
use super::*;
use iams_core::model::{AuthCode, RefreshToken};

pub(super) async fn confirm_code(t: &T, pool: &PgPool, schema: &str) {
    let row = query(&format!(
        "SELECT data FROM {schema}.auth_codes WHERE NOT used"
    ))
    .fetch_one(pool)
    .await
    .unwrap();
    let code = row.get::<Json<AuthCode>, _>("data").0;
    let mut changed = code.clone();
    changed.expires_at += 1;
    assert!(t.store.put_code(changed).await.is_err());
    let mut changed = code.clone();
    changed.nonce = Some("changed".into());
    assert!(t.store.put_code(changed).await.is_err());
    // A previously authorized caller still needs the current bundle.
    let sql = format!("SELECT votes FROM {schema}.releases WHERE output=$1");
    let output = b64::decode(&code.code_hash).unwrap();
    let votes = query(&sql)
        .bind(&output)
        .fetch_one(pool)
        .await
        .unwrap()
        .get::<Json<Vec<Vote>>, _>("votes")
        .0;
    let sql = format!("UPDATE {schema}.releases SET votes=$2 WHERE output=$1");
    query(&sql)
        .bind(&output)
        .bind(Json(&votes[..2]))
        .execute(pool)
        .await
        .unwrap();
    assert!(t.store.put_code(code.clone()).await.is_err());
    query(&sql)
        .bind(&output)
        .bind(Json(&votes))
        .execute(pool)
        .await
        .unwrap();
    t.store.put_code(code).await.unwrap();
}
pub(super) async fn confirm_refresh(t: &T, pool: &PgPool, schema: &str) {
    let row = query(&format!(
        "SELECT data FROM {schema}.refresh_tokens WHERE NOT consumed"
    ))
    .fetch_one(pool)
    .await
    .unwrap();
    let token = row.get::<Json<RefreshToken>, _>("data").0;
    for change in [
        (|t: &mut RefreshToken| t.family_id.push('x')) as fn(&mut RefreshToken),
        |t| t.mark.push('x'),
        |t| t.grant.push('x'),
        |t| t.scopes.push("iams:admin".into()),
        |t| t.user_id = UserId::generate(),
        |t| t.issued_at += 1,
        |t| t.expires_at += 1,
        |t| t.consumed = true,
    ] {
        let mut changed = token.clone();
        change(&mut changed);
        assert!(t.store.put_refresh(changed).await.is_err());
    }
    t.store.put_refresh(token.clone()).await.unwrap();
    // A still-valid vote set and an exact row are insufficient after
    // fencing. This change occurs only in the disposable test schema.
    let sql = format!("UPDATE {schema}.epochs SET enabled=$1 WHERE epoch=1");
    query(&sql).bind(false).execute(pool).await.unwrap();
    assert!(t.store.put_refresh(token.clone()).await.is_err());
    query(&sql).bind(true).execute(pool).await.unwrap();
    t.store.put_refresh(token).await.unwrap();
}
