//! Small SQL helpers shared by queries in multiple domains.

use rusqlite::Connection;

use crate::error::Result;

/// `query` as one FTS phrase, never parsed as FTS syntax.
pub(super) fn phrase(query: &str) -> String {
    format!("\"{}\"", query.replace('"', "\"\""))
}

/// The ids one query selects, in its order.
pub(super) fn ids_where<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map(params, |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}
