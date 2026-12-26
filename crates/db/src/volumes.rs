// SPDX-License-Identifier: Apache-2.0
//! The rows of the named volumes (`volumes`): the SQL of the volume service
//! and of whoever removes the anonymous volumes of a container.

/// The columns of `volumes`, in the order [`VolumeRow::from_row`] reads.
pub const COLUMNS: &str = "name, driver, mountpoint, labels, options, created_at, scope, state";

/// A row of `volumes` as it is stored: JSON texts are not decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeRow {
    pub name: String,
    /// JSON
    pub driver: String,
    pub mountpoint: String,
    /// JSON
    pub labels: String,
    /// JSON
    pub options: String,
    pub created_at: String,
    pub scope: String,
    /// JSON, when there is some
    pub state: Option<String>,
}

impl VolumeRow {
    /// The row of a query of [`COLUMNS`].
    pub fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            name: row.get(0)?,
            driver: row.get(1)?,
            mountpoint: row.get(2)?,
            labels: row.get(3)?,
            options: row.get(4)?,
            created_at: row.get(5)?,
            scope: row.get(6)?,
            state: row.get(7)?,
        })
    }

    /// Whether the volume was made for one container (a mount with no
    /// name): its state says `anonymous`.
    pub fn anonymous(&self) -> bool {
        self.state
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| v.get("anonymous")?.as_bool())
            .unwrap_or(false)
    }
}

/// The volume `name`; `QueryReturnedNoRows` when there is none.
pub fn get(
    conn: &mut rusqlite::Connection,
    name: &str,
) -> Result<VolumeRow, velarx_types::SqlError> {
    let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM volumes WHERE name = ?1"))?;
    Ok(stmt.query_row([name], VolumeRow::from_row)?)
}

/// Every volume.
pub fn list(conn: &mut rusqlite::Connection) -> Result<Vec<VolumeRow>, velarx_types::SqlError> {
    let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM volumes"))?;
    let rows = stmt
        .query_map([], VolumeRow::from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Forget the volume `name` (its data is not touched).
pub fn delete(conn: &mut rusqlite::Connection, name: &str) -> Result<(), velarx_types::SqlError> {
    conn.execute("DELETE FROM volumes WHERE name = ?1", [name])?;
    Ok(())
}

/// The prefix of the name a removed volume's directory has until its data
/// is deleted.
pub const DEAD: &str = ".dead-";

/// Take the volume `name` away from its name: its directory `dir` is moved
/// to a `.dead-` name in `parent`, then its row is deleted, and the
/// directory is moved back when the row cannot be deleted.  The caller holds
/// the lock of the volumes exclusive, and deletes the data of the returned
/// directory after releasing it.  A crash leaves a `.dead-` directory, never
/// a row of a volume whose data is half deleted.  `durable` (a volume that
/// is not of a container thrown away): the move and the delete are synced
/// before this returns, so the data deleted after it never comes back under
/// a row after a power loss either.  `None` when there was no directory to
/// move.
pub fn take_away(
    conn: &mut rusqlite::Connection,
    name: &str,
    dir: Option<&std::path::Path>,
    parent: &std::path::Path,
    durable: bool,
) -> Result<Option<std::path::PathBuf>, velarx_types::SqlError> {
    let dead = match dir {
        Some(dir) => {
            let dead = parent.join(format!(
                "{DEAD}{}{}",
                velarx_base::random::token(),
                velarx_base::random::token()
            ));
            match std::fs::rename(dir, &dead) {
                Ok(()) => Some(dead),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(velarx_types::SqlError::Other(Box::new(e))),
            }
        }
        None => None,
    };
    if let Err(e) = delete(conn, name) {
        if let (Some(dead), Some(dir)) = (&dead, dir) {
            // (the volume stays: its directory must be where its row says)
            let _ = std::fs::rename(dead, dir);
        }
        return Err(e);
    }
    if durable {
        let failed = |e: String| velarx_types::SqlError::Other(e.into());
        if dead.is_some() {
            std::fs::File::open(parent)
                .and_then(|d| d.sync_all())
                .map_err(|e| failed(format!("{}: {e}", parent.display())))?;
        }
        if let Some(log) = crate::volatile::log_path(conn) {
            crate::volatile::sync_log(&log).map_err(|e| failed(e.to_string()))?;
        }
    }
    Ok(dead)
}

/// Write the row of a volume, replacing the one of its name.
pub fn upsert(conn: &rusqlite::Connection, row: &VolumeRow) -> Result<(), velarx_types::SqlError> {
    conn.execute(
        &format!(
            "INSERT OR REPLACE INTO volumes ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
        ),
        rusqlite::params![
            row.name,
            row.driver,
            row.mountpoint,
            row.labels,
            row.options,
            row.created_at,
            row.scope,
            row.state
        ],
    )?;
    Ok(())
}

/// The volume `from` is now the volume `row`: one transaction, so a reader
/// never sees both names or neither.
pub fn rename(
    conn: &mut rusqlite::Connection,
    from: &str,
    row: &VolumeRow,
) -> Result<(), velarx_types::SqlError> {
    let tx = crate::write_tx(conn)?;
    tx.execute("DELETE FROM volumes WHERE name = ?1", [from])?;
    upsert(&tx, row)?;
    Ok(tx.commit()?)
}
