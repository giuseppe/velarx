// SPDX-License-Identifier: Apache-2.0
//! The networks of the store: their rows, their insert and their removal
//! while no container uses them.  (The rest of what the engine knows of a
//! network is in `network_ext`.)

use super::*;

impl Database {
    pub async fn insert_network(&self, network: &NetworkRecord) -> DbResult<()> {
        let network = network.clone();
        self.conn
            .call(move |conn| {
                insert_network_in(conn, &network)?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Insert the network `network`, but only if `check` accepts it given
    /// the networks there are: the check runs in the transaction that
    /// inserts (a write lock taken first), so two creations at once cannot
    /// both pass it.  `check` gives the reason when it refuses
    /// ([`DbError::AlreadyExists`]); the name is unique too.
    pub async fn insert_network_checked(
        &self,
        network: &NetworkRecord,
        check: impl FnOnce(&[NetworkRecord]) -> Result<(), String> + Send + 'static,
    ) -> DbResult<()> {
        let network = network.clone();
        self.conn
            .call(move |conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let existing = list_networks_in(&tx)?;
                if existing.iter().any(|n| n.name == network.name) {
                    return Err(already_exists(format!(
                        "network name {} already used: network already exists",
                        network.name
                    )));
                }
                if let Err(why) = check(&existing) {
                    return Err(already_exists(why));
                }
                insert_network_in(&tx, &network)?;
                tx.commit()?;
                Ok(())
            })
            .await
            .map_err(|e| refusal(e, String::new))
    }

    /// Remove the network `id` (or name) unless containers use it (`force`:
    /// whatever uses it) in one transaction: a container that attaches
    /// meanwhile either is counted or finds the network gone
    /// ([`Database::net_attach`]).  Those that exited and are being removed
    /// (`--rm`) do not count.  [`DbError::AlreadyExists`] when it is used.
    pub async fn delete_network_unused(&self, id: &str, force: bool) -> DbResult<()> {
        let owned = id.to_string();
        self.conn
            .call(move |conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let id: Option<String> = tx
                    .query_row(
                        "SELECT id FROM networks WHERE id = ?1 OR name = ?1",
                        [&owned],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(id) = id else {
                    return Err(no_row());
                };
                if !force {
                    let users: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM network_attachments a
                         LEFT JOIN containers c ON c.id = a.owner
                         WHERE a.network_id = ?1
                           AND NOT (COALESCE(json_extract(c.config, '$.auto_remove'), 0)
                                    AND COALESCE(c.state, '') IN ('stopped', 'exited'))",
                        [&id],
                        |r| r.get(0),
                    )?;
                    // (the sandbox of a pod on a network whose driver gives the
                    // addresses has no attachment: its setup names it by the
                    // name the plan resolved)
                    let sandboxes: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM network_owners o,
                              json_each(CASE WHEN json_valid(o.spec) THEN o.spec ELSE '{}' END, '$.remote') r,
                              networks n
                         WHERE n.id = ?1
                           AND NOT EXISTS (SELECT 1 FROM containers c WHERE c.id = o.id)
                           AND json_extract(r.value, '$.network') = n.name",
                        [&id],
                        |r| r.get(0),
                    )?;
                    if users > 0 || sandboxes > 0 {
                        return Err(already_exists(format!("network {owned} is being used")));
                    }
                }
                tx.execute("DELETE FROM networks WHERE id = ?1", [&id])?;
                // (the last address given goes with it, whatever its driver)
                tx.execute("DELETE FROM network_ipam WHERE network_id = ?1", [&id])?;
                tx.commit()?;
                Ok(())
            })
            .await
            .map_err(|e| refusal(e, || format!("network {id}")))
    }

    pub async fn get_network(&self, id: &str) -> DbResult<NetworkRecord> {
        let owned = id.to_string();
        self.conn
            .call(move |conn| get_network(conn, &owned))
            .await
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    DbError::NotFound(format!("network {}", id))
                }
                _ => DbError::Sqlite(e),
            })
    }

    pub async fn list_networks(&self) -> DbResult<Vec<NetworkRecord>> {
        self.call(|conn| Ok(list_networks_in(conn)?)).await
    }
}

fn list_networks_in(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<NetworkRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, driver, subnet, gateway, options, created_at, subnet6, gateway6
         FROM networks ORDER BY created_at DESC",
    )?;
    let networks = stmt
        .query_map([], |row| {
            Ok(NetworkRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                driver: row.get(2)?,
                subnet: row.get(3)?,
                gateway: row.get(4)?,
                options: row.get(5)?,
                created_at: row.get(6)?,
                subnet6: row.get(7)?,
                gateway6: row.get(8)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(networks)
}

fn insert_network_in(conn: &rusqlite::Connection, network: &NetworkRecord) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO networks (id, name, driver, subnet, gateway, options, created_at,
                               subnet6, gateway6)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            network.id,
            network.name,
            network.driver,
            network.subnet,
            network.gateway,
            network.options,
            network.created_at,
            network.subnet6,
            network.gateway6,
        ],
    )?;
    Ok(())
}

/// The SQL of `Database::get_network`, for a connection of any kind.
pub fn get_network(
    conn: &mut rusqlite::Connection,
    owned: &str,
) -> Result<NetworkRecord, velarx_types::SqlError> {
    let mut stmt = conn.prepare(
        "SELECT id, name, driver, subnet, gateway, options, created_at, subnet6, gateway6
             FROM networks WHERE id = ?1 OR name = ?1",
    )?;
    let network = stmt.query_row([&owned], |row| {
        Ok(NetworkRecord {
            id: row.get(0)?,
            name: row.get(1)?,
            driver: row.get(2)?,
            subnet: row.get(3)?,
            gateway: row.get(4)?,
            options: row.get(5)?,
            created_at: row.get(6)?,
            subnet6: row.get(7)?,
            gateway6: row.get(8)?,
        })
    })?;
    Ok(network)
}
