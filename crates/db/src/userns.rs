// SPDX-License-Identifier: Apache-2.0
//! The allocations of the user namespaces (the ranges of UIDs and GIDs given to
//! the containers that have their own).

use super::*;

impl Database {
    pub async fn insert_userns_allocation(&self, alloc: &UsernsAllocation) -> DbResult<()> {
        let alloc = alloc.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO userns_allocations (id, label, uid_start, uid_count, gid_start, gid_count, container_id, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        alloc.id,
                        alloc.label,
                        alloc.uid_start,
                        alloc.uid_count,
                        alloc.gid_start,
                        alloc.gid_count,
                        alloc.container_id,
                        alloc.created_at,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub async fn list_userns_allocations(&self) -> DbResult<Vec<UsernsAllocation>> {
        self.call(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, label, uid_start, uid_count, gid_start, gid_count, container_id, created_at
                     FROM userns_allocations ORDER BY created_at DESC",
                )?;
                let allocations = stmt
                    .query_map([], |row| {
                        Ok(UsernsAllocation {
                            id: row.get(0)?,
                            label: row.get(1)?,
                            uid_start: row.get(2)?,
                            uid_count: row.get(3)?,
                            gid_start: row.get(4)?,
                            gid_count: row.get(5)?,
                            container_id: row.get(6)?,
                            created_at: row.get(7)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(allocations)
            })
            .await
    }

    /// How many containers were ever recorded: read before the containers
    /// whose ranges are in use, for [`Self::reserve_userns_ranges`].
    pub async fn container_inserts(&self) -> DbResult<i64> {
        self.call(|conn| Ok(conn.query_row("SELECT n FROM container_inserts", [], |r| r.get(0))?))
            .await
    }

    /// Give back the ranges of the sandbox of the pod `pod` (`<pod>.<n>`).
    pub async fn delete_sandbox_ids(&self, pod: &str) -> DbResult<()> {
        let pattern = format!("{pod}.%");
        self.call(move |conn| {
            conn.execute("DELETE FROM userns_allocations WHERE id LIKE ?1", [pattern])?;
            Ok(())
        })
        .await
    }

    pub async fn delete_userns_allocation(&self, id: &str) -> DbResult<()> {
        let owned = id.to_string();
        self.conn
            .call(move |conn| {
                let rows =
                    conn.execute("DELETE FROM userns_allocations WHERE id = ?1", [&owned])?;
                if rows == 0 {
                    return Err(no_row());
                }
                Ok(())
            })
            .await
            .map_err(|e| refusal(e, || format!("userns allocation {}", id)))
    }

    /// Insert `rows` (the ranges a process reserves while it makes what
    /// takes them) in one transaction, unless one overlaps a row that is
    /// there and not `stale` (a reservation of a process that ended) nor
    /// `own` (one of the caller, which keeps its own apart), or when a
    /// container was recorded since the caller read [`Self::container_inserts`]
    /// as `seen` (its ranges, whose reservation may be gone, are not in what
    /// the caller looked at): false then, nothing inserted.  The stale rows go.  Writers of the store are one at
    /// a time, so two processes never both take a range.
    pub async fn reserve_userns_ranges(
        &self,
        rows: Vec<UsernsAllocation>,
        stale: fn(&str) -> bool,
        own: fn(&str) -> bool,
        seen: i64,
    ) -> DbResult<bool> {
        self.call(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let there: Vec<(String, u32, u32, u32, u32)> = {
                let mut stmt = tx.prepare(
                    "SELECT id, uid_start, uid_count, gid_start, gid_count FROM userns_allocations",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?;
                rows.collect::<Result<_, _>>()?
            };
            // (a container recorded since `seen` has ranges the caller did
            // not see, its reservation maybe gone: it looks again)
            let now: i64 = tx.query_row("SELECT n FROM container_inserts", [], |r| r.get(0))?;
            if now != seen {
                return Ok(false);
            }
            let overlap = |a: u32, n: u32, b: u32, m: u32| {
                n > 0 && m > 0 && u64::from(a) < u64::from(b) + u64::from(m)
                    && u64::from(b) < u64::from(a) + u64::from(n)
            };
            for (id, us, uc, gs, gc) in &there {
                if stale(id) {
                    tx.execute("DELETE FROM userns_allocations WHERE id = ?1", [id])?;
                    continue;
                }
                if own(id) {
                    continue;
                }
                let taken = rows.iter().any(|r| {
                    overlap(r.uid_start, r.uid_count, *us, *uc)
                        || overlap(r.gid_start, r.gid_count, *gs, *gc)
                });
                if taken {
                    return Ok(false);
                }
            }
            for r in &rows {
                tx.execute(
                    "INSERT INTO userns_allocations (id, label, uid_start, uid_count, gid_start, gid_count, container_id, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        r.id,
                        r.label,
                        r.uid_start,
                        r.uid_count,
                        r.gid_start,
                        r.gid_count,
                        r.container_id,
                        r.created_at,
                    ],
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    pub async fn get_allocated_uid_ranges(&self) -> DbResult<Vec<(u32, u32)>> {
        self.call(|conn| {
            let mut stmt = conn.prepare("SELECT uid_start, uid_count FROM userns_allocations")?;
            let ranges = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ranges)
        })
        .await
    }

    pub async fn get_allocated_gid_ranges(&self) -> DbResult<Vec<(u32, u32)>> {
        self.call(|conn| {
            let mut stmt = conn.prepare("SELECT gid_start, gid_count FROM userns_allocations")?;
            let ranges = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ranges)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, start: u32) -> UsernsAllocation {
        UsernsAllocation {
            id: id.into(),
            label: None,
            uid_start: start,
            uid_count: 10,
            gid_start: start,
            gid_count: 10,
            container_id: None,
            created_at: "now".into(),
        }
    }

    /// A reservation that overlaps a row of another is refused whole; one
    /// that overlaps only a stale row takes its place.
    #[tokio::test]
    async fn a_reservation_never_overlaps_a_live_one() {
        let db = Database::open_in_memory().await.unwrap();
        let live: fn(&str) -> bool = |_| false;
        assert!(db
            .reserve_userns_ranges(vec![row("a", 100)], live, live, 0)
            .await
            .unwrap());
        let both = vec![row("b", 200), row("c", 105)];
        assert!(!db.reserve_userns_ranges(both, live, live, 0).await.unwrap());
        // (the caller's own are its to keep apart)
        let mine: fn(&str) -> bool = |id| id == "a";
        assert!(db
            .reserve_userns_ranges(vec![row("e", 105)], live, mine, 0)
            .await
            .unwrap());
        db.delete_userns_allocation("e").await.unwrap();
        let ids: Vec<String> = (db.list_userns_allocations().await.unwrap().into_iter())
            .map(|a| a.id)
            .collect();
        assert_eq!(ids, ["a"]);
        let stale: fn(&str) -> bool = |id| id == "a";
        assert!(db
            .reserve_userns_ranges(vec![row("d", 105)], stale, live, 0)
            .await
            .unwrap());
        let ids: Vec<String> = (db.list_userns_allocations().await.unwrap().into_iter())
            .map(|a| a.id)
            .collect();
        assert_eq!(ids, ["d"]);
    }

    /// One of a caller that read the containers before one was recorded is
    /// refused: that container's ranges, whose reservation may be gone, are
    /// not in what it looked at.  Here: A read the containers when nothing
    /// had 500; then B reserved 500, recorded its container with it and gave
    /// its reservation back, all before A reserves; A looks again.
    #[tokio::test]
    async fn a_reservation_never_overlaps_a_recorded_container() {
        let db = Database::open_in_memory().await.unwrap();
        let none: fn(&str) -> bool = |_| false;
        let seen_by_a = db.container_inserts().await.unwrap();
        // (B)
        let seen = db.container_inserts().await.unwrap();
        assert!(db
            .reserve_userns_ranges(vec![row("b", 500)], none, none, seen)
            .await
            .unwrap());
        let config = serde_json::json!({
            "uid_mappings": [{"container_id": 0, "host_id": 500, "size": 10}],
            "gid_mappings": [{"container_id": 0, "host_id": 500, "size": 10}],
        });
        db.call(move |conn| {
            conn.execute(
                "INSERT INTO containers (id, name, image_id, config, created_at) VALUES ('c', 'c', 'i', ?1, 'now')",
                [config.to_string()],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        db.delete_userns_allocation("b").await.unwrap();
        // (A)
        assert!(!db
            .reserve_userns_ranges(vec![row("a", 500)], none, none, seen_by_a)
            .await
            .unwrap());
        assert!(db.list_userns_allocations().await.unwrap().is_empty());
        // (A again, having read the containers since)
        let seen = db.container_inserts().await.unwrap();
        assert_eq!(seen, seen_by_a + 1);
        assert!(db
            .reserve_userns_ranges(vec![row("a", 700)], none, none, seen)
            .await
            .unwrap());
    }
}
