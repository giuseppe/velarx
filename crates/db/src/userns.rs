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
