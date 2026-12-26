// SPDX-License-Identifier: Apache-2.0
//! Containers: their rows, their state and its announcement, the removal
//! of a container and of what depends on it, and what a config names.

use super::*;

impl Database {
    pub async fn insert_container(&self, container: &ContainerRecord) -> DbResult<()> {
        self.insert_container_in(container, None, None).await
    }

    /// [`Self::insert_container`] of a container that needs the containers
    /// (or the sandboxes of pods) `needs`, as its config names them
    /// (`--requires`, `container:TARGET` of the namespaces it joins): see
    /// [`NewContainer::needs`].
    pub async fn insert_container_needing(
        &self,
        container: &ContainerRecord,
        needs: Vec<String>,
    ) -> DbResult<()> {
        let new = NewContainer {
            needs,
            ..Default::default()
        };
        self.insert_container_in(container, Some(new), None).await
    }

    /// Insert a container that is being created, with what it uses and
    /// needs ([`NewContainer`]) in the same transaction: a row is never
    /// there without them.  `distinct` is as in
    /// [`Database::insert_container_distinct`].
    pub async fn insert_new_container(
        &self,
        container: &ContainerRecord,
        new: NewContainer,
        distinct: Option<fn(&str, &str) -> bool>,
    ) -> DbResult<()> {
        self.insert_container_in(container, Some(new), distinct)
            .await
    }

    /// Insert the container, but only if its SELinux level (`selinux_level`)
    /// is not `taken` by the level of a container there is: `taken(level,
    /// used)` is asked of each of the levels in use.  The check runs in the
    /// transaction that inserts (a write lock taken first), so two creations
    /// that chose their level before either was recorded cannot both keep
    /// it.  [`DbError::LevelTaken`] when it is taken.  For a level the
    /// engine allocated: one the user gave, or the one of a pod, is shared
    /// on purpose and goes through [`Database::insert_container`].
    pub async fn insert_container_distinct(
        &self,
        container: &ContainerRecord,
        taken: fn(&str, &str) -> bool,
    ) -> DbResult<()> {
        self.insert_container_in(container, None, Some(taken)).await
    }

    async fn insert_container_in(
        &self,
        container: &ContainerRecord,
        new: Option<NewContainer>,
        distinct: Option<fn(&str, &str) -> bool>,
    ) -> DbResult<()> {
        // the image of a container is an image of this store
        self.import_image(&container.image_id).await?;
        let container = container.clone();
        let image_id = container.image_id.clone();
        let selinux_level = config_level(&container.config);
        let removed = config_removes(&container.config);
        self.conn
            .call(move |conn| {
                volatile::run(conn, removed, |conn| {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                if let (Some(taken), Some(level)) = (distinct, &selinux_level) {
                    let used = selinux_levels(&tx)?;
                    if used.iter().any(|u| taken(level, u)) {
                        return Err(velarx_types::SqlError::Other(Box::new(LevelTaken(
                            level.clone(),
                        ))));
                    }
                }
                if let Some(NewContainer { images, .. }) = &new {
                    for image in images {
                        if !tx
                            .prepare_cached("SELECT 1 FROM images WHERE id = ?1")?
                            .exists([image])?
                        {
                            return Err(velarx_types::SqlError::Other(Box::new(Missing(
                                format!("image {image}"),
                            ))));
                        }
                    }
                }
                tx.execute(
                    "INSERT INTO containers (id, name, image_id, config, state, pid, created_at, started_at, finished_at, exit_code, selinux_level)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    rusqlite::params![
                        container.id,
                        container.name,
                        container.image_id,
                        container.config,
                        container.state,
                        container.pid,
                        container.created_at,
                        container.started_at,
                        container.finished_at,
                        container.exit_code,
                        selinux_level,
                    ],
                )?;
                if let Some(NewContainer { needs, .. }) = &new {
                    write_needs(&tx, &container.id, needs)?;
                }
                if let Some(NewContainer { layers, secrets, .. }) = &new {
                    container_ext::write_container_layers(&tx, &container.id, layers)?;
                    for secret in secrets {
                        // (a secret removed, or taken by a secret rm, since
                        // the create resolved it: the rm decides in a
                        // transaction of its own, before or after this one)
                        if !tx
                            .prepare_cached("SELECT 1 FROM secrets WHERE id = ?1 AND NOT deleting")?
                            .exists([secret])?
                        {
                            return Err(velarx_types::SqlError::Other(Box::new(Missing(
                                format!("secret {secret}"),
                            ))));
                        }
                        tx.execute(
                            "INSERT OR IGNORE INTO secret_users (secret_id, container_id) VALUES (?1, ?2)",
                            rusqlite::params![secret, container.id],
                        )?;
                    }
                }
                tx.commit()?;
                Ok(())
                })
            })
            .await
            .map_err(|e| refusal(e, || format!("image {image_id}")))?;
        Ok(())
    }

    /// The container of this ID or name; `/NAME` is the name too, as
    /// Docker shows them and podman takes them.
    pub async fn get_container(&self, id: &str) -> DbResult<ContainerRecord> {
        let owned = id.to_string();
        self.conn
            .call(move |conn| get_container(conn, &owned))
            .await
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    DbError::NotFound(format!("container {}", id))
                }
                _ => DbError::Sqlite(e),
            })
    }

    /// The container of this exact ID, never one of that name: what the
    /// engine looks up by an ID it keeps (the owner of a network row, the
    /// pod a member joins), which a name may be too.
    pub async fn get_container_by_id(&self, id: &str) -> DbResult<ContainerRecord> {
        let owned = id.to_string();
        self.conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, name, image_id, config, state, pid, created_at, started_at, finished_at, exit_code
                     FROM containers WHERE id = ?1",
                )?;
                Ok(stmt.query_row([&owned], ContainerRecord::from_row)?)
            })
            .await
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    DbError::NotFound(format!("container {}", id))
                }
                _ => DbError::Sqlite(e),
            })
    }

    pub async fn list_containers(&self, all: bool) -> DbResult<Vec<ContainerRecord>> {
        self.call(move |conn| list_containers(conn, all)).await
    }

    /// The containers whose record says their processes are there (running
    /// or paused), as [`Self::list_containers`] orders them.
    pub async fn list_alive_containers(&self) -> DbResult<Vec<ContainerRecord>> {
        self.call(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, name, image_id, config, state, pid, created_at, started_at, finished_at, exit_code
                     FROM containers WHERE state IN ('running', 'paused') ORDER BY created_at DESC",
                )?;
                let containers = stmt
                    .query_map([], ContainerRecord::from_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(containers)
            })
            .await
    }

    /// Get container IDs that reference the given image ID
    pub async fn containers_using_image(&self, image_id: &str) -> DbResult<Vec<String>> {
        let image_id = image_id.to_string();
        self.call(move |conn| containers_using_image(conn, &image_id))
            .await
    }

    /// How many containers use each image (as [`Self::containers_using_image`]
    /// tells for one), for the images that have any: one scan of the
    /// containers for all of them.
    pub async fn container_counts_by_image(
        &self,
    ) -> DbResult<std::collections::HashMap<String, usize>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT image, count(*) FROM (
                         SELECT image_id AS image, id FROM containers
                         UNION
                         SELECT json_extract(m.value, '$.image.image'), c.id
                         FROM containers c, json_each(c.config, '$.mounts') m)
                     WHERE image IS NOT NULL GROUP BY image",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, usize>(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<std::collections::HashMap<_, _>>>()?)
        })
        .await
    }

    /// Change the state of the container `id` from the one the caller read
    /// (`seen`) to `change`: compare and set.  False when the row is no
    /// longer in the state that was read (an exit, a start or a removal was
    /// recorded since): nothing is written, what was recorded later stays.
    pub async fn update_container_state(
        &self,
        id: &str,
        seen: SeenState,
        change: StateChange,
    ) -> DbResult<bool> {
        let id = id.to_string();
        Ok(self
            .conn
            .call(move |conn| update_container_state(conn, &id, &seen, change))
            .await?)
    }

    /// A container that exited and starts again by its restart policy is
    /// stopped meanwhile; `announce` runs in the same transaction, before it
    /// is committed (see [`Self::record_container_exit_announcing`]).
    pub async fn record_container_restarting(
        &self,
        id: &str,
        finished_at: String,
        exit_code: i32,
        announce: Announce,
    ) -> DbResult<()> {
        let id = id.to_string();
        self.conn
            .call(move |conn| {
                record_container_restarting(conn, &id, &finished_at, exit_code, announce)
            })
            .await?;
        Ok(())
    }

    /// Record the exit of a container that is not stopped yet: true when
    /// this call did (the processes that follow the same container, a
    /// command and the engine service, both see the exit; the one that
    /// records it tells it).  With `started_at` the exit is the one of the
    /// run that started then: a container that started again since (its
    /// start is later) is left alone.  (The start a starter records may
    /// come a moment before the monitor's own, when the monitor waited for
    /// a client to start the container: that run's exit is still its own.)
    pub async fn record_container_exit(
        &self,
        id: &str,
        finished_at: String,
        exit_code: i32,
        started_at: Option<String>,
    ) -> DbResult<bool> {
        self.record_container_exit_announcing(
            id,
            finished_at,
            exit_code,
            started_at,
            false,
            Box::new(|| {}),
        )
        .await
    }

    /// [`Self::record_container_exit`] with `announce` run, when this call
    /// records the exit, in the same transaction before it is committed:
    /// whoever sees the container stopped sees what `announce` wrote (its
    /// `died` event).  `removal`: the container goes with its exit (`--rm`):
    /// the row says so ([`Self::removals_pending`]) until its removal is done
    /// or given up, so that a removal that was interrupted is finished by
    /// the next process that opens the store.
    pub async fn record_container_exit_announcing(
        &self,
        id: &str,
        finished_at: String,
        exit_code: i32,
        started_at: Option<String>,
        removal: bool,
        announce: Announce,
    ) -> DbResult<bool> {
        let id = id.to_string();
        self.call(move |conn| {
            record_container_exit_announcing(
                conn,
                &id,
                &finished_at,
                exit_code,
                started_at.as_deref(),
                removal,
                announce,
            )
        })
        .await
    }

    /// The containers that went with their exit (`--rm`) whose removal was
    /// not done: its process ended before it did (a killed monitor).  One
    /// read of a partial index, empty when nothing was interrupted.
    pub async fn removals_pending(&self) -> DbResult<Vec<String>> {
        self.call(removals_pending).await
    }

    /// Whether the removal of the container `id` is due ([`Self::removals_pending`]).
    pub async fn removal_pending(&self, id: &str) -> DbResult<bool> {
        let id = id.to_string();
        self.call(move |conn| removal_pending(conn, &id)).await
    }

    /// [`mark_removing`] of the container `id`.
    pub async fn mark_removing(&self, id: &str) -> DbResult<bool> {
        let id = id.to_string();
        self.call(move |conn| mark_removing(conn, &id)).await
    }

    /// [`clear_removal`] of the container `id`.
    pub async fn clear_removal(&self, id: &str) -> DbResult<()> {
        let id = id.to_string();
        self.call(move |conn| clear_removal(conn, &id)).await
    }

    pub async fn delete_container(&self, id: &str) -> DbResult<()> {
        let owned = id.to_string();
        let done = self
            .conn
            .call(move |conn| delete_container(conn, &owned))
            .await
            .map_err(|e| refusal(e, || format!("container {}", id)));
        done
    }

    /// The SELinux levels in use: those of the containers and of the
    /// sandboxes of pods.
    pub async fn selinux_levels(&self) -> DbResult<Vec<String>> {
        self.call(|conn| Ok(selinux_levels(conn)?)).await
    }

    /// Take `level` for the sandbox of the pod `pod`; with `taken` only if
    /// no level in use overlaps it ([`DbError::LevelTaken`], see
    /// [`Database::insert_container_distinct`]).
    pub async fn take_sandbox_level(
        &self,
        pod: &str,
        level: &str,
        taken: Option<fn(&str, &str) -> bool>,
    ) -> DbResult<()> {
        let (pod, level) = (pod.to_string(), level.to_string());
        self.conn
            .call(move |conn| {
                let tx = crate::write_tx(conn)?;
                if let Some(taken) = taken {
                    if selinux_levels(&tx)?.iter().any(|u| taken(&level, u)) {
                        return Err(velarx_types::SqlError::Other(Box::new(LevelTaken(level))));
                    }
                }
                tx.execute(
                    "INSERT OR REPLACE INTO sandbox_levels (pod_id, level) VALUES (?1, ?2)",
                    [pod, level],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
            .map_err(|e| refusal(e, || "the level of the sandbox".to_string()))
    }

    /// The pods that have a sandbox's ids, SELinux level or addresses taken
    /// (an owner of the network that is no container is a sandbox).
    pub async fn sandbox_reservations(&self) -> DbResult<Vec<String>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT pod_id FROM sandbox_levels
                 UNION SELECT substr(id, 1, instr(id, '.') - 1) FROM userns_allocations
                       WHERE label = 'pod' AND instr(id, '.') > 0
                 UNION SELECT id FROM network_owners
                       WHERE id NOT IN (SELECT id FROM containers)",
            )?;
            let pods = stmt
                .query_map([], |row| row.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(pods)
        })
        .await
    }

    /// Give the level of the sandbox of the pod `pod` back.
    pub async fn drop_sandbox_level(&self, pod: &str) -> DbResult<()> {
        let pod = pod.to_string();
        self.call(move |conn| {
            conn.execute("DELETE FROM sandbox_levels WHERE pod_id = ?1", [pod])?;
            Ok(())
        })
        .await
    }

    /// The ids of the containers that need the container or the sandbox of
    /// the pod of the id `id` ([`NewContainer::needs`]).
    pub async fn container_dependents(&self, id: &str) -> DbResult<Vec<String>> {
        let id = id.to_string();
        self.call(move |conn| container_dependents(conn, &id)).await
    }

    pub async fn rename_container(&self, id: &str, new_name: &str) -> DbResult<()> {
        let owned = id.to_string();
        let new_name = new_name.to_string();
        let done = self
            .conn
            .call(move |conn| {
                let rows = conn.execute(
                    "UPDATE containers SET name = ?2 WHERE id = ?1",
                    rusqlite::params![owned, new_name],
                )?;
                if rows == 0 {
                    return Err(no_row());
                }
                Ok(())
            })
            .await
            .map_err(|e| refusal(e, || format!("container {}", id)));
        done
    }
}

/// A container by its ID or its name (`?2`: the name without the `/` that
/// Docker shows): each term an index (an expression of `name`, such as
/// `'/' || name`, is a scan of every container, at every lookup).
const GET_CONTAINER: &str =
    "SELECT id, name, image_id, config, state, pid, created_at, started_at, finished_at, exit_code
     FROM containers WHERE id = ?1 OR name = ?1 OR name = ?2";

/// The SQL of `Database::get_container`, for a connection of any kind.
pub fn get_container(
    conn: &mut rusqlite::Connection,
    owned: &str,
) -> Result<ContainerRecord, velarx_types::SqlError> {
    let mut stmt = conn.prepare(GET_CONTAINER)?;
    let name = owned.strip_prefix('/').unwrap_or(owned);
    let container = stmt.query_row([owned, name], ContainerRecord::from_row)?;
    Ok(container)
}

/// The SQL of `Database::list_containers`, for a connection of any kind.
pub fn list_containers(
    conn: &mut rusqlite::Connection,
    all: bool,
) -> Result<Vec<ContainerRecord>, velarx_types::SqlError> {
    let sql = if all {
        "SELECT id, name, image_id, config, state, pid, created_at, started_at, finished_at, exit_code
             FROM containers ORDER BY created_at DESC"
    } else {
        "SELECT id, name, image_id, config, state, pid, created_at, started_at, finished_at, exit_code
             FROM containers WHERE state = 'running' ORDER BY created_at DESC"
    };
    let mut stmt = conn.prepare(sql)?;
    let containers = stmt
        .query_map([], ContainerRecord::from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(containers)
}

/// The SQL of `Database::containers_using_image`, for a connection of any kind.
pub fn containers_using_image(
    conn: &mut rusqlite::Connection,
    image_id: &str,
) -> Result<Vec<String>, velarx_types::SqlError> {
    // Those of the image, and those that mount a directory of it.
    let mut stmt = conn.prepare(
        "SELECT id FROM containers WHERE image_id = ?1
             UNION
             SELECT c.id FROM containers c, json_each(c.config, '$.mounts') m
             WHERE json_extract(m.value, '$.image.image') = ?1",
    )?;
    let ids = stmt
        .query_map([&image_id], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(ids)
}

/// Whether a container uses the image: it is the image of the container,
/// or one of its `--mount type=image` mounts is of it.
pub fn image_in_use(
    conn: &rusqlite::Connection,
    image_id: &str,
) -> Result<bool, velarx_types::SqlError> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM containers WHERE image_id = ?1)
                 OR EXISTS (SELECT 1 FROM containers c, json_each(c.config, '$.mounts') m
                            WHERE json_extract(m.value, '$.image.image') = ?1)",
        )?
        .query_row([image_id], |row| row.get(0))?)
}

/// The state of a container as a caller read it, which a change of its
/// state is written over ([`update_container_state`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenState {
    pub state: RecordState,
    /// The start of the run it was in (none: never started)
    pub started_at: Option<String>,
}

impl ContainerRecord {
    /// The state of this record, to change it from.
    pub fn seen(&self) -> SeenState {
        SeenState {
            state: self.state,
            started_at: self.started_at.clone(),
        }
    }
}

/// A change of the state of a container: the fields that are None keep
/// what the row has, but the pid, which is the new state's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateChange {
    pub state: RecordState,
    pub pid: Option<i32>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub exit_code: Option<i32>,
}

impl StateChange {
    /// To `state`, with no pid and nothing else changed.
    pub fn to(state: RecordState) -> Self {
        Self {
            state,
            ..Default::default()
        }
    }
}

/// The SQL of `Database::update_container_state`, for a connection of any
/// kind: true when the row was in the state `seen` and is now `change`.
pub fn update_container_state(
    conn: &mut rusqlite::Connection,
    id: &str,
    seen: &SeenState,
    change: StateChange,
) -> Result<bool, velarx_types::SqlError> {
    let volatile = volatile::container(conn, id);
    volatile::run(conn, volatile, |conn| {
        update_container_state_in(conn, id, Some(seen), change)
    })
}

/// The change of the state of `id`, over the state `seen` when given.
pub(crate) fn update_container_state_in(
    conn: &mut rusqlite::Connection,
    id: &str,
    seen: Option<&SeenState>,
    change: StateChange,
) -> Result<bool, velarx_types::SqlError> {
    let StateChange {
        state,
        pid,
        started_at,
        finished_at,
        exit_code,
    } = change;
    let n = conn
        .prepare_cached(
            "UPDATE containers SET state = ?2, pid = ?3, started_at = COALESCE(?4, started_at),
                 finished_at = COALESCE(?5, finished_at), exit_code = COALESCE(?6, exit_code)
                 WHERE id = ?1 AND (?7 = 0 OR (state = ?8 AND started_at IS ?9))",
        )?
        .execute(rusqlite::params![
            id,
            state,
            pid,
            started_at,
            finished_at,
            exit_code,
            seen.is_some(),
            seen.map(|s| s.state),
            seen.and_then(|s| s.started_at.as_deref()),
        ])?;
    Ok(n > 0)
}

/// The SQL of `Database::record_container_restarting`, for a connection of any kind.
pub fn record_container_restarting(
    conn: &mut rusqlite::Connection,
    id: &str,
    finished_at: &str,
    exit_code: i32,
    announce: Announce,
) -> Result<(), velarx_types::SqlError> {
    let volatile = volatile::container(conn, id);
    volatile::run(conn, volatile, |conn| {
        record_container_restarting_in(conn, id, finished_at, exit_code, announce)
    })
}

fn record_container_restarting_in(
    conn: &mut rusqlite::Connection,
    id: &str,
    finished_at: &str,
    exit_code: i32,
    announce: Announce,
) -> Result<(), velarx_types::SqlError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE containers SET state = 'stopped', pid = NULL, finished_at = ?2,
             exit_code = ?3 WHERE id = ?1",
        rusqlite::params![id, finished_at, exit_code],
    )?;
    announce();
    tx.commit()?;
    Ok(())
}

/// The SQL of `Database::delete_container`, for a connection of any kind.
pub fn delete_container(
    conn: &mut rusqlite::Connection,
    owned: &str,
) -> Result<(), velarx_types::SqlError> {
    let volatile = volatile::container(conn, owned);
    volatile::run(conn, volatile, |conn| delete_container_in(conn, owned))
}

fn delete_container_in(
    conn: &mut rusqlite::Connection,
    owned: &str,
) -> Result<(), velarx_types::SqlError> {
    let tx = crate::write_tx(conn)?;
    delete_container_rows(&tx, owned)?;
    tx.commit()?;
    Ok(())
}

fn delete_container_rows(
    conn: &rusqlite::Connection,
    owned: &str,
) -> Result<(), velarx_types::SqlError> {
    // (what it needs goes with it; a container another one needs is
    // refused by the key of `container_deps`)
    let rows = conn.execute(
        "DELETE FROM containers WHERE id = ?1 OR name = ?1",
        [&owned],
    )?;
    if rows == 0 {
        return Err(no_row());
    }
    Ok(())
}

/// [`delete_container`] and, in the same transaction, what `then` does with
/// the connection (the image `--rmi` removes: a kill between the two would
/// lose it, the container's row is what says it was due).  `then`'s writes
/// are undone with the rows' when this fails; it takes its own savepoint to
/// give up only its own.
pub fn delete_container_then<R>(
    conn: &mut rusqlite::Connection,
    owned: &str,
    then: impl FnOnce(&mut rusqlite::Connection) -> R,
) -> Result<R, velarx_types::SqlError> {
    // (the rows of the container are as volatile as the container; what
    // `then` changes is not: a scope covers the rows only)
    let volatile = volatile::container(conn, owned);
    // (by hand: `then` needs the connection itself, which a `Transaction`
    // does not give)
    conn.execute_batch("BEGIN IMMEDIATE")?;
    match volatile::run(conn, volatile, |conn| delete_container_rows(conn, owned)) {
        Ok(()) => {
            let out = then(conn);
            // (a commit that fails leaves the transaction open: the
            // connection is shared, it must not keep the write lock)
            if let Err(e) = conn.execute_batch("COMMIT") {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn selinux_levels(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT selinux_level FROM containers WHERE selinux_level IS NOT NULL
         UNION ALL SELECT level FROM sandbox_levels",
    )?;
    let levels = stmt.query_map([], |row| row.get(0))?.collect();
    levels
}

/// The SQL of `Database::container_dependents`, for a connection of any kind:
/// those that need the container `id` (by its id, whatever its name is
/// now), and those that join the sandbox of the pod `id` (by its id, or a
/// prefix of 12 characters or more, as the config names it).
pub fn container_dependents(
    conn: &mut rusqlite::Connection,
    id: &str,
) -> Result<Vec<String>, velarx_types::SqlError> {
    let mut stmt = conn.prepare_cached(
        "SELECT container_id FROM container_deps WHERE target_id = ?1
         UNION
         SELECT container_id FROM pod_joiners
             WHERE pod_id = ?1
                OR (length(pod_id) >= 12 AND substr(?1, 1, length(pod_id)) = pod_id)
         ORDER BY container_id",
    )?;
    let ids = stmt
        .query_map([id], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

/// What a container being created uses and needs, written with its row.
#[derive(Clone, Default)]
pub struct NewContainer {
    /// The layers it keeps (`container_layers`), whatever becomes of the
    /// images.
    pub layers: Vec<LayerKey>,
    /// Its image and those of its image mounts: each must still be a row
    /// of the store (one that is being removed with `--force` is not seen
    /// by the create that has resolved it): [`DbError::NotFound`] naming
    /// the first that is gone, nothing recorded.
    pub images: Vec<String>,
    /// The ids of the secrets it uses (`secret_users`): a `secret rm` sees
    /// the use with the row or neither; one removed is
    /// [`DbError::NotFound`] (`secret ID`), nothing recorded.
    pub secrets: Vec<String>,
    /// The containers it needs, as its config names them (`--requires`,
    /// `container:TARGET` of the namespaces it joins): each is resolved in
    /// the transaction to the id of a container (`container_deps`, which
    /// keeps it while this one is there, whatever it is renamed to), else
    /// it is the sandbox of a pod (`pod_joiners`, pods are not rows).
    pub needs: Vec<String>,
}

/// Write what the container `id` needs (see [`NewContainer::needs`]).
fn write_needs(
    tx: &rusqlite::Connection,
    id: &str,
    needs: &[String],
) -> Result<(), velarx_types::SqlError> {
    for target in needs {
        let found: Option<String> = tx
            .prepare_cached("SELECT id FROM containers WHERE id = ?1 OR name = ?1")?
            .query_row([target], |r| r.get(0))
            .optional()?;
        // (an id prefix names the one container whose id begins so)
        let found = match found {
            Some(found) => Some(found),
            None => {
                let ids: Vec<String> = tx
                    .prepare_cached(
                        "SELECT id FROM containers WHERE id >= ?1 AND id < ?1 || 'g' LIMIT 2",
                    )?
                    .query_map([target], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                (ids.len() == 1).then(|| ids[0].clone())
            }
        };
        match found {
            Some(target) if target == id => {}
            Some(target) => {
                tx.prepare_cached(
                    "INSERT OR IGNORE INTO container_deps (container_id, target_id) VALUES (?1, ?2)",
                )?
                .execute([id, &target])?;
            }
            None => {
                tx.prepare_cached(
                    "INSERT OR IGNORE INTO pod_joiners (container_id, pod_id) VALUES (?1, ?2)",
                )?
                .execute([id, target])?;
            }
        }
    }
    Ok(())
}

/// The SQL of [`Database::removals_pending`].
pub fn removals_pending(
    conn: &mut rusqlite::Connection,
) -> Result<Vec<String>, velarx_types::SqlError> {
    let mut stmt = conn.prepare_cached("SELECT id FROM containers WHERE removing = 1")?;
    let ids = stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(ids)
}

/// The SQL of [`Database::removal_pending`] (a missing row: false).
pub fn removal_pending(
    conn: &mut rusqlite::Connection,
    id: &str,
) -> Result<bool, velarx_types::SqlError> {
    Ok(conn
        .prepare_cached("SELECT removing FROM containers WHERE id = ?1")?
        .query_row([id], |row| row.get::<_, bool>(0))
        .optional()?
        .unwrap_or(false))
}

/// The removal of the container `id` begins, unless another container
/// needs it (false: nothing is changed), in one step with that check: the
/// row says `removing` before any of its files goes, and a removal that is
/// interrupted is finished by the next process that opens the store
/// ([`removals_pending`]).  Of a container that stays (not thrown away) the
/// caller makes it durable ([`sync_commits_of`]) before its files go: a
/// power loss never brings back a row that does not say so whose files are
/// gone.
pub fn mark_removing(
    conn: &mut rusqlite::Connection,
    id: &str,
) -> Result<bool, velarx_types::SqlError> {
    let volatile = volatile::container(conn, id);
    volatile::run(conn, volatile, |conn| {
        Ok(conn
            .prepare_cached(
                "UPDATE containers SET removing = 1 WHERE id = ?1
                     AND NOT EXISTS (SELECT 1 FROM container_deps WHERE target_id = ?1)",
            )?
            .execute([id])?
            > 0)
    })
}

/// Make every commit of the store of `conn` durable: its log and the
/// directory of the log synced (none in memory).
pub fn sync_commits_of(conn: &rusqlite::Connection) -> Result<(), velarx_types::SqlError> {
    match volatile::log_path(conn) {
        Some(log) => volatile::sync_log(&log)
            .map_err(|e| velarx_types::SqlError::Other(e.to_string().into())),
        None => Ok(()),
    }
}

/// The container `id` no longer goes with its exit: its removal is done, or
/// it stays (others depend on it, a file could not be removed).
pub fn clear_removal(
    conn: &mut rusqlite::Connection,
    id: &str,
) -> Result<(), velarx_types::SqlError> {
    conn.prepare_cached("UPDATE containers SET removing = 0 WHERE id = ?1 AND removing = 1")?
        .execute([id])?;
    Ok(())
}

/// The SQL of [`Database::record_container_exit_announcing`].
pub fn record_container_exit_announcing(
    conn: &mut rusqlite::Connection,
    id: &str,
    finished_at: &str,
    exit_code: i32,
    started_at: Option<&str>,
    removal: bool,
    announce: Announce,
) -> Result<bool, velarx_types::SqlError> {
    let volatile = volatile::container(conn, id);
    volatile::run(conn, volatile, |conn| {
        record_container_exit_announcing_in(
            conn,
            id,
            finished_at,
            exit_code,
            started_at,
            removal,
            announce,
        )
    })
}

fn record_container_exit_announcing_in(
    conn: &mut rusqlite::Connection,
    id: &str,
    finished_at: &str,
    exit_code: i32,
    started_at: Option<&str>,
    removal: bool,
    announce: Announce,
) -> Result<bool, velarx_types::SqlError> {
    let time = |s: &str| {
        chrono::DateTime::parse_from_rfc3339(s)
            .ok()
            .and_then(|t| t.timestamp_nanos_opt())
    };
    let exit_run = started_at.and_then(time);
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let current: Option<Option<String>> = tx
        .query_row(
            "SELECT started_at FROM containers WHERE id = ?1 AND state != 'stopped'",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(current) = current else {
        return Ok(false);
    };
    // (a late exit of an older run must not stop the new one)
    if velarx_health_core::exit_is_stale(exit_run, current.as_deref().and_then(time)) {
        return Ok(false);
    }
    let n = tx.execute(
        "UPDATE containers SET state = 'stopped', pid = NULL, finished_at = ?2,
         exit_code = ?3, removing = ?4 WHERE id = ?1",
        rusqlite::params![id, finished_at, exit_code, removal],
    )?;
    if n > 0 {
        announce();
    }
    tx.commit()?;
    Ok(n > 0)
}

/// Whether a container of this configuration is removed when it ends.
fn config_removes(config: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(config)
        .ok()
        .and_then(|v| v.get("auto_remove").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

/// The SELinux level of the config of a container (its JSON):
/// `selinux.level`, else `selinux.file_level`.
fn config_level(config: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(config).ok()?;
    ["level", "file_level"].iter().find_map(|k| {
        v.pointer(&format!("/selinux/{k}"))
            .and_then(|l| l.as_str())
            .map(str::to_string)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::m_digest;
    use crate::testing::image;
    use velarx_types::digest::Algorithm;

    /// An image that a container mounts (`--mount type=image`) is in use as
    /// the image of the container is: neither `rmi` nor a prune removes it.
    #[tokio::test]
    async fn an_image_a_container_mounts_is_in_use() {
        let db = Database::open_in_memory().await.unwrap();
        db.insert_image(&image("mounted")).await.unwrap();
        let mut container = crate::testing::container("c", "base");
        container.config =
            serde_json::json!({"mounts": [{"image": {"image": "mounted"}}]}).to_string();
        crate::testing::insert_container(&db, &container).await;
        assert_eq!(db.container_counts_by_image().await.unwrap()["mounted"], 1);
        assert_eq!(db.containers_using_image("mounted").await.unwrap(), ["c"]);
        assert!(db.delete_image("mounted").await.is_err());
        db.delete_container("c").await.unwrap();
        assert!(!db
            .container_counts_by_image()
            .await
            .unwrap()
            .contains_key("mounted"));
        db.delete_image("mounted").await.unwrap();
    }

    /// A change of state is written only over the state that was read: an
    /// exit recorded after a listing read the container running stays, and
    /// so does a new run after the read of an older one.
    #[tokio::test]
    async fn a_state_is_changed_only_from_the_one_that_was_read() {
        let db = Database::open_in_memory().await.unwrap();
        crate::testing::insert_container(&db, &crate::testing::container("c", "base")).await;
        let created = db.get_container("c").await.unwrap().seen();
        let run = |at: &str| StateChange {
            pid: Some(7),
            started_at: Some(at.into()),
            ..StateChange::to(RecordState::Running)
        };
        assert!(db
            .update_container_state("c", created.clone(), run("2026-01-01T00:00:01Z"))
            .await
            .unwrap());
        let running = db.get_container("c").await.unwrap().seen();
        // (the same change again, from the state it replaced: refused)
        assert!(!db
            .update_container_state("c", created, run("2026-01-01T00:00:01Z"))
            .await
            .unwrap());
        // the monitor records the exit; a listing that read it running
        // writes `paused` from what it read: the exit stays
        assert!(db
            .record_container_exit("c", "2026-01-01T00:00:02Z".into(), 3, None)
            .await
            .unwrap());
        let paused = StateChange {
            pid: Some(7),
            ..StateChange::to(RecordState::Paused)
        };
        assert!(!db
            .update_container_state("c", running.clone(), paused.clone())
            .await
            .unwrap());
        let row = db.get_container("c").await.unwrap();
        assert_eq!(
            (row.state, row.pid, row.exit_code),
            (RecordState::Stopped, None, Some(3))
        );
        // a new run: the state read of the older one changes nothing
        let stopped = row.seen();
        assert!(db
            .update_container_state("c", stopped, run("2026-01-01T00:00:03Z"))
            .await
            .unwrap());
        assert!(!db
            .update_container_state("c", running, paused)
            .await
            .unwrap());
        assert_eq!(
            db.get_container("c").await.unwrap().state,
            RecordState::Running
        );
    }

    /// The removal of a container that another needs does not begin; the
    /// one of a container no other needs says so in its row, which the next
    /// process finds, until the removal is given up.
    #[tokio::test]
    async fn a_removal_begins_in_the_row_only_when_no_container_needs_it() {
        let db = Database::open_in_memory().await.unwrap();
        crate::testing::insert_container(&db, &crate::testing::container("a", "base")).await;
        db.insert_container_needing(&crate::testing::container("b", "base"), vec!["a".into()])
            .await
            .unwrap();
        assert!(!db.mark_removing("a").await.unwrap());
        assert!(db.removals_pending().await.unwrap().is_empty());
        assert!(db.mark_removing("b").await.unwrap());
        assert_eq!(db.removals_pending().await.unwrap(), ["b"]);
        db.clear_removal("b").await.unwrap();
        assert!(db.removals_pending().await.unwrap().is_empty());
        db.delete_container("b").await.unwrap();
        assert!(db.mark_removing("a").await.unwrap());
    }

    /// A lookup by an exact ID finds no container of that name: the name of
    /// one may be the ID of something else (a pod).
    #[tokio::test]
    async fn a_name_is_not_an_exact_id() {
        let db = Database::open_in_memory().await.unwrap();
        let pod = "ab".repeat(32);
        let mut named = crate::testing::container("c", "base");
        named.name = Some(pod.clone());
        crate::testing::insert_container(&db, &named).await;
        assert_eq!(db.get_container(&pod).await.unwrap().id, "c");
        assert!(matches!(
            db.get_container_by_id(&pod).await,
            Err(DbError::NotFound(_))
        ));
        assert_eq!(db.get_container_by_id("c").await.unwrap().id, "c");
    }

    /// A container whose config cannot be read may mount any image: the
    /// queries about the users of an image and the removal of an image
    /// fail, none of them answers "not in use" (the image stays).
    #[tokio::test]
    async fn a_config_that_is_not_json_makes_the_image_queries_fail() {
        let db = Database::open_in_memory().await.unwrap();
        db.insert_image(&image("other")).await.unwrap();
        let mut container = crate::testing::container("c", "base");
        container.config = "not json".into();
        crate::testing::insert_container(&db, &container).await;
        assert!(db.container_counts_by_image().await.is_err());
        assert!(db.containers_using_image("other").await.is_err());
        assert!(db.delete_image("other").await.is_err());
        assert!(db.get_image("other").await.is_ok());
    }

    /// The pods with a level or ids taken are listed, whether a record names
    /// them or not.
    #[tokio::test]
    async fn the_pods_with_reservations_are_listed() {
        let db = Database::open_in_memory().await.unwrap();
        assert!(db.sandbox_reservations().await.unwrap().is_empty());
        db.take_sandbox_level("podlevel", "s0:c1,c2", None)
            .await
            .unwrap();
        db.insert_userns_allocation(&crate::UsernsAllocation {
            id: "podids.0".into(),
            label: Some("pod".into()),
            uid_start: 1,
            uid_count: 1,
            gid_start: 1,
            gid_count: 1,
            container_id: None,
            created_at: "now".into(),
        })
        .await
        .unwrap();
        db.net_add_sandbox("podnet").await.unwrap();
        let mut pods = db.sandbox_reservations().await.unwrap();
        pods.sort();
        assert_eq!(pods, ["podids", "podlevel", "podnet"]);
    }

    /// Two handles of one file (two processes) that both read the levels in
    /// use and both choose the same one: the insert of the second is
    /// refused and leaves nothing, a level that is not checked (a pod's, the
    /// user's) is kept by any number of containers.
    #[tokio::test]
    async fn the_insert_refuses_a_level_another_handle_recorded() {
        fn same(a: &str, b: &str) -> bool {
            a == b
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let (one, two) = (
            Database::open(&path).await.unwrap(),
            Database::open(&path).await.unwrap(),
        );
        one.insert_image(&ImageRecord {
            id: "img".into(),
            manifest_digest: m_digest(),
            config_digest: Digest::of(Algorithm::Sha256, b"c"),
            created_at: "now".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let container = |id: &str| ContainerRecord {
            id: id.into(),
            name: Some(id.into()),
            image_id: "img".into(),
            config: r#"{"selinux":{"level":"s0:c1,c2"}}"#.into(),
            created_at: "now".into(),
            ..Default::default()
        };
        // both have read that nothing is in use
        assert!(one.selinux_levels().await.unwrap().is_empty());
        assert!(two.selinux_levels().await.unwrap().is_empty());
        one.insert_container_distinct(&container("a"), same)
            .await
            .unwrap();
        let err = two
            .insert_container_distinct(&container("b"), same)
            .await
            .unwrap_err();
        assert!(matches!(err, DbError::LevelTaken(l) if l == "s0:c1,c2"));
        assert!(two.get_container("b").await.is_err());
        // shared on purpose: not judged
        two.insert_container(&container("c")).await.unwrap();
        assert_eq!(two.selinux_levels().await.unwrap().len(), 2);
    }

    /// A lookup of a container reads its row, not every container.
    #[tokio::test]
    async fn a_container_is_found_by_an_index() {
        let db = Database::open_in_memory().await.unwrap();
        let plan: Vec<String> = db
            .conn
            .call(|c| {
                let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {GET_CONTAINER}"))?;
                let plan = stmt
                    .query_map(["/c1", "c1"], |r| r.get(3))?
                    .collect::<Result<Vec<String>, _>>()?;
                Ok(plan)
            })
            .await
            .unwrap();
        assert!(!plan.iter().any(|p| p.starts_with("SCAN")), "{plan:?}");
    }

    #[test]
    fn the_level_a_config_names() {
        let level = config_level(
            r#"{"selinux": {"level": null, "file_level": "s0:c1,c2"},
                "labels": {"peer": "container:ddd"}}"#,
        );
        assert_eq!(level.as_deref(), Some("s0:c1,c2"));
        assert_eq!(config_level("{}"), None);
    }
}
