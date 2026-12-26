// SPDX-License-Identifier: Apache-2.0
//! Secrets: the data in files (0600) of a private directory, the metadata
//! in the database.

use rusqlite::OptionalExtension;
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use thiserror::Error;
use velarx_db::Database;
pub use velarx_wire::wire::SECRET_MAX_SIZE;
const SECRET_ID_LEN: usize = 25;

#[derive(Error, Debug)]
pub enum SecretError {
    #[error("no such secret: {0}")]
    NotFound(String),
    #[error("a secret named `{0}` already exists")]
    AlreadyExists(String),
    #[error("the secret `{name}` is in use by the container `{container}`")]
    InUse { name: String, container: String },
    #[error("{0}")]
    Invalid(String),
    #[error("the secret data is larger than {SECRET_MAX_SIZE} bytes")]
    TooLarge,
    #[error("database error: {0}")]
    Database(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub type SecretResult<T> = Result<T, SecretError>;

fn db_err(e: impl std::fmt::Display) -> SecretError {
    SecretError::Database(e.to_string())
}

#[derive(Debug, Clone)]
pub struct SecretInfo {
    pub id: String,
    pub name: String,
    pub driver: String,
    /// The options of the driver (`--driver-opts`)
    pub driver_opts: HashMap<String, String>,
    pub labels: HashMap<String, String>,
    /// Nanoseconds since the epoch
    pub created: i64,
    pub updated: i64,
}

pub struct SecretStore {
    db: Database,
    dir: PathBuf,
}

fn valid_name(name: &str) -> bool {
    name.len() <= 253 && velarx_base::names::is_object_name(name)
}

fn row_info(row: &rusqlite::Row<'_>) -> rusqlite::Result<SecretInfo> {
    let json_map = |v: Option<String>| -> HashMap<String, String> {
        v.and_then(|l| serde_json::from_str(&l).ok())
            .unwrap_or_default()
    };
    Ok(SecretInfo {
        id: row.get(0)?,
        name: row.get(1)?,
        driver: row
            .get::<_, Option<String>>(2)?
            .unwrap_or_else(|| "file".into()),
        labels: json_map(row.get(3)?),
        created: row.get(4)?,
        updated: row.get(5)?,
        driver_opts: json_map(row.get(6)?),
    })
}

const COLUMNS: &str = "id, name, driver, labels, created, updated, driver_opts";

/// What `secret create` asks for besides the name and the data.
#[derive(Debug, Clone, Default)]
pub struct CreateSecretOptions {
    /// `file` (the default), `pass` or `shell`
    pub driver: Option<String>,
    pub driver_opts: HashMap<String, String>,
    pub labels: HashMap<String, String>,
    /// A secret of the same name is replaced (a new id)
    pub replace: bool,
    /// A secret of the same name is kept and its id answered
    pub ignore: bool,
}

/// How long a command of the `shell` driver, or gpg, may take.
const DRIVER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Where the data of a secret is, as podman's drivers: `file` in the
/// private directory of the engine, `pass` encrypted with gpg in a
/// password store, `shell` through the user's commands (`SECRET_ID` in the
/// environment, the data on stdin and stdout).
#[derive(Debug, Clone, PartialEq)]
enum Driver {
    File,
    Pass {
        root: PathBuf,
        key: String,
        homedir: Option<String>,
    },
    Shell {
        list: String,
        lookup: String,
        store: String,
        delete: String,
    },
}

impl Driver {
    fn new(name: &str, opts: &HashMap<String, String>) -> SecretResult<Self> {
        let invalid = |m: String| Err(SecretError::Invalid(m));
        match name {
            "file" => match opts.keys().find(|k| k.as_str() != "path") {
                // podman's file driver takes the directory of its data:
                // the engine keeps the data in its own
                Some(k) => invalid(format!("invalid file driver option `{k}`")),
                None => Ok(Driver::File),
            },
            "pass" => {
                if let Some(k) = opts
                    .keys()
                    .find(|k| !matches!(k.as_str(), "root" | "key" | "gpghomedir"))
                {
                    return invalid(format!("invalid pass driver option `{k}`"));
                }
                let root = match opts.get("root") {
                    Some(r) => PathBuf::from(r),
                    None => match std::env::var_os("HOME") {
                        Some(h) => PathBuf::from(h).join(".password-store"),
                        None => return invalid("the pass driver needs root=".into()),
                    },
                };
                if !root.is_absolute() {
                    return invalid(format!(
                        "the root of the pass driver is not absolute: {}",
                        root.display()
                    ));
                }
                // the key: given, else the .gpg-id of the store or above it
                let key = match opts.get("key") {
                    Some(k) => k.clone(),
                    None => root
                        .ancestors()
                        .find_map(|d| std::fs::read_to_string(d.join(".gpg-id")).ok())
                        .map(|k| k.trim().to_string())
                        .unwrap_or_default(),
                };
                Ok(Driver::Pass {
                    root,
                    key,
                    homedir: opts.get("gpghomedir").cloned(),
                })
            }
            "shell" => {
                let get = |k: &str| opts.get(k).filter(|v| !v.is_empty()).cloned();
                if let Some(k) = opts
                    .keys()
                    .find(|k| !matches!(k.as_str(), "list" | "lookup" | "store" | "delete"))
                {
                    return invalid(format!("invalid shell driver option `{k}`"));
                }
                match (get("list"), get("lookup"), get("store"), get("delete")) {
                    (Some(list), Some(lookup), Some(store), Some(delete)) => Ok(Driver::Shell {
                        list,
                        lookup,
                        store,
                        delete,
                    }),
                    _ => invalid(
                        "the shell driver needs the list, lookup, store and delete commands".into(),
                    ),
                }
            }
            d => invalid(format!(
                "the secret driver `{d}` is not supported (file, pass, shell)"
            )),
        }
    }
}

/// Run `cmd` with `input` on its stdin; its stdout (at most
/// `SECRET_MAX_SIZE`).  Its input and its two outputs are served at once:
/// a driver that writes much to one of them while another is not served
/// would wait for ever (until the timeout).
async fn run_driver(
    mut cmd: tokio::process::Command,
    input: Option<&[u8]>,
    what: &str,
) -> SecretResult<Vec<u8>> {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| SecretError::Invalid(format!("{what}: {e}")))?;
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let feed = async {
        if let (Some(data), Some(mut stdin)) = (input, stdin) {
            match stdin.write_all(data).await {
                // (a driver that does not read all of it: its status tells)
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                r => r?,
            }
        }
        Ok::<_, std::io::Error>(())
    };
    // (more than a secret: the driver is killed as the child is dropped)
    let read_out = async {
        let mut out = Vec::new();
        if let Some(stdout) = stdout {
            stdout
                .take(SECRET_MAX_SIZE as u64 + 1)
                .read_to_end(&mut out)
                .await?;
        }
        match out.len() > SECRET_MAX_SIZE {
            true => Err(std::io::ErrorKind::FileTooLarge.into()),
            false => Ok(out),
        }
    };
    // (all of it is read, its start kept for the message)
    let read_err = async {
        let mut err = Vec::new();
        if let Some(mut stderr) = stderr {
            let mut buf = vec![0u8; 4096];
            loop {
                let n = stderr.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let room = 4096usize.saturating_sub(err.len());
                err.extend_from_slice(&buf[..n.min(room)]);
            }
        }
        Ok(err)
    };
    let run = async {
        let ((), out, err) = tokio::try_join!(feed, read_out, read_err)?;
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((status, out, err))
    };
    let (status, out, err) = match tokio::time::timeout(DRIVER_TIMEOUT, run).await {
        Err(_) => return Err(SecretError::Invalid(format!("{what}: timed out"))),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::FileTooLarge => {
            return Err(SecretError::TooLarge)
        }
        Ok(r) => r?,
    };
    if !status.success() {
        let err = String::from_utf8_lossy(&err);
        return Err(SecretError::Invalid(format!(
            "{what}: {status}: {}",
            err.trim()
        )));
    }
    Ok(out)
}

fn shell(command: &str, id: &str) -> tokio::process::Command {
    let mut c = tokio::process::Command::new("/bin/sh");
    c.arg("-c").arg(command).env("SECRET_ID", id);
    c
}

fn gpg(homedir: &Option<String>) -> tokio::process::Command {
    let mut c = tokio::process::Command::new("gpg");
    c.arg("--batch").arg("--quiet");
    if let Some(h) = homedir {
        c.arg("--homedir").arg(h);
    }
    c
}

impl SecretStore {
    pub async fn new(db: Database, dir: PathBuf) -> SecretResult<Self> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        // (its tables are made with the store: velarx_db::schema)
        Ok(Self { db, dir })
    }

    fn data_path(&self, id: &str) -> PathBuf {
        self.dir.join(id)
    }

    /// Store the data of a new secret `id` with its driver.
    async fn driver_store(&self, d: &Driver, id: &str, data: &[u8]) -> SecretResult<()> {
        match d {
            Driver::File => {
                let path = self.data_path(id);
                let written = (|| {
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                        .open(&path)?;
                    f.write_all(data)?;
                    f.sync_all()?;
                    // (its name too: the row that names it comes after)
                    std::fs::File::open(&self.dir)?.sync_all()
                })();
                if written.is_err() {
                    let _ = std::fs::remove_file(&path);
                }
                Ok(written?)
            }
            Driver::Pass { root, key, homedir } => {
                if key.is_empty() {
                    return Err(SecretError::Invalid(
                        "the pass driver needs a gpg key (key= or a .gpg-id in its root)".into(),
                    ));
                }
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(root)?;
                let mut c = gpg(homedir);
                c.arg("--encrypt")
                    .arg("-r")
                    .arg(key)
                    .arg("-o")
                    .arg(root.join(format!("{id}.gpg")));
                run_driver(c, Some(data), "gpg --encrypt").await.map(|_| ())
            }
            Driver::Shell { store, .. } => {
                run_driver(shell(store, id), Some(data), "the store command")
                    .await
                    .map(|_| ())
            }
        }
    }

    /// The data of the secret `id`.
    async fn driver_lookup(&self, d: &Driver, id: &str) -> SecretResult<Vec<u8>> {
        let data = match d {
            Driver::File => std::fs::read(self.data_path(id))?,
            Driver::Pass { root, homedir, .. } => {
                let mut c = gpg(homedir);
                c.arg("--decrypt").arg(root.join(format!("{id}.gpg")));
                run_driver(c, None, "gpg --decrypt").await?
            }
            Driver::Shell { lookup, .. } => {
                run_driver(shell(lookup, id), None, "the lookup command").await?
            }
        };
        if data.is_empty() && !matches!(d, Driver::File) {
            return Err(SecretError::NotFound(id.to_string()));
        }
        Ok(data)
    }

    /// Remove the data of the secret `id`; data already gone is fine (a
    /// secret rm done again after one that deleted it and stopped).
    async fn driver_delete(&self, d: &Driver, id: &str) -> SecretResult<()> {
        let gone = |r: std::io::Result<()>| match r {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(SecretError::Io(e)),
            _ => Ok(()),
        };
        match d {
            Driver::File => gone(std::fs::remove_file(self.data_path(id))),
            Driver::Pass { root, .. } => gone(std::fs::remove_file(root.join(format!("{id}.gpg")))),
            Driver::Shell { list, delete, .. } => {
                let Err(e) = run_driver(shell(delete, id), None, "the delete command").await else {
                    return Ok(());
                };
                // (a delete that fails on data that is not there: the list,
                // one id a line, does not have it)
                match run_driver(shell(list, id), None, "the list command").await {
                    Ok(ids)
                        if !String::from_utf8_lossy(&ids)
                            .lines()
                            .any(|l| l.trim() == id) =>
                    {
                        Ok(())
                    }
                    _ => Err(e),
                }
            }
        }
    }

    pub async fn create(
        &self,
        name: &str,
        opts: CreateSecretOptions,
        data: &[u8],
    ) -> SecretResult<String> {
        if !valid_name(name) {
            return Err(SecretError::Invalid(format!(
                "invalid secret name `{name}`"
            )));
        }
        if opts.replace && opts.ignore {
            return Err(SecretError::Invalid(
                "replace and ignore go not together".into(),
            ));
        }
        let driver_name = opts
            .driver
            .as_deref()
            .filter(|d| !d.is_empty())
            .unwrap_or("file");
        let driver = Driver::new(driver_name, &opts.driver_opts)?;
        if data.is_empty() {
            return Err(SecretError::Invalid("the secret data is empty".into()));
        }
        if data.len() > SECRET_MAX_SIZE {
            return Err(SecretError::TooLarge);
        }
        let old = self.lookup_exact(name, false).await?;
        match &old {
            Some(o) if opts.ignore => return Ok(o.id.clone()),
            Some(_) if !opts.replace => return Err(SecretError::AlreadyExists(name.to_string())),
            _ => {}
        }
        let mut id = format!(
            "{}{}",
            velarx_base::random::token(),
            velarx_base::random::token()
        );
        id.truncate(SECRET_ID_LEN);
        self.driver_store(&driver, &id, data).await?;

        let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let created = old.as_ref().map_or(now, |o| o.created);
        let labels = serde_json::to_string(&opts.labels).unwrap_or_else(|_| "{}".into());
        let driver_opts = serde_json::to_string(&opts.driver_opts).unwrap_or_else(|_| "{}".into());
        let (row_id, row_name, row_driver) =
            (id.clone(), name.to_string(), driver_name.to_string());
        let old_id = old.as_ref().map(|o| o.id.clone());
        let inserted = self
            .db
            .conn()
            .call(move |conn| {
                let tx = velarx_db::write_tx(conn)?;
                if let Some(old) = &old_id {
                    // the name goes to the new secret, and the containers
                    // that used the old one now use it ('/' is in no name)
                    tx.execute(
                        "UPDATE secrets SET name = name || '/' || id WHERE id = ?1",
                        [old],
                    )?;
                }
                tx.execute(
                    &format!("INSERT INTO secrets ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"),
                    rusqlite::params![
                        row_id,
                        row_name,
                        row_driver,
                        labels,
                        created,
                        now,
                        driver_opts
                    ],
                )?;
                if let Some(old) = &old_id {
                    tx.execute(
                        "UPDATE secret_users SET secret_id = ?1 WHERE secret_id = ?2",
                        [&row_id, old],
                    )?;
                    tx.execute("DELETE FROM secrets WHERE id = ?1", [old])?;
                }
                tx.commit()?;
                Ok(())
            })
            .await;
        if let Err(e) = inserted {
            let _ = self.driver_delete(&driver, &id).await;
            // the loser of a race for the name (the index of the names
            // decided it)
            let lost = matches!(
                &e,
                velarx_types::SqlError::Rusqlite(rusqlite::Error::SqliteFailure(f, _))
                    if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
            );
            return Err(if lost {
                SecretError::AlreadyExists(name.to_string())
            } else {
                db_err(e)
            });
        }
        // (the secret is durable before the data of the one it replaced
        // goes)
        self.db.sync_commits().await.map_err(db_err)?;
        if let Some(o) = old {
            let delete = async {
                let d = Driver::new(&o.driver, &o.driver_opts)?;
                self.driver_delete(&d, &o.id).await
            };
            if let Err(e) = delete.await {
                tracing::warn!(
                    "cannot remove the data of the replaced secret `{}`: {e}",
                    o.name
                );
            }
        }
        Ok(id)
    }

    /// (`deleting`: also a secret a secret rm took and did not finish)
    async fn lookup_exact(
        &self,
        name_or_id: &str,
        deleting: bool,
    ) -> SecretResult<Option<SecretInfo>> {
        let key = name_or_id.to_string();
        self.db
            .conn()
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {COLUMNS} FROM secrets WHERE (name = ?1 OR id = ?1) AND (?2 OR NOT deleting)"
                ))?;
                let mut rows = stmt.query_map(rusqlite::params![key, deleting], row_info)?;
                Ok(rows.next().transpose()?)
            })
            .await
            .map_err(db_err)
    }

    /// By name, id or unique id prefix.  A secret a secret rm took and did
    /// not finish is not found.
    pub async fn lookup(&self, name_or_id: &str) -> SecretResult<SecretInfo> {
        self.find(name_or_id, false).await
    }

    /// [`Self::lookup`], also of a secret being deleted when `deleting`.
    async fn find(&self, name_or_id: &str, deleting: bool) -> SecretResult<SecretInfo> {
        if let Some(s) = self.lookup_exact(name_or_id, deleting).await? {
            return Ok(s);
        }
        if name_or_id.is_empty() || !name_or_id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(SecretError::NotFound(name_or_id.to_string()));
        }
        let prefix = format!("{name_or_id}%");
        let mut found = self
            .db
            .conn()
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {COLUMNS} FROM secrets WHERE id LIKE ?1 AND (?2 OR NOT deleting) LIMIT 2"
                ))?;
                let rows = stmt
                    .query_map(rusqlite::params![prefix, deleting], row_info)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .map_err(db_err)?;
        match found.len() {
            0 => Err(SecretError::NotFound(name_or_id.to_string())),
            1 => Ok(found.remove(0)),
            _ => Err(SecretError::Invalid(format!(
                "more than one secret matches `{name_or_id}`"
            ))),
        }
    }

    /// The secrets, not those a secret rm took and did not finish.
    pub async fn list(&self) -> SecretResult<Vec<SecretInfo>> {
        self.rows(false).await
    }

    /// The secrets, also those a secret rm took and did not finish: what a
    /// removal of all of them goes through (it finishes those).
    pub async fn list_all(&self) -> SecretResult<Vec<SecretInfo>> {
        self.rows(true).await
    }

    async fn rows(&self, deleting: bool) -> SecretResult<Vec<SecretInfo>> {
        self.db
            .conn()
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {COLUMNS} FROM secrets WHERE ?1 OR NOT deleting ORDER BY created"
                ))?;
                let rows = stmt
                    .query_map([deleting], row_info)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .map_err(db_err)
    }

    /// The secret and its data.
    pub async fn data(&self, name_or_id: &str) -> SecretResult<(SecretInfo, Vec<u8>)> {
        let info = self.lookup(name_or_id).await?;
        let driver = Driver::new(&info.driver, &info.driver_opts)?;
        let data = self.driver_lookup(&driver, &info.id).await?;
        Ok((info, data))
    }

    /// The container is gone (or does not use secrets any more).
    pub async fn release(&self, container_id: &str) -> SecretResult<()> {
        let c = container_id.to_string();
        self.db
            .conn()
            .call(move |conn| {
                conn.execute("DELETE FROM secret_users WHERE container_id = ?1", [&c])?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    /// Remove the secret, unless a container uses it.  Its row is taken
    /// first (no new container may use it), then its data is deleted, then
    /// the row: a driver that fails leaves the row taken, not found by
    /// anything but a secret rm again, which deletes the rest.
    pub async fn remove(&self, name_or_id: &str) -> SecretResult<SecretInfo> {
        let info = self.find(name_or_id, true).await?;
        let driver = Driver::new(&info.driver, &info.driver_opts)?;
        if let Some(container) = self.take(&info.id).await? {
            return Err(SecretError::InUse {
                name: info.name,
                container,
            });
        }
        // (taken durably before its data goes: a power loss never brings
        // back a secret that is not taken without its data)
        self.db.sync_commits().await.map_err(db_err)?;
        self.driver_delete(&driver, &info.id).await?;
        let id = info.id.clone();
        self.db
            .conn()
            .call(move |conn| Ok(conn.execute("DELETE FROM secrets WHERE id = ?1", [&id])?))
            .await
            .map_err(db_err)?;
        Ok(info)
    }

    /// Mark the secret deleting unless a container that exists uses it
    /// (that container then), in one step with the check: the insert of a
    /// container records the users of its secrets in its own, and refuses
    /// one that is deleting.
    async fn take(&self, secret_id: &str) -> SecretResult<Option<String>> {
        let s = secret_id.to_string();
        self.db
            .conn()
            .call(move |conn| {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                // containers removed behind our back do not count
                tx.execute(
                    "DELETE FROM secret_users WHERE container_id NOT IN (SELECT id FROM containers)",
                    [],
                )?;
                let user = tx
                    .query_row(
                        "SELECT container_id FROM secret_users WHERE secret_id = ?1 LIMIT 1",
                        [&s],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?;
                if user.is_none() {
                    tx.execute("UPDATE secrets SET deleting = 1 WHERE id = ?1", [&s])?;
                }
                tx.commit()?;
                Ok(user)
            })
            .await
            .map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> (SecretStore, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let db = Database::open_in_memory().await.unwrap();
        (
            SecretStore::new(db, d.path().join("secrets"))
                .await
                .unwrap(),
            d,
        )
    }

    #[test]
    fn a_secret_name_follows_the_rule_of_the_other_objects() {
        for ok in ["s", "db-pass_1", "a.b"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "-s", ".hidden", "a/b", &"a".repeat(254)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn create_inspect_remove() {
        let (s, _d) = store().await;
        let labels = HashMap::from([("k".to_string(), "v".to_string())]);
        let id = s
            .create(
                "sec",
                CreateSecretOptions {
                    labels,
                    ..Default::default()
                },
                b"hunter2",
            )
            .await
            .unwrap();
        assert_eq!(id.len(), SECRET_ID_LEN);
        let (info, data) = s.data("sec").await.unwrap();
        assert_eq!(data, b"hunter2");
        assert_eq!(info.labels["k"], "v");
        assert_eq!(s.lookup(&id[..6]).await.unwrap().name, "sec");
        let mode = std::fs::metadata(s.data_path(&id)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        assert!(matches!(
            s.create("sec", CreateSecretOptions::default(), b"x").await,
            Err(SecretError::AlreadyExists(_))
        ));
        s.remove("sec").await.unwrap();
        assert!(matches!(
            s.lookup("sec").await,
            Err(SecretError::NotFound(_))
        ));
        assert!(!s.data_path(&id).exists());
    }

    /// A driver that says much on its standard error, and one that does not
    /// read its input, are answered as soon as they end.
    #[tokio::test]
    async fn a_driver_is_served_on_all_its_streams_at_once() {
        let start = std::time::Instant::now();
        let out = run_driver(
            shell("head -c 200000 /dev/zero >&2; printf secret", "id"),
            None,
            "the lookup command",
        )
        .await
        .unwrap();
        assert_eq!(out, b"secret");
        let out = run_driver(
            shell("printf kept", "id"),
            Some(&vec![b'x'; 1 << 20]),
            "the store command",
        )
        .await
        .unwrap();
        assert_eq!(out, b"kept");
        let failed = run_driver(
            shell("head -c 200000 /dev/zero >&2; exit 3", "id"),
            None,
            "the lookup command",
        )
        .await
        .unwrap_err();
        assert!(failed.to_string().contains("exit status: 3"), "{failed}");
        assert!(matches!(
            run_driver(shell("head -c 2000000 /dev/zero", "id"), None, "lookup").await,
            Err(SecretError::TooLarge)
        ));
        assert!(start.elapsed() < DRIVER_TIMEOUT / 2);
    }

    #[tokio::test]
    async fn rejects_bad_input() {
        let (s, _d) = store().await;
        for name in ["", "a/b", "x y"] {
            assert!(matches!(
                s.create(name, CreateSecretOptions::default(), b"x").await,
                Err(SecretError::Invalid(_))
            ));
        }
        assert!(matches!(
            s.create("e", CreateSecretOptions::default(), b"").await,
            Err(SecretError::Invalid(_))
        ));
        let big = vec![0u8; SECRET_MAX_SIZE + 1];
        assert!(matches!(
            s.create("big", CreateSecretOptions::default(), &big).await,
            Err(SecretError::TooLarge)
        ));
        assert!(matches!(
            s.create(
                "d",
                CreateSecretOptions {
                    driver: Some("vault".into()),
                    ..Default::default()
                },
                b"x"
            )
            .await,
            Err(SecretError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn in_use_blocks_removal() {
        let (s, _d) = store().await;
        let id = s
            .create("sec", CreateSecretOptions::default(), b"x")
            .await
            .unwrap();
        s.db.insert_image(&velarx_db::testing::image("i"))
            .await
            .unwrap();
        let c1 = velarx_db::testing::container("c1", "i");
        (s.db.insert_new_container(
            &c1,
            velarx_db::NewContainer {
                secrets: vec![id],
                ..Default::default()
            },
            None,
        ))
        .await
        .unwrap();
        assert!(matches!(
            s.remove("sec").await,
            Err(SecretError::InUse { .. })
        ));
        s.release("c1").await.unwrap();
        s.remove("sec").await.unwrap();
    }

    /// The use a container records with its row and the removal of the
    /// secret are each one step, whatever their order: a secret in use is
    /// refused with its data kept, one removed first refuses the container.
    #[tokio::test]
    async fn a_secret_and_the_container_that_uses_it_go_one_after_the_other() {
        let (s, _d) = store().await;
        let opts = CreateSecretOptions::default;
        let (used, gone) = (
            s.create("used", opts(), b"x").await.unwrap(),
            s.create("gone", opts(), b"y").await.unwrap(),
        );
        s.db.insert_image(&velarx_db::testing::image("i"))
            .await
            .unwrap();
        let c = |id: &str| velarx_db::testing::container(id, "i");
        (s.db.insert_new_container(
            &c("c1"),
            velarx_db::NewContainer {
                secrets: vec![used],
                ..Default::default()
            },
            None,
        ))
        .await
        .unwrap();
        let refused = s.remove("used").await;
        assert!(
            matches!(refused, Err(SecretError::InUse { .. })),
            "{refused:?}"
        );
        assert_eq!(s.data("used").await.unwrap().1, b"x");
        s.remove("gone").await.unwrap();
        let err = (s.db.insert_new_container(
            &c("c2"),
            velarx_db::NewContainer {
                secrets: vec![gone.clone()],
                ..Default::default()
            },
            None,
        ))
        .await
        .unwrap_err();
        assert!(
            matches!(&err, velarx_types::DbError::NotFound(w) if *w == format!("secret {gone}")),
            "{err}"
        );
        assert!(s.db.get_container("c2").await.is_err());
    }

    #[tokio::test]
    async fn replace_and_ignore() {
        let (s, _d) = store().await;
        let id = s
            .create("sec", CreateSecretOptions::default(), b"one")
            .await
            .unwrap();
        let ignore = CreateSecretOptions {
            ignore: true,
            ..Default::default()
        };
        assert_eq!(s.create("sec", ignore, b"two").await.unwrap(), id);
        assert_eq!(s.data("sec").await.unwrap().1, b"one");
        let replace = CreateSecretOptions {
            replace: true,
            ..Default::default()
        };
        let id2 = s.create("sec", replace, b"three").await.unwrap();
        assert_ne!(id, id2);
        let (info, data) = s.data("sec").await.unwrap();
        assert_eq!(
            (info.id.as_str(), data.as_slice()),
            (id2.as_str(), &b"three"[..])
        );
        assert!(!s.data_path(&id).exists());
        assert_eq!(s.list().await.unwrap().len(), 1);
        let both = CreateSecretOptions {
            replace: true,
            ignore: true,
            ..Default::default()
        };
        assert!(s.create("sec", both, b"x").await.is_err());
    }

    /// Two replaces of one name that both read the old secret: the one that
    /// commits second is told the name is taken, not the error of the index.
    #[tokio::test]
    async fn the_loser_of_two_replaces_is_told_the_name_is_taken() {
        let (s, d) = store().await;
        s.create("sec", CreateSecretOptions::default(), b"old")
            .await
            .unwrap();
        let dir = d.path().join("shell");
        std::fs::create_dir(&dir).unwrap();
        let p = dir.display();
        // (the store takes its time: both have read the old secret by then)
        let opts = HashMap::from([
            ("list".to_string(), format!("ls {p}")),
            ("lookup".to_string(), format!("cat {p}/$SECRET_ID")),
            (
                "store".to_string(),
                format!("sleep 0.5; cat > {p}/$SECRET_ID"),
            ),
            ("delete".to_string(), format!("rm {p}/$SECRET_ID")),
        ]);
        let replace = || CreateSecretOptions {
            driver: Some("shell".into()),
            driver_opts: opts.clone(),
            replace: true,
            ..Default::default()
        };
        let (a, b) = tokio::join!(
            s.create("sec", replace(), b"one"),
            s.create("sec", replace(), b"two")
        );
        let (won, lost) = if a.is_ok() { (a, b) } else { (b, a) };
        won.unwrap();
        assert!(
            matches!(&lost, Err(SecretError::AlreadyExists(n)) if n == "sec"),
            "{lost:?}"
        );
        assert_eq!(s.list().await.unwrap().len(), 1);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    /// A secret rm whose driver fails to delete the data leaves the secret
    /// taken: not found, refused to a new container, and deleted by a
    /// secret rm again.
    #[tokio::test]
    async fn a_secret_rm_that_fails_is_done_again() {
        let (s, d) = store().await;
        let dir = d.path().join("shell");
        std::fs::create_dir(&dir).unwrap();
        let p = dir.display();
        let opts = HashMap::from([
            ("list".to_string(), format!("ls {p}")),
            ("lookup".to_string(), format!("cat {p}/$SECRET_ID")),
            ("store".to_string(), format!("cat > {p}/$SECRET_ID")),
            // (fails while the file `fail` is there)
            (
                "delete".to_string(),
                format!("! test -e {p}/fail && rm {p}/$SECRET_ID"),
            ),
        ]);
        let o = CreateSecretOptions {
            driver: Some("shell".into()),
            driver_opts: opts,
            ..Default::default()
        };
        let id = s.create("sh", o, b"data").await.unwrap();
        std::fs::write(dir.join("fail"), b"").unwrap();
        s.remove("sh").await.unwrap_err();
        assert!(dir.join(&id).exists());
        assert!(matches!(
            s.lookup("sh").await,
            Err(SecretError::NotFound(_))
        ));
        assert!(matches!(s.data(&id).await, Err(SecretError::NotFound(_))));
        assert!(s.list().await.unwrap().is_empty());
        assert_eq!(s.list_all().await.unwrap()[0].id, id);
        // (its name is still its own)
        let again = s.create("sh", CreateSecretOptions::default(), b"x").await;
        assert!(
            matches!(again, Err(SecretError::AlreadyExists(_))),
            "{again:?}"
        );
        s.db.insert_image(&velarx_db::testing::image("i"))
            .await
            .unwrap();
        let c1 = velarx_db::testing::container("c1", "i");
        let err = (s.db.insert_new_container(
            &c1,
            velarx_db::NewContainer {
                secrets: vec![id.clone()],
                ..Default::default()
            },
            None,
        ))
        .await
        .unwrap_err();
        assert!(matches!(err, velarx_types::DbError::NotFound(_)), "{err}");
        // (a secret rm that deleted the data and stopped before the row:
        // the delete of data that is not there fails, the list has not it)
        std::fs::remove_file(dir.join("fail")).unwrap();
        std::fs::remove_file(dir.join(&id)).unwrap();
        s.remove("sh").await.unwrap();
        assert!(!dir.join(&id).exists());
        assert!(matches!(
            s.remove("sh").await,
            Err(SecretError::NotFound(_))
        ));
        assert!(s.list_all().await.unwrap().is_empty());
        s.create("sh", CreateSecretOptions::default(), b"x")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn shell_driver() {
        let (s, d) = store().await;
        let dir = d.path().join("shell");
        std::fs::create_dir(&dir).unwrap();
        let p = dir.display();
        let opts = HashMap::from([
            ("list".to_string(), format!("ls {p}")),
            ("lookup".to_string(), format!("cat {p}/$SECRET_ID")),
            ("store".to_string(), format!("cat > {p}/$SECRET_ID")),
            ("delete".to_string(), format!("rm {p}/$SECRET_ID")),
        ]);
        let o = CreateSecretOptions {
            driver: Some("shell".into()),
            driver_opts: opts.clone(),
            ..Default::default()
        };
        let id = s.create("sh", o, b"data").await.unwrap();
        assert_eq!(std::fs::read(dir.join(&id)).unwrap(), b"data");
        let (info, data) = s.data("sh").await.unwrap();
        assert_eq!(
            (info.driver.as_str(), data.as_slice()),
            ("shell", &b"data"[..])
        );
        assert_eq!(info.driver_opts, opts);
        s.remove("sh").await.unwrap();
        assert!(!dir.join(&id).exists());

        // a failing store leaves nothing; missing commands and unknown
        // options are refused
        let mut bad = opts.clone();
        bad.insert("store".into(), "exit 3".into());
        let o = CreateSecretOptions {
            driver: Some("shell".into()),
            driver_opts: bad,
            ..Default::default()
        };
        assert!(s.create("bad", o, b"x").await.is_err());
        assert!(matches!(
            s.lookup("bad").await,
            Err(SecretError::NotFound(_))
        ));
        let mut missing = opts.clone();
        missing.remove("list");
        let o = CreateSecretOptions {
            driver: Some("shell".into()),
            driver_opts: missing,
            ..Default::default()
        };
        assert!(matches!(
            s.create("m", o, b"x").await,
            Err(SecretError::Invalid(_))
        ));
        let mut extra = opts;
        extra.insert("other".into(), "x".into());
        let o = CreateSecretOptions {
            driver: Some("shell".into()),
            driver_opts: extra,
            ..Default::default()
        };
        assert!(matches!(
            s.create("e", o, b"x").await,
            Err(SecretError::Invalid(_))
        ));
        let o = CreateSecretOptions {
            driver_opts: HashMap::from([("bogus".to_string(), "x".to_string())]),
            ..Default::default()
        };
        assert!(matches!(
            s.create("f", o, b"x").await,
            Err(SecretError::Invalid(_))
        ));
    }
}
