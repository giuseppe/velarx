// SPDX-License-Identifier: Apache-2.0
//! The staging session of a pull.
//!
//! Everything a pull downloads is written to a directory of its own, under
//! names that are no digest (`tmp-N`): what a file is known by (its fs-verity
//! digest when the TOC gives one, else the hash of its content in the
//! algorithm of its layer) is a claim until the commit has measured it, and a
//! name made of a digest says the file is what it names.  The file is given
//! the name of its fs-verity digest in that algorithm (SHA-256 or SHA-512)
//! only by the commit, in the `put/` directory of the session (laid out like
//! the objects of a store), after fs-verity is enabled on it (where the file
//! system has it) and measured, with one `syncfs` before the links, once the
//! whole image is verified: there is no `fsync` per file, and nothing a
//! failed pull wrote is ever visible.  What the store already has is asked
//! of it ([`Held`]), never looked at.  The directory is removed when the
//! session is dropped.

use super::holds::{self, Hold};
use super::staged_fetch::LayerStaging;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tracing::warn;
use velarx_base::sync::Locked;
use velarx_storage::{FileStore, FsVerityManager, Object};

/// What the store the pull is for has, asked by plain calls.
pub trait Held: Send + Sync {
    /// Whether the store has the file `key` whole as an object of its own,
    /// `size` bytes long (and with fs-verity where it keeps it).
    fn holds(&self, key: &str, size: u64) -> io::Result<bool>;
    /// Whether the pull counts on the files of the store: one that does not
    /// names none of them, and [`Held::holds`] says no to each.
    fn counts(&self) -> bool;
    /// The content of `key` wherever the store has it: its own object, the
    /// object of a read-only store, or the file in the image of a layer
    /// (`layers.inline`), as the extent of a file.
    fn open(&self, key: &str) -> Option<velarx_storage::ChunkFile>;
    /// Whether the store can have a file otherwise than as an object of its
    /// own (a read-only store, a file in the image of a layer): when it
    /// cannot, a file it does not hold whole is not looked for.
    fn others(&self) -> bool;
    /// What a barrier does (`[storage] sync`).
    fn sync(&self) -> velarx_base::sync::SyncMode;
}

impl Held for FileStore {
    fn holds(&self, key: &str, size: u64) -> io::Result<bool> {
        Ok(FileStore::holds(self, key, size))
    }

    fn counts(&self) -> bool {
        true
    }

    fn open(&self, key: &str) -> Option<velarx_storage::ChunkFile> {
        let file = self.open_object(key)?.ok()?;
        let len = file.metadata().ok()?.len();
        Some(velarx_storage::ChunkFile {
            file,
            offset: 0,
            len,
        })
    }

    fn others(&self) -> bool {
        !self.additional().is_empty()
    }

    fn sync(&self) -> velarx_base::sync::SyncMode {
        FileStore::sync_mode(self)
    }
}

pub struct Session {
    dir: PathBuf,
    /// What tells the others the session is live (none for a scratch
    /// session, which the hold of its parent covers)
    hold: Option<Hold>,
    /// What the store has already
    held: Arc<dyn Held>,
    /// The files the commit verified, named as the objects they are, for
    /// the store to link by name (`put/`, never handed to a fetcher)
    put: Arc<FileStore>,
    /// Content staged by this session: what it is known by -> its size and
    /// the name it waits under (`tmp-N` of the directory of the session,
    /// never made of the key).
    staged: Mutex<HashMap<String, Staged>>,
    counter: AtomicU64,
    /// The session this one is the scratch of: what it staged is here too
    parent: std::sync::OnceLock<Arc<Session>>,
    /// The staged files known by their fs-verity digest, and their names:
    /// the commit moves nothing unless each has it
    by_verity: Mutex<HashMap<String, String>>,
    /// The files a job gave that are known by the hash of their content
    /// (sha256 or sha512, the algorithm of their layer), and the fs-verity
    /// digest of the content a replay proved (checked to be that hash as it
    /// was read): the commit stores a file only with that content, once the
    /// job is gone (a file no replay read is read for its hash)
    by_content: Mutex<HashMap<String, Option<String>>>,
    /// The file systems of the files taken in that have no fs-verity
    no_verity: super::commit::NoVerity,
    /// The files of the store the hold pins that were seen there after the
    /// pin ([`Session::count_on`]): counted on while the hold lives
    counted: Mutex<std::collections::HashSet<String>>,
}

/// Copy what `from` knows of `key` to `to`.
fn carry<V: Clone>(from: &Mutex<HashMap<String, V>>, to: &Mutex<HashMap<String, V>>, key: &str) {
    let value = from.locked().get(key).cloned();
    if let Some(value) = value {
        to.locked().insert(key.to_string(), value);
    }
}

/// A file that waits in a session.
struct Staged {
    size: u64,
    path: PathBuf,
    /// The staging of the layer the file waits in (a fetcher wrote it
    /// there): committed from there, in place, and held until then.  None:
    /// the directory of the session.
    home: Option<Arc<LayerStaging>>,
    /// The engine wrote the file itself, in the directory of the session: no
    /// other process holds its inode (a file a fetcher made, and a file in
    /// the staging of a layer, is not).
    own: bool,
}

/// The directories of a session that its temporary files are spread over.
const SHARDS: u64 = 64;

/// The directory of a session whose files the store links by name.
const PUT: &str = "put";

/// A directory only the owner may see or touch: what is being pulled.
fn private() -> fs::DirBuilder {
    let mut dir = fs::DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    dir
}

impl Session {
    /// Create the session `<staging_root>/pull-<random>`: a hold, live while
    /// the session is.
    pub fn create(staging_root: &Path, held: Arc<dyn Held>) -> io::Result<Arc<Self>> {
        fs::create_dir_all(staging_root)?;
        let hold = Hold::create(staging_root, &holds::new_name("pull"))?;
        Self::made(hold.path().to_path_buf(), Some(hold), held)
    }

    /// Create the directory `<staging_root>/pull-<random>` of a session
    /// inside another one.
    fn nested(staging_root: &Path, held: Arc<dyn Held>) -> io::Result<Arc<Self>> {
        let dir = staging_root.join(holds::new_name("pull"));
        private().create(&dir)?;
        Self::made(dir, None, held)
    }

    fn made(dir: PathBuf, hold: Option<Hold>, held: Arc<dyn Held>) -> io::Result<Arc<Self>> {
        for shard in 0..SHARDS {
            private().create(dir.join(format!("{shard:02x}")))?;
        }
        private().create(dir.join(PUT))?;
        let put = Arc::new(
            FileStore::new(dir.join(PUT))
                .map_err(io::Error::other)?
                .with_sync(held.sync()),
        );
        Ok(Arc::new(Self {
            dir,
            hold,
            held,
            put,
            staged: Mutex::new(HashMap::new()),
            counter: AtomicU64::new(0),
            parent: std::sync::OnceLock::new(),
            by_verity: Mutex::new(HashMap::new()),
            by_content: Mutex::new(HashMap::new()),
            no_verity: Default::default(),
            counted: Mutex::default(),
        }))
    }

    /// The session whose hold this one is live by: itself, or its parent's.
    fn holder(&self) -> &Session {
        match (&self.hold, self.parent.get()) {
            (None, Some(parent)) => parent.holder(),
            _ => self,
        }
    }

    /// Whether the store has the file `key` whole, `size` bytes long, for
    /// the pull to count on ([`Session::count_on`]).
    fn stored(&self, key: &str, size: u64) -> io::Result<bool> {
        self.count_on(key, || self.held.holds(key, size))
    }

    /// Whether the file `key` of the store is there (`has` looks), for the
    /// pull to count on until it ends: a file that is there is pinned in the
    /// hold first, so that no collection takes it while the pull lives, and
    /// is looked at again once no collection runs.  A collection reads the
    /// pins with the store held exclusive until it is done: if the lock is
    /// free now, a collection that missed the pin is over (the second look
    /// sees what it left) and one after it reads the pin.  One that holds
    /// the store now may have missed it: the file is not counted on, the
    /// pull fetches it.  Never waits for a collection (it may be this
    /// process's).  A file counted on once is only looked at while the hold
    /// lives, a collection or not: the collections keep it.
    fn count_on(&self, key: &str, has: impl Fn() -> io::Result<bool>) -> io::Result<bool> {
        let holder = self.holder();
        if holder.counted.locked().contains(key) {
            return has();
        }
        let Some(hold) = &holder.hold else {
            return Ok(false);
        };
        if !has()? {
            return Ok(false);
        }
        hold.pin(holds::FILE, [key])?;
        let staging = hold.path().parent().unwrap_or(hold.path());
        let lock = velarx_storage::StorageLock::path_of_staging(staging);
        let free = velarx_storage::StorageLock::try_take(&lock, velarx_lock_core::Mode::Shared)?;
        if free.is_none() || !has()? {
            return Ok(false);
        }
        holder.counted.locked().insert(key.to_string());
        Ok(true)
    }

    /// The file systems that answered that they have no fs-verity.
    pub(crate) fn no_verity(&self) -> &super::commit::NoVerity {
        &self.no_verity
    }

    /// The directories the temporary files of the session are in.
    #[cfg(test)]
    pub(crate) fn temp_dirs(&self) -> Vec<PathBuf> {
        (0..SHARDS)
            .map(|shard| self.dir.join(format!("{shard:02x}")))
            .collect()
    }

    /// The temporary files the session holds, whatever directory they are
    /// in.
    #[cfg(test)]
    pub(crate) fn temp_files(&self) -> Vec<PathBuf> {
        let in_dir = |dir: PathBuf| fs::read_dir(dir).unwrap().flatten().map(|e| e.path());
        self.temp_dirs().into_iter().flat_map(in_dir).collect()
    }

    /// A session inside this one, for the same store, for what is not
    /// checked yet: it sees what this one staged, and the hold of this one
    /// keeps it (a sweep or a collection looks at the sessions of the
    /// staging directory only).
    pub fn scratch(self: &Arc<Self>) -> io::Result<Arc<Session>> {
        let s = Session::nested(&self.dir, self.held.clone())?;
        let _ = s.parent.set(self.clone());
        Ok(s)
    }

    /// Whether this session staged `digest` (not the store).
    pub fn has_staged(&self, digest: &str) -> bool {
        self.staged.locked().contains_key(digest)
    }

    /// Move what this session staged and `keep` names into `other`
    /// the rest goes with this one.
    /// Returns the digests moved.
    pub fn transfer_into(
        &self,
        other: &Session,
        keep: &std::collections::HashSet<&str>,
    ) -> io::Result<Vec<String>> {
        let staged: Vec<(String, Staged)> = {
            let mut s = self.staged.locked();
            let kept: Vec<String> = s
                .keys()
                .filter(|d| keep.contains(d.as_str()))
                .cloned()
                .collect();
            kept.into_iter()
                .filter_map(|d| s.remove(&d).map(|n| (d, n)))
                .collect()
        };
        let mut moved = Vec::with_capacity(staged.len());
        for (
            digest,
            Staged {
                size,
                path,
                home,
                own,
            },
        ) in staged
        {
            let kept = match home {
                // (committed from the staging it is in, which the other
                // session holds from now on)
                Some(home) => other.stage_in(&home, &path, &digest, size, None)?,
                None => other.adopt_path(&path, &digest, size, own)?,
            };
            if kept {
                // (and what the commit checks it against)
                carry(&self.by_verity, &other.by_verity, &digest);
                carry(&self.by_content, &other.by_content, &digest);
                moved.push(digest);
            }
        }
        Ok(moved)
    }

    /// The file `name` staged (or to be) as `key` is known by its
    /// fs-verity digest, `key`: the commit fails, before it moves anything,
    /// if its content has another.
    pub fn known_by_verity(&self, key: &str, name: &str) {
        self.by_verity
            .locked()
            .insert(key.to_string(), name.to_string());
    }

    /// The name of the session (of its directory in the staging root).
    pub fn name(&self) -> String {
        self.dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// The files the commit named, where the store links them from.
    pub fn puts(&self) -> &FileStore {
        &self.put
    }

    /// The directory of those files.
    pub fn put_dir(&self) -> PathBuf {
        self.dir.join(PUT)
    }

    /// The directory of the session.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Stage the copy of the file the store has other than as an object of
    /// its own (what [`Session::holds`] looked at): the object of a read-only
    /// store, or the file in the image of a layer, checked.
    fn stage_held(&self, digest: &str) -> bool {
        if !self.held.others() {
            return false;
        }
        let Some(velarx_storage::ChunkFile {
            mut file,
            offset,
            len,
        }) = self.held.open(digest)
        else {
            return false;
        };
        let staged = io::Seek::seek(&mut file, io::SeekFrom::Start(offset))
            .and_then(|_| self.stage_from(io::Read::take(file, len), digest));
        match staged {
            Ok(()) => true,
            Err(e) => {
                warn!("{digest} of the store: {e}: fetched");
                false
            }
        }
    }

    /// Whether the content is staged or in the store, in which case nothing
    /// is fetched for it: what only a read-only store has, or what the image
    /// of a layer holds, is staged from there, checked (the store keeps only
    /// files of its own).  What is staged or stored with another size, or
    /// damaged, is not held (what the pull fetches replaces it, or is refused
    /// for not being what its table says).
    pub fn holds(&self, digest: &str, size: u64) -> io::Result<bool> {
        match self.staged_size(digest) {
            Some(staged) => Ok(staged == size),
            None => Ok(self.stored(digest, size)? || self.stage_held(digest)),
        }
    }

    /// The size of what this session, or the one it is next to, staged.
    fn staged_size(&self, digest: &str) -> Option<u64> {
        let own = self.staged.locked().get(digest).map(|s| s.size);
        own.or_else(|| self.parent.get()?.staged_size(digest))
    }

    /// Stage what `from` reads, whose content must have its fs-verity
    /// digest.
    fn stage_from(&self, mut from: impl io::Read, digest: &str) -> io::Result<()> {
        let (to, temp) = self.create_temp()?;
        let copied = (|| {
            let alg = super::key_algorithm(digest)
                .ok_or_else(|| io::Error::other("it is no key of a file"))?;
            let mut hasher = velarx_storage::VerityHasher::new(alg);
            let size = velarx_storage::copy_sparse(&mut from, &to, |b| hasher.update(b))?;
            let got = hasher.finish();
            if got != digest {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("its content is {got}"),
                ));
            }
            Ok(size)
        })();
        match copied {
            Ok(size) => self.adopt_as(&temp, digest, size).map(|_| ()),
            Err(e) => {
                let _ = fs::remove_file(&temp);
                Err(e)
            }
        }
    }

    /// The content with this digest, if it is available: staged, or the
    /// store's.
    pub fn open_content(&self, digest: &str) -> Option<File> {
        let staged = self
            .staged_path(digest)
            .or_else(|| self.parent.get().and_then(|p| p.staged_path(digest)));
        match staged {
            Some(path) => File::open(path).ok(),
            None => self.open_stored(digest),
        }
    }

    /// The file of the store the key names, whole: not what a pull staged,
    /// which is not checked yet.
    pub fn open_stored(&self, digest: &str) -> Option<File> {
        self.held
            .open(digest)
            .filter(|c| c.offset == 0)
            .map(|c| c.file)
    }

    /// [`Session::open_stored`], or an error that says it is gone.
    pub fn open_object(&self, digest: &str) -> io::Result<File> {
        self.open_stored(digest)
            .ok_or_else(|| io::Error::other(format!("{digest} is not in the store any more")))
    }

    /// Which of the objects `keys` the store has whole, in the order asked,
    /// counted on until the pull ends (`Session::count_on`).
    pub fn held(&self, keys: &[String]) -> Vec<bool> {
        keys.iter()
            .map(|k| {
                self.count_on(k, || Ok(self.open_stored(k).is_some()))
                    .unwrap_or(false)
            })
            .collect()
    }

    /// The name `digest` waits under, if this session staged it.
    fn staged_path(&self, digest: &str) -> Option<PathBuf> {
        self.staged.locked().get(digest).map(|s| s.path.clone())
    }

    /// A name for a file of this session: it is made of a counter, never of
    /// a digest.  The files are spread over directories: threads that make
    /// them side by side would wait for the one lock of a directory.
    fn temp_path(&self) -> PathBuf {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        self.dir.join(format!("{:02x}/tmp-{n}", n % SHARDS))
    }

    /// A new file for content whose digest is not known yet.  Created
    /// exclusively and never through a symbolic link.
    pub fn create_temp(&self) -> io::Result<(File, PathBuf)> {
        let path = self.temp_path();
        let file = OpenOptions::new()
            .write(true)
            .read(true)
            .create_new(true)
            // Writable by its owner until it is committed: enabling
            // fs-verity needs write access to the inode.
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        Ok((file, path))
    }

    /// A name of the session for `file`, a file that has none: it is linked
    /// there, and the name is the file's.
    pub fn link_temp(&self, file: &File) -> io::Result<PathBuf> {
        let to = self.temp_path();
        link_unnamed(file, &to)?;
        Ok(to)
    }

    /// Stage the complete file `temp` as `digest`.  The file keeps a name of
    /// the session (`tmp-N`): `digest` is what it is known by, not what it is
    /// called, and the commit gives it the name of its fs-verity digest after
    /// it has measured it.  Dropped if the session has the content already,
    /// or the store.  Whether the file was kept.
    pub fn adopt_as(&self, temp: &Path, digest: &str, size: u64) -> io::Result<bool> {
        self.adopt_path(temp, digest, size, true)
    }

    /// [`Session::adopt_as`] of a file that `own`s its inode or not.
    fn adopt_path(&self, temp: &Path, digest: &str, size: u64, own: bool) -> io::Result<bool> {
        if self.staged.locked().contains_key(digest) || self.stored(digest, size)? {
            fs::remove_file(temp)?;
            return Ok(false);
        }
        // (a file of the session already; one of another session, which goes
        // with that one, moves in)
        let path = if temp.parent().and_then(Path::parent) == Some(self.dir.as_path()) {
            temp.to_path_buf()
        } else {
            let to = self.temp_path();
            velarx_sys::unnamed::rename_noreplace_path(temp, &to)?;
            to
        };
        let mut staged = self.staged.locked();
        if staged.contains_key(digest) {
            drop(staged);
            fs::remove_file(&path)?;
            return Ok(false);
        }
        staged.insert(
            digest.to_string(),
            Staged {
                size,
                path,
                home: None,
                own,
            },
        );
        Ok(true)
    }

    /// Whether the file with the fs-verity digest `verity` is in the store
    /// itself (not in a read-only one: what only that has is staged from
    /// there by [`Session::have`]) or staged here: nothing needs to be
    /// written for it.
    pub(super) fn holds_object(&self, verity: &str, size: u64) -> io::Result<bool> {
        Ok(self.has_staged(verity)
            || self.parent.get().is_some_and(|p| p.has_staged(verity))
            || self.stored(verity, size)?)
    }

    /// [`Session::adopt_as`] for a file whose content was measured in both
    /// ways while it was written: `key` is the hash of the content (what the
    /// layer it came from knows it by) and `verity` its fs-verity digest (what
    /// the store knows it by).  If the store or the session has the file the
    /// temporary file goes, nothing is staged, and the file is known by
    /// `verity`.  Returns the key the file is known by and whether it was
    /// added.
    pub fn adopt_measured(
        &self,
        temp: &Path,
        key: &str,
        verity: &str,
        size: u64,
    ) -> io::Result<(String, bool)> {
        if self.holds_object(verity, size)? {
            fs::remove_file(temp)?;
            return Ok((verity.to_string(), false));
        }
        let added = self.adopt_as(temp, key, size)?;
        if added {
            // (the commit's measure of the file must be the digest it was
            // written with: its tree is not made a third time to know it)
            self.by_content
                .locked()
                .insert(key.to_string(), Some(verity.to_string()));
        }
        Ok((key.to_string(), added))
    }

    /// [`Session::adopt_measured`] for content in memory: a file the store or
    /// the session has is not written at all.
    pub fn put_measured(&self, key: &str, verity: &str, data: &[u8]) -> io::Result<(String, bool)> {
        if self.holds_object(verity, data.len() as u64)? {
            return Ok((verity.to_string(), false));
        }
        self.put_as(key, data).map(|added| (key.to_string(), added))
    }

    /// Give the file `file` (made by a fetcher, complete
    /// and verified) its place as `digest` in the session: it is linked
    /// under a name of the session, never over a name that is there, or
    /// dropped if the content is staged
    /// or in the store.  `verity_keyed` is the name of a file known by the
    /// fs-verity digest the TOC gives: the commit fails if its content has
    /// another.  Whether the file was kept.
    pub fn adopt_file(
        &self,
        file: &File,
        digest: &str,
        verity_keyed: Option<&str>,
    ) -> io::Result<bool> {
        let size = file.metadata()?.len();
        if self.staged.locked().contains_key(digest) || self.stored(digest, size)? {
            return Ok(false);
        }
        let to = self.link_temp(file)?;
        let mut staged = self.staged.locked();
        if staged.contains_key(digest) {
            drop(staged);
            fs::remove_file(&to)?;
            return Ok(false);
        }
        match verity_keyed {
            Some(name) => self.known_by_verity(digest, name),
            None => {
                self.by_content.locked().insert(digest.to_string(), None);
            }
        }
        staged.insert(
            digest.to_string(),
            Staged {
                size,
                path: to,
                home: None,
                own: false,
            },
        );
        Ok(true)
    }

    /// The file `file`, which a fetcher staged as `key` in the staging of
    /// `layer` and which was opened and measured against its name, is the
    /// content of `key`: it is committed where it is, from the staging
    /// (which the session holds until then): no link into the directory of
    /// the session, no copy.  `verity_keyed` is as for
    /// [`Session::adopt_file`].  Whether the file was kept: a content that
    /// is staged or in the store is not, and its name stays in the staging
    /// that goes with the layer.
    ///
    /// The staging of a layer is shared with lazy pulls, whose commit takes
    /// files from it, and what a session finds gone is the store's object,
    /// which a pull that counts on no file of the store cannot name: such a
    /// pull makes its own copy of a file known by its fs-verity digest
    /// here, from the descriptor, so that no later step looks at a name a
    /// commit can take.  Fails with [`io::ErrorKind::InvalidData`] when the
    /// content copied is not what `digest` says.
    pub fn adopt_staged(
        &self,
        layer: &Arc<LayerStaging>,
        file: &File,
        digest: &str,
        verity_keyed: Option<&str>,
    ) -> io::Result<bool> {
        let rel = crate::stager::staged_rel(digest)
            .and_then(|r| r.strip_prefix("files/").map(str::to_string))
            .ok_or_else(|| io::Error::other(format!("{digest} is not the key of a file")))?;
        if let Some(name) = verity_keyed.filter(|_| !self.held.counts()) {
            if self.staged.locked().contains_key(digest) {
                return Ok(false);
            }
            self.stage_from(file, digest)?;
            self.known_by_verity(digest, name);
            return Ok(true);
        }
        let size = file.metadata()?.len();
        let path = layer.files().join(rel);
        self.stage_in(layer, &path, digest, size, Some(verity_keyed))
    }

    /// Record the file at `path` of the staging of `layer` as staged as
    /// `digest`; `known`: how it is known (the name of a file known by its
    /// fs-verity digest, or the hash of its content), when it is to be
    /// recorded.
    fn stage_in(
        &self,
        layer: &Arc<LayerStaging>,
        path: &Path,
        digest: &str,
        size: u64,
        known: Option<Option<&str>>,
    ) -> io::Result<bool> {
        // (what the store has is asked before the lock of the staged files
        // is taken: a look at the disk that the threads would wait for in
        // turn; it only becomes true)
        if self.staged.locked().contains_key(digest) || self.stored(digest, size)? {
            return Ok(false);
        }
        let mut staged = self.staged.locked();
        if staged.contains_key(digest) {
            return Ok(false);
        }
        match known {
            Some(Some(name)) => self.known_by_verity(digest, name),
            Some(None) => {
                self.by_content.locked().insert(digest.to_string(), None);
            }
            None => {}
        }
        staged.insert(
            digest.to_string(),
            Staged {
                size,
                path: path.to_path_buf(),
                home: Some(layer.clone()),
                own: false,
            },
        );
        Ok(true)
    }

    /// Stage content that is in memory.
    pub fn put_as(&self, digest: &str, data: &[u8]) -> io::Result<bool> {
        if self.holds(digest, data.len() as u64)? {
            return Ok(false);
        }
        let (mut file, temp) = self.create_temp()?;
        if let Err(e) = io::Write::write_all(&mut file, data) {
            let _ = fs::remove_file(&temp);
            return Err(e);
        }
        drop(file);
        self.adopt_as(&temp, digest, data.len() as u64)
    }

    /// Link the staged content into the `put/` directory of the session,
    /// through the commit of a layer ([`super::commit::commit_layer`]): one
    /// `syncfs` of the staging file system, then the links.  The store links
    /// them by name into its own, and makes the names durable itself.  Each
    /// file is named by its fs-verity digest (blocks of 4096 bytes): with
    /// `verity` fs-verity is enabled on it before it is named and the kernel
    /// measures it (`checked`), else (or on a file system of smaller
    /// blocks) the file the engine wrote is named by the digest it was
    /// written with (read once when it has none), and one a fetcher wrote
    /// is copied and the digest computed as it is copied.  A file known by its fs-verity
    /// digest must have it, one a job gave known by the hash of its content
    /// must have that content (or the measure a replay proved); the others
    /// the engine wrote.  An object that is there already is kept.  Returns
    /// the object of each staged key: the caller checks that a key that is
    /// an fs-verity digest is its object's.  The algorithm of a file is the
    /// one of its key.  A file that is not what it is known by fails the
    /// commit.
    pub fn commit(&self, verity: Option<&FsVerityManager>) -> io::Result<Vec<Committed>> {
        let verification = self.verify(verity)?;
        self.commit_verified(verification)
    }

    /// The staging phase of a commit: every staged file is verified (once,
    /// by the kernel's measure or by one read; see
    /// [`super::commit::verify_layers`]).  Nothing is named, and no lock of
    /// the store is needed: [`Session::commit_verified`] only links, renames
    /// and syncs.
    pub fn verify(&self, verity: Option<&FsVerityManager>) -> io::Result<Verification> {
        use super::commit::{verify_layers, Check, Staging, Want};
        let staged: Vec<(String, Staged)> = self
            .staged
            .locked()
            .iter()
            .map(|(d, s)| {
                (
                    d.clone(),
                    Staged {
                        size: s.size,
                        path: s.path.clone(),
                        home: s.home.clone(),
                        own: s.own,
                    },
                )
            })
            .collect();
        if staged.is_empty() {
            return Ok(Verification(None));
        }
        let by_verity = self.by_verity.locked().clone();
        let by_content = self.by_content.locked().clone();
        // One staging for the session's own directory and one for each layer
        // staging its files wait in: one commit, one barrier before the
        // links and one after, whatever the number of layers.
        let mut homes: Vec<(PathBuf, Option<Arc<LayerStaging>>)> = vec![(self.dir.clone(), None)];
        let mut by_home: Vec<Vec<Want>> = vec![Vec::new()];
        for (key, s) in &staged {
            let alg = super::key_algorithm(key).ok_or_else(|| {
                io::Error::other(format!("{key} is not the key of a file (an OCI digest)"))
            })?;
            let at = match &s.home {
                None => 0,
                Some(home) => match homes
                    .iter()
                    .position(|(_, h)| h.as_ref().is_some_and(|h| Arc::ptr_eq(h, home)))
                {
                    Some(at) => at,
                    None => {
                        homes.push((home.files(), Some(home.clone())));
                        by_home.push(Vec::new());
                        homes.len() - 1
                    }
                },
            };
            let rel = s
                .path
                .strip_prefix(&homes[at].0)
                .map_err(|_| io::Error::other(format!("{key} is not staged in the session")))?
                .to_string_lossy()
                .into_owned();
            let check = if by_verity.contains_key(key) {
                Check::Verity(key.clone())
            } else if let Some(read) = by_content.get(key) {
                Check::Content(read.clone())
            } else {
                Check::Engine
            };
            by_home[at].push(Want {
                key: key.clone(),
                alg,
                rel,
                size: Some(s.size),
                check,
                own: s.own,
            });
        }
        let staging: Vec<Staging<'_>> = homes
            .iter()
            .zip(&by_home)
            .map(|((dir, _), wants)| Staging {
                dir,
                wants: wants.clone(),
                image: None,
            })
            .collect();
        let verified = verify_layers(&staging, (&self.put, &*self.held), verity)?;
        Ok(Verification(Some(Verified {
            homes,
            by_home,
            by_verity,
            verified,
            required: verity.is_some_and(|m| m.config().required),
        })))
    }

    /// The part of a commit of what [`Session::verify`] verified that names
    /// the files: the barrier of the staging and the links, which hash and
    /// copy nothing.
    pub fn commit_verified(&self, verification: Verification) -> io::Result<Vec<Committed>> {
        use super::commit::{link_verified, Staging};
        let Some(Verified {
            homes,
            by_home,
            by_verity,
            verified,
            required,
        }) = verification.0
        else {
            return Ok(Vec::new());
        };
        let staging: Vec<Staging<'_>> = homes
            .iter()
            .zip(&by_home)
            .map(|((dir, _), wants)| Staging {
                dir,
                wants: wants.clone(),
                image: None,
            })
            .collect();
        let (done, _) = link_verified(&staging, verified, &self.put)?;
        let mut committed: Vec<Committed> = Vec::new();
        for (at, (linked, wants)) in done.iter().zip(&by_home).enumerate() {
            for (i, why) in &linked.refused {
                let want = &wants[*i];
                // (a file the commit of a lazy layer took from the staging of
                // a layer since it was verified: the store's object, which
                // the session counts on as when the store had it first)
                let taken = match (why, &homes[at].1, want.size) {
                    (super::commit::Refusal::Missing, Some(_), Some(size)) => {
                        super::commit::stored_as(want, size, (&self.put, &*self.held), required)?
                    }
                    _ => None,
                };
                let Some(object) = taken else {
                    return Err(not_committed(
                        homes[at].1.as_ref(),
                        &by_verity,
                        (&want.key, &want.rel),
                        why,
                    ));
                };
                committed.push(Committed {
                    digest: want.key.clone(),
                    object,
                });
            }
            committed.extend(linked.objects.iter().map(|(i, object)| Committed {
                digest: wants[*i].key.clone(),
                object: object.clone(),
            }));
        }
        self.staged.locked().clear();
        Ok(committed)
    }
}

/// The error of a file of the staging `home` that is not committed as `key`.
fn not_committed(
    home: Option<&Arc<LayerStaging>>,
    by_verity: &HashMap<String, String>,
    (key, rel): (&str, &str),
    why: &super::commit::Refusal,
) -> io::Error {
    let why = match why {
        super::commit::Refusal::Missing => "it is gone",
        super::commit::Refusal::Wrong(why) => why,
    };
    let name = by_verity.get(key).map_or(rel, String::as_str);
    // (a file a fetcher staged: the fetcher is named)
    let by = home
        .and_then(|home| home.staged_by(key))
        .map(|f| format!("the fetcher {f} staged it, and "))
        .unwrap_or_default();
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("`{name}` is not committed as {key}: {by}{why}"),
    )
}

impl Verification {
    /// Leave out of the commit the staged files named by the fs-verity
    /// digests `held`: a file that an image holds is written into the image
    /// and has no object in the store.  They were verified like the others.
    pub fn leave(&mut self, held: &std::collections::HashSet<String>) {
        let Some(v) = &mut self.0 else {
            return;
        };
        let stagings: Vec<super::commit::Staging<'_>> = v
            .homes
            .iter()
            .zip(&v.by_home)
            .map(|((dir, _), wants)| super::commit::Staging {
                dir,
                wants: wants.clone(),
                image: None,
            })
            .collect();
        let keep: Vec<Vec<bool>> = v
            .verified
            .ready(&stagings)
            .iter()
            .map(|ready| {
                ready
                    .iter()
                    .map(|r| !matches!(r, Ok((object, _)) if held.contains(&object.verity)))
                    .collect()
            })
            .collect();
        drop(stagings);
        for (wants, keep) in v.by_home.iter_mut().zip(&keep) {
            let mut keep = keep.iter();
            wants.retain(|_| *keep.next().unwrap_or(&true));
        }
        v.verified.retain(&keep);
    }

    /// What the commit of the verified files will name each key by, before
    /// anything is named ([`Session::commit_verified`] gives the same), and
    /// where the bytes of each of those objects are until then, by its
    /// fs-verity digest (an object the store has is not there).  A file that
    /// is not to be committed is the error the commit would fail with.
    pub fn objects(&self) -> io::Result<(Vec<Committed>, HashMap<String, PathBuf>)> {
        let Some(v) = &self.0 else {
            return Ok(Default::default());
        };
        let stagings: Vec<super::commit::Staging<'_>> = v
            .homes
            .iter()
            .zip(&v.by_home)
            .map(|((dir, _), wants)| super::commit::Staging {
                dir,
                wants: wants.clone(),
                image: None,
            })
            .collect();
        let (mut committed, mut at) = (Vec::new(), HashMap::new());
        for (home, (wants, ready)) in v
            .homes
            .iter()
            .zip(v.by_home.iter().zip(v.verified.ready(&stagings)))
        {
            for (want, ready) in wants.iter().zip(ready) {
                let (object, path) = ready.map_err(|why| {
                    not_committed(home.1.as_ref(), &v.by_verity, (&want.key, &want.rel), &why)
                })?;
                if let Some(path) = path {
                    at.insert(object.verity.clone(), path);
                }
                committed.push(Committed {
                    digest: want.key.clone(),
                    object,
                });
            }
        }
        Ok((committed, at))
    }
}

/// What [`Session::verify`] made of the staged files: the files, verified,
/// waiting for the locked part of the commit.
pub struct Verification(Option<Verified>);

struct Verified {
    homes: Vec<(PathBuf, Option<Arc<LayerStaging>>)>,
    by_home: Vec<Vec<super::commit::Want>>,
    by_verity: HashMap<String, String>,
    verified: super::commit::Verified,
    /// The store requires fs-verity
    required: bool,
}

/// A file a commit linked into `put/`: the key it was staged by, and its
/// object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    pub digest: String,
    pub object: Object,
}

/// Start writing a complete file to the disk now: the sync of the commit
/// then has little of the pull left to wait for.  It can wait for the disk:
/// for files written in parallel, not in the way of a stream.
pub fn start_writeback(f: &File) {
    velarx_sys::fd::start_writeback(std::os::fd::AsFd::as_fd(f));
}

impl Drop for Session {
    fn drop(&mut self) {
        // (a hold keeps its pins until the last user lets go, and goes
        // with it)
        let removed = match &self.hold {
            Some(hold) => hold.clear(),
            None => velarx_base::tree::remove_dir_all(&self.dir),
        };
        if let Err(e) = removed {
            if e.kind() != io::ErrorKind::NotFound {
                warn!("Cannot remove the pull session {:?}: {}", self.dir, e);
            }
        }
    }
}

#[cfg(test)]
impl Session {
    /// Whether the content is staged or the store has it (what only a
    /// read-only store has is staged from there).
    pub(crate) fn have(&self, digest: &str) -> bool {
        self.staged.locked().contains_key(digest)
            || self.parent.get().is_some_and(|p| p.has_staged(digest))
            || self
                .held
                .open(digest)
                .is_some_and(|c| self.held.holds(digest, c.len).unwrap())
            || self.stage_held(digest)
    }

    /// Where the session staged the content.
    pub(crate) fn staged_path_of(&self, digest: &str) -> Option<PathBuf> {
        self.staged_path(digest)
    }

    /// The bytes of the content, staged or the store's.
    pub(crate) fn content(&self, digest: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        io::Read::read_to_end(&mut self.open_content(digest).unwrap(), &mut bytes).unwrap();
        bytes
    }

    /// Stage content that is in memory.
    pub fn put(&self, digest: &str, data: &[u8]) -> io::Result<bool> {
        self.put_as(digest, data)
    }

    /// Number of files and bytes staged.
    pub fn staged_totals(&self) -> (usize, u64) {
        let staged = self.staged.locked();
        (staged.len(), staged.values().map(|s| s.size).sum())
    }

    /// Stage a temporary file, or drop it if the content is already
    /// available.  Returns whether the file was kept.
    ///
    /// The file keeps a name of the session, which is no digest: a key is
    /// recorded at once, under the lock of the session, and a content that
    /// another thread recorded first has the same bytes, so this file goes.
    pub fn adopt(&self, temp: &Path, digest: &str, size: u64) -> io::Result<bool> {
        self.adopt_as(temp, digest, size)
    }
}

/// Link `file`, which has no name, at `to`.
pub(crate) fn link_unnamed(file: &File, to: &Path) -> io::Result<()> {
    use rustix::fs::{linkat, AtFlags, CWD};
    // (an unprivileged process may link a file with no name by its
    // descriptor on newer kernels only: the other way works on all)
    match linkat(file, "", CWD, to, AtFlags::EMPTY_PATH) {
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::PERM | rustix::io::Errno::INVAL) => {
            linkat(
                CWD,
                velarx_sys::fd::proc_str(&file),
                CWD,
                to,
                AtFlags::SYMLINK_FOLLOW,
            )
        }
        r => r,
    }?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn session() -> (tempfile::TempDir, Arc<Session>) {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(FileStore::new(tmp.path().join("files")).unwrap());
        let s = Session::create(&tmp.path().join("staging"), store).unwrap();
        (tmp, s)
    }

    /// A file of the store a pull counts on is pinned in its hold first (no
    /// collection takes it while the pull lives), a scratch session's in the
    /// hold of its parent; one that a collection that holds the store now
    /// may take is not counted on: the pull stages its own, while what it
    /// counted on before stays so.  What the store does not have is not
    /// pinned.
    #[test]
    fn a_file_of_the_store_counted_on_is_pinned() {
        let (tmp, s) = session();
        let alg = velarx_types::digest::Algorithm::Sha256;
        let store = FileStore::new(tmp.path().join("files")).unwrap();
        let staging = tmp.path().join("staging");
        let pinned = || holds::pinned(&staging).unwrap().files;
        let (one, two) = (
            store.put(alg, b"one").unwrap(),
            store.put(alg, b"two").unwrap(),
        );
        assert!(s.holds(&one, 3).unwrap());
        assert_eq!(pinned(), [one.clone()].into());
        assert_eq!(
            s.scratch().unwrap().held(std::slice::from_ref(&two)),
            [true]
        );
        assert!(pinned().contains(&two));

        let other = store.put(alg, b"other").unwrap();
        let lock = velarx_storage::StorageLock::path_of_staging(&staging);
        let collecting = velarx_storage::StorageLock::try_exclusive(&lock)
            .unwrap()
            .unwrap();
        assert!(
            !s.holds(&other, 5).unwrap(),
            "counted on under a collection"
        );
        // (what was counted on before stays so: the collection keeps it)
        assert!(s.holds(&one, 3).unwrap(), "no longer counted on");
        assert_eq!(
            s.scratch().unwrap().held(std::slice::from_ref(&two)),
            [true]
        );
        assert!(s.put_as(&other, b"other").unwrap(), "not staged");
        assert!(pinned().contains(&other));
        drop(collecting);

        let absent = velarx_storage::fsverity_digest_of(alg, b"absent");
        assert!(!s.holds(&absent, 6).unwrap());
        assert!(!pinned().contains(&absent));
    }

    /// Threads that stage the same content at once: one keeps its file,
    /// the content is staged for all.
    #[test]
    fn the_same_content_staged_at_once() {
        let (_tmp, s) = session();
        let data = "same content";
        let d = velarx_storage::fsverity_digest_of(
            velarx_types::digest::Algorithm::Sha256,
            data.as_bytes(),
        );
        let kept: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let (mut f, temp) = s.create_temp().unwrap();
                        f.write_all(data.as_bytes()).unwrap();
                        drop(f);
                        s.adopt_as(&temp, &d, data.len() as u64).unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| usize::from(h.join().unwrap()))
                .sum()
        });
        assert_eq!(kept, 1);
        assert!(s.has_staged(&d));
        assert_eq!(s.content(&d), data.as_bytes());
        let left = s.temp_files().len();
        assert_eq!(left, 1);
    }

    /// A file only a read-only store has is copied into the session to be
    /// used, and moves to another session with its scratch.
    #[test]
    fn a_file_of_a_read_only_store_is_copied_into_the_session() {
        let tmp = tempfile::tempdir().unwrap();
        let ro = FileStore::new(tmp.path().join("ro")).unwrap();
        let store = Arc::new(
            FileStore::new(tmp.path().join("files"))
                .unwrap()
                .with_additional(vec![tmp.path().join("ro")]),
        );
        let s = Session::create(&tmp.path().join("staging"), store.clone()).unwrap();
        let d = ro
            .put(velarx_types::digest::Algorithm::Sha256, b"read-only")
            .unwrap();
        assert!(s.have(&d));
        // (a copy is a file of the session: what reads it hashes it)
        assert!(s.has_staged(&d));
        let own = store
            .put(velarx_types::digest::Algorithm::Sha256, b"of the store")
            .unwrap();
        assert!(s.have(&own) && !s.has_staged(&own));
        let scratch = s.scratch().unwrap();
        let other = ro
            .put(velarx_types::digest::Algorithm::Sha256, b"read-only other")
            .unwrap();
        assert!(scratch.have(&other));
        let keep: std::collections::HashSet<&str> = [other.as_str()].into();
        scratch.transfer_into(&s, &keep).unwrap();
        assert!(s.has_staged(&other));
    }

    /// A scratch session finds what its parent staged; what it stages
    /// itself is its own until it is moved.
    #[test]
    fn a_scratch_session_sees_its_parent() {
        let (_tmp, parent) = session();
        let d = velarx_storage::fsverity_digest_of(
            velarx_types::digest::Algorithm::Sha256,
            b"of the parent",
        );
        parent.put(&d, b"of the parent").unwrap();
        let scratch = parent.scratch().unwrap();
        assert!(scratch.have(&d));
        assert!(parent.has_staged(&d) && !scratch.has_staged(&d));
        assert_eq!(scratch.content(&d), b"of the parent");
        let mine = velarx_storage::fsverity_digest_of(
            velarx_types::digest::Algorithm::Sha256,
            b"of the scratch",
        );
        scratch.put(&mine, b"of the scratch").unwrap();
        assert!(!parent.have(&mine));
        let keep: std::collections::HashSet<&str> = [mine.as_str()].into();
        assert_eq!(
            scratch.transfer_into(&parent, &keep).unwrap(),
            vec![mine.clone()]
        );
        assert!(parent.have(&mine));
    }

    /// What only a read-only store has is staged from there, checked
    /// against its digest; the store's own file is not touched.
    #[test]
    fn files_of_read_only_stores_are_copied_checked() {
        let tmp = tempfile::tempdir().unwrap();
        let ro = FileStore::new(tmp.path().join("ro")).unwrap();
        let good = ro
            .put(velarx_types::digest::Algorithm::Sha256, b"good content")
            .unwrap();
        let bad = velarx_storage::fsverity_digest_of(
            velarx_types::digest::Algorithm::Sha256,
            b"what it should be",
        );
        // a file of the other store whose content is not its digest's
        let bad_path = ro.local_path(&bad).unwrap();
        fs::create_dir_all(bad_path.parent().unwrap()).unwrap();
        fs::write(&bad_path, b"something else").unwrap();
        let store = Arc::new(
            FileStore::new(tmp.path().join("files"))
                .unwrap()
                .with_additional(vec![tmp.path().join("ro")]),
        );
        let s = Session::create(&tmp.path().join("staging"), store.clone()).unwrap();
        assert!(s.have(&good));
        assert_eq!(s.staged_totals(), (1, 12));
        assert!(!s.have(&bad));
        assert_eq!(s.staged_totals(), (1, 12));
        s.commit(None).unwrap();
        assert!(s.puts().contains_local(&good));
        assert!(!store.contains_local(&good));
        assert_eq!(
            fs::read(ro.get_path(&good).unwrap()).unwrap(),
            b"good content"
        );
    }

    /// On a file system with fs-verity (VELARX_VERITY_DIR): the commit
    /// enables fs-verity on the file it links into `put/` and the kernel
    /// measures it.
    #[test]
    fn verity_is_measured_at_commit() {
        let Some(dir) = std::env::var_os("VELARX_VERITY_DIR") else {
            eprintln!("VELARX_VERITY_DIR not set: skipped");
            return;
        };
        let tmp = tempfile::tempdir_in(dir).unwrap();
        let store = Arc::new(
            FileStore::new(tmp.path().join("files"))
                .unwrap()
                .with_verity(velarx_storage::VerityMode::On),
        );
        let verity = velarx_storage::VerityMode::On.manager().unwrap();
        let d =
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"hello");
        let s = Session::create(&tmp.path().join("staging"), store).unwrap();
        s.put(&d, b"hello").unwrap();
        let c = s.commit(Some(&verity)).unwrap();
        let object = &c[0].object;
        assert!(object.checked && object.verity.starts_with("fsverity-sha256-12:"));
        let file = File::open(s.puts().object_path(object)).unwrap();
        let measured = velarx_storage::measure_file(&file).unwrap().object();
        assert_eq!(measured.map(|o| o.to_string()), Some(object.verity.clone()));
    }

    /// On a file system with fs-verity (VELARX_VERITY_DIR): a file that the
    /// store got under the name of a staged one known by its fs-verity
    /// digest before its commit, and that the kernel measures as another
    /// object (same size, other bytes, fs-verity of its own), is an error of
    /// the store at the commit, never the object a record names.
    #[test]
    fn a_stored_file_measured_as_another_object_is_an_error() {
        let Some(dir) = std::env::var_os("VELARX_VERITY_DIR") else {
            eprintln!("VELARX_VERITY_DIR not set: skipped");
            return;
        };
        let tmp = tempfile::tempdir_in(dir).unwrap();
        let store = Arc::new(FileStore::new(tmp.path().join("files")).unwrap());
        let verity = velarx_storage::VerityMode::On.manager().unwrap();
        let alg = velarx_types::digest::Algorithm::Sha256;
        let d = velarx_storage::fsverity_digest_of(alg, b"hello");
        let s = Session::create(&tmp.path().join("staging"), store.clone()).unwrap();
        s.put(&d, b"hello").unwrap();
        s.known_by_verity(&d, "f");
        let path = store.local_path(&d).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"evil!").unwrap();
        verity.enable(&path).unwrap();
        let e = s.commit(Some(&verity)).unwrap_err().to_string();
        assert!(
            e.contains(&format!("the object {d} of the store is measured")),
            "{e}"
        );
    }

    /// On a file system with fs-verity (VELARX_VERITY_DIR): with
    /// `fsverity_require` the commit refuses a file whose fs-verity is made
    /// with blocks smaller than 4096 bytes (as a file system with smaller
    /// blocks makes it), naming the size: its digest is not the one that
    /// names it.  Without the requirement it is committed.
    #[test]
    fn required_verity_refuses_the_digests_of_small_blocks_at_commit() {
        use velarx_storage::{FsVerityConfig, FsVerityManager};
        let Some(dir) = std::env::var_os("VELARX_VERITY_DIR") else {
            eprintln!("VELARX_VERITY_DIR not set: skipped");
            return;
        };
        let small = |required| {
            FsVerityManager::with_config(FsVerityConfig {
                block_size: 1024,
                required,
                ..FsVerityConfig::default()
            })
        };
        let d =
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"hello");
        for required in [true, false] {
            let tmp = tempfile::tempdir_in(&dir).unwrap();
            let store = Arc::new(FileStore::new(tmp.path().join("files")).unwrap());
            let s = Session::create(&tmp.path().join("staging"), store.clone()).unwrap();
            s.put(&d, b"hello").unwrap();
            match s.commit(Some(&small(required))) {
                Ok(_) => assert!(!required, "committed with fsverity_require"),
                Err(e) => {
                    assert!(required, "{e}");
                    let e = e.to_string();
                    assert!(
                        e.contains("fsverity_require") && e.contains("1024 bytes"),
                        "{e}"
                    );
                    assert!(!store.contains_local(&d));
                }
            }
        }
    }

    /// A file system without fs-verity is an error when it is required.
    #[test]
    fn required_verity_is_not_skipped_where_there_is_none() {
        let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
        let d = velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"x");
        for (mode, ok) in [
            (velarx_storage::VerityMode::On, true),
            (velarx_storage::VerityMode::Require, false),
        ] {
            let store = Arc::new(FileStore::new(tmp.path().join(format!("{mode:?}"))).unwrap());
            let s = Session::create(&tmp.path().join("staging"), store).unwrap();
            s.put(&d, b"x").unwrap();
            assert_eq!(s.commit(mode.manager().as_ref()).is_ok(), ok, "{mode:?}");
        }
    }

    /// A file a job gave, known by its sha256, that was written after it
    /// was checked (the job kept a descriptor) is not committed; one that
    /// was not is.
    #[test]
    fn a_file_a_job_changed_after_it_was_checked_is_not_committed() {
        use std::io::Write;
        use std::os::unix::fs::FileExt;
        for change in [false, true] {
            let (_tmp, s) = session();
            let key = crate::sha256_text(b"abc");
            let mut kept = File::from(
                rustix::fs::open(
                    s.dir(),
                    rustix::fs::OFlags::TMPFILE | rustix::fs::OFlags::RDWR,
                    rustix::fs::Mode::from_raw_mode(0o644),
                )
                .unwrap(),
            );
            kept.write_all(b"abc").unwrap();
            let given = File::open(velarx_sys::fd::proc_str(&kept)).unwrap();
            assert!(s.adopt_file(&given, &key, None).unwrap());
            if change {
                kept.write_all_at(b"xyz", 0).unwrap();
            }
            let committed = s.commit(None);
            if change {
                let err = committed.unwrap_err();
                assert!(err.to_string().contains("is not committed"), "{err}");
                assert!(s
                    .puts()
                    .get_path(&velarx_storage::fsverity_digest_of(
                        velarx_types::digest::Algorithm::Sha256,
                        b"xyz"
                    ))
                    .is_none());
            } else {
                committed.unwrap();
                assert!(s.puts().contains(&velarx_storage::fsverity_digest_of(
                    velarx_types::digest::Algorithm::Sha256,
                    b"abc"
                )));
            }
        }
    }

    /// A file known by an fs-verity digest its content does not have makes
    /// the commit fail before anything moves.
    #[test]
    fn a_file_without_the_digest_it_is_known_by_is_not_committed() {
        let (_tmp, s) = session();
        let good =
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"good");
        let lie = velarx_storage::fsverity_digest_of(
            velarx_types::digest::Algorithm::Sha256,
            b"what it should be",
        );
        s.put(&good, b"good").unwrap();
        s.put(&lie, b"something else").unwrap();
        s.known_by_verity(&lie, "a/file");
        let err = s.commit(None).unwrap_err();
        assert!(
            err.to_string().contains(&lie) && err.to_string().contains("a/file"),
            "{err}"
        );
        // (what was verified may be in the store, named by nothing: the
        // lie is not)
        assert!(!s.puts().contains(&lie));
        assert!(!s.puts().contains(&velarx_storage::fsverity_digest_of(
            velarx_types::digest::Algorithm::Sha256,
            b"something else"
        )));
    }

    /// A file moved in from a scratch session is checked against what the
    /// scratch knew it by: one whose content has another fs-verity digest
    /// is not committed.
    #[test]
    fn a_file_moved_from_a_scratch_keeps_its_check() {
        let (_tmp, s) = session();
        let lie = velarx_storage::fsverity_digest_of(
            velarx_types::digest::Algorithm::Sha256,
            b"what it should be",
        );
        let scratch = s.scratch().unwrap();
        scratch.put(&lie, b"something else").unwrap();
        scratch.known_by_verity(&lie, "a/file");
        let keep: std::collections::HashSet<&str> = [lie.as_str()].into();
        assert_eq!(scratch.transfer_into(&s, &keep).unwrap(), [lie.as_str()]);
        let err = s.commit(None).unwrap_err();
        assert!(err.to_string().contains("a/file"), "{err}");
        assert!(!s.puts().contains(&lie));
    }

    /// A file waits in the session under a name that is no digest, whatever
    /// way it came (bytes in memory, a file with a name, a file with none, a
    /// session inside this one), whatever it is known by: the digest of a
    /// claim nothing checked yet is no name for a file, and none is given
    /// before the commit has checked it.
    #[test]
    fn a_staged_file_is_not_named_by_its_digest() {
        use crate::pull::testnames::digest_names;
        let (_tmp, s) = session();
        let alg = velarx_types::digest::Algorithm::Sha256;
        let by_verity = |data: &[u8]| velarx_storage::fsverity_digest_of(alg, data);
        let by_hash = |data: &[u8]| crate::sha256_text(data);
        // bytes in memory, known by a claim of fs-verity digest or a hash
        assert!(s.put(&by_verity(b"in memory"), b"in memory").unwrap());
        assert!(s.put(&by_hash(b"hashed"), b"hashed").unwrap());
        // a lie: the claim is not the digest of its bytes
        let lie = by_verity(b"what it claims to be");
        assert!(s.put(&lie, b"something else").unwrap());
        s.known_by_verity(&lie, "a/file");
        // a file with a name
        let (mut f, temp) = s.create_temp().unwrap();
        f.write_all(b"with a name").unwrap();
        drop(f);
        assert!(s.adopt_as(&temp, &by_verity(b"with a name"), 11).unwrap());
        // a file with no name
        let mut kept = File::from(
            rustix::fs::open(
                s.dir(),
                rustix::fs::OFlags::TMPFILE | rustix::fs::OFlags::RDWR,
                rustix::fs::Mode::from_raw_mode(0o644),
            )
            .unwrap(),
        );
        kept.write_all(b"no name").unwrap();
        let given = File::open(velarx_sys::fd::proc_str(&kept)).unwrap();
        assert!(s
            .adopt_file(&given, &by_verity(b"no name"), Some("b/file"))
            .unwrap());
        // a session inside, whose file moves out
        let scratch = s.scratch().unwrap();
        let inner = by_verity(b"of the scratch");
        scratch.put(&inner, b"of the scratch").unwrap();
        assert_eq!(digest_names(scratch.dir()), Vec::<PathBuf>::new());
        let keep: std::collections::HashSet<&str> = [inner.as_str()].into();
        scratch.transfer_into(&s, &keep).unwrap();
        drop(scratch);

        assert_eq!(s.staged_totals().0, 6);
        assert_eq!(digest_names(s.dir()), Vec::<PathBuf>::new());
        for d in [&inner, &lie, &by_verity(b"in memory"), &by_hash(b"hashed")] {
            assert!(s.has_staged(d), "{d}");
        }
        // what is staged is read at the place it waits in
        assert_eq!(s.content(&inner), b"of the scratch");
        // the commit refuses the lie (what it verified may be in the store,
        // named by no row)
        let err = s.commit(None).unwrap_err();
        assert!(err.to_string().contains("a/file"), "{err}");
        assert!(!s.puts().contains(&lie));
    }

    /// A digest names a file in `put/` only once the file has it: the
    /// commit enables fs-verity under the name it waits with, then links
    /// it; whoever finds the name finds the file sealed (VELARX_VERITY_DIR).
    #[test]
    fn a_file_has_its_name_in_put_only_with_fs_verity() {
        use crate::pull::testnames::Names;
        let Some(dir) = std::env::var_os("VELARX_VERITY_DIR") else {
            eprintln!("VELARX_VERITY_DIR not set: skipped");
            return;
        };
        let tmp = tempfile::tempdir_in(dir).unwrap();
        let store = Arc::new(FileStore::new(tmp.path().join("files")).unwrap());
        let verity = velarx_storage::VerityMode::On.manager().unwrap();
        let s = Session::create(&tmp.path().join("staging"), store).unwrap();
        let alg = velarx_types::digest::Algorithm::Sha256;
        let data: Vec<Vec<u8>> = (0..8).map(|i| vec![i as u8; 5000 + i]).collect();
        for d in &data {
            s.put(&velarx_storage::fsverity_digest_of(alg, d), d)
                .unwrap();
        }
        // (the directories of the objects are there before: the watch is on
        // them, and tells each name as the commit gives it)
        let dirs: Vec<PathBuf> = data
            .iter()
            .map(|d| {
                let path = s
                    .puts()
                    .local_path(&velarx_storage::fsverity_digest_of(alg, d))
                    .unwrap();
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                path.parent().unwrap().to_path_buf()
            })
            .collect();
        let dirs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
        let names = Names::inspecting(
            &dirs,
            Box::new(|path| {
                let sealed = File::open(path)
                    .ok()
                    .and_then(|f| velarx_storage::measure_file(&f).ok())
                    .and_then(|m| m.object())
                    .is_some();
                (!sealed).then(|| format!("{} has its name and no fs-verity", path.display()))
            }),
        );
        let committed = s.commit(Some(&verity)).unwrap();
        assert_eq!(committed.len(), data.len());
        let (seen, complaints) = names.finish();
        assert_eq!(seen.len(), data.len(), "{seen:?}");
        assert!(complaints.is_empty(), "{complaints:?}");
        assert!(committed.iter().all(|c| c.object.checked));
    }

    /// A file the engine wrote and measured as it wrote it (a layer that was
    /// built, a stream that was ingested) is linked by its inode at the
    /// commit, whatever the store: no copy, and not a byte read to hash it
    /// again.
    #[test]
    fn a_file_measured_as_it_was_written_is_linked_and_not_read_again() {
        use std::os::unix::fs::MetadataExt;
        let (_tmp, s) = session();
        let alg = velarx_types::digest::Algorithm::Sha256;
        let data = vec![5u8; 300_000];
        let verity = velarx_storage::fsverity_digest_of(alg, &data);
        let (mut f, temp) = s.create_temp().unwrap();
        f.write_all(&data).unwrap();
        drop(f);
        let ino = fs::metadata(&temp).unwrap().ino();
        let key = crate::sha256_text(&data);
        s.adopt_measured(&temp, &key, &verity, data.len() as u64)
            .unwrap();
        let committed = s.commit(None).unwrap();
        assert_eq!(committed[0].object.verity, verity);
        let object = s.puts().object_path(&committed[0].object);
        assert_eq!(fs::metadata(object).unwrap().ino(), ino);
        assert_eq!(s.puts().hashed(), 0);
    }

    /// A file measured in both ways is known by its fs-verity digest, and
    /// nothing is staged for it, when the store or the session has it; else
    /// it is staged by its hash.  The temporary file of a hit goes.
    #[test]
    fn a_file_the_store_has_is_not_staged_again() {
        let (_tmp, s) = session();
        let alg = velarx_types::digest::Algorithm::Sha256;
        let by_verity = |data: &[u8]| velarx_storage::fsverity_digest_of(alg, data);
        let temp_with = |data: &[u8]| {
            let (mut f, temp) = s.create_temp().unwrap();
            f.write_all(data).unwrap();
            temp
        };
        let in_store = vec![1u8; 400_000];
        let store = FileStore::new(_tmp.path().join("files")).unwrap();
        let verity = store.put(alg, &in_store).unwrap();
        // a file of the store: a temporary file goes, bytes in memory are not
        // written
        let temp = temp_with(&in_store);
        let key = crate::sha256_text(&in_store);
        assert_eq!(
            s.adopt_measured(&temp, &key, &verity, 400_000).unwrap(),
            (verity.clone(), false)
        );
        assert!(!temp.exists());
        assert_eq!(
            s.put_measured(&key, &verity, &in_store).unwrap(),
            (verity.clone(), false)
        );
        assert_eq!(s.temp_files().len(), 0);
        assert_eq!(s.staged_totals(), (0, 0));

        // a file the session staged by its fs-verity digest (a layer of a
        // table of contents that names it so)
        let claimed = by_verity(b"staged by its digest");
        s.put(&claimed, b"staged by its digest").unwrap();
        let key = crate::sha256_text(b"staged by its digest");
        let temp = temp_with(b"staged by its digest");
        assert_eq!(
            s.adopt_measured(&temp, &key, &claimed, 20).unwrap(),
            (claimed.clone(), false)
        );
        assert!(!temp.exists());
        assert_eq!(s.staged_totals().0, 1);

        // a file nobody has: staged by its hash, once
        let new = b"nobody has it";
        let (key, verity) = (crate::sha256_text(new), by_verity(new));
        assert_eq!(
            s.put_measured(&key, &verity, new).unwrap(),
            (key.clone(), true)
        );
        assert_eq!(
            s.put_measured(&key, &verity, new).unwrap(),
            (key.clone(), false)
        );
        let temp = temp_with(new);
        assert_eq!(
            s.adopt_measured(&temp, &key, &verity, 13).unwrap(),
            (key.clone(), false)
        );
        assert!(!temp.exists());
        assert_eq!(s.staged_totals().0, 2);
        // (a scratch session sees what its parent staged by digest)
        let scratch = s.scratch().unwrap();
        assert_eq!(
            scratch
                .put_measured(&crate::sha256_text(b"staged by its digest"), &claimed, b"x")
                .unwrap(),
            (claimed, false)
        );
    }

    #[test]
    fn test_put_commit_and_dedup() {
        let (_tmp, s) = session();
        let d =
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"hello");
        assert!(!s.have(&d));
        assert!(s.put(&d, b"hello").unwrap());
        assert!(s.have(&d));
        assert!(!s.put(&d, b"hello").unwrap());
        assert!(!s.puts().contains(&d));
        assert_eq!(s.staged_totals(), (1, 5));
        let moved = s.commit(None).unwrap();
        assert_eq!(
            moved,
            vec![Committed {
                digest: d.clone(),
                object: Object::new(&d, false).unwrap()
            }]
        );
        assert_eq!(
            fs::read(s.puts().local_path(&d).unwrap()).unwrap(),
            b"hello"
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &fs::metadata(s.puts().local_path(&d).unwrap())
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o777, velarx_storage::OBJECT_MODE);
        assert_eq!(s.staged_totals(), (0, 0));
    }

    /// A file an image holds is verified like the others and staged until
    /// the image is written, but the commit does not name it in the store.
    #[test]
    fn a_held_file_is_verified_and_not_committed() {
        let (_tmp, s) = session();
        let alg = velarx_types::digest::Algorithm::Sha256;
        let held = velarx_storage::fsverity_digest_of(alg, b"small");
        let kept = velarx_storage::fsverity_digest_of(alg, b"big enough to stay");
        s.put(&held, b"small").unwrap();
        s.put(&kept, b"big enough to stay").unwrap();
        let mut verified = s.verify(None).unwrap();
        let (objects, at) = verified.objects().unwrap();
        assert_eq!(objects.len(), 2);
        assert!(at.contains_key(&held));
        verified.leave(&[held.clone()].into());
        let moved = s.commit_verified(verified).unwrap();
        assert_eq!(moved.iter().map(|c| &c.digest).collect::<Vec<_>>(), [&kept]);
        assert!(s.puts().contains(&kept));
        assert!(!s.puts().contains(&held));
    }

    #[test]
    fn test_concurrent_puts_of_the_same_content() {
        let (_tmp, s) = session();
        let data = vec![7u8; 64 * 1024];
        let d = velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, &data);
        let added: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| s.put(&d, &data).unwrap()))
                .collect();
            handles
                .into_iter()
                .map(|h| usize::from(h.join().unwrap()))
                .sum()
        });
        assert!(added >= 1);
        assert_eq!(s.content(&d), data);
    }

    #[test]
    fn test_adopt_temp_files() {
        let (_tmp, s) = session();
        let d = velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"abc");
        let (mut f, p) = s.create_temp().unwrap();
        f.write_all(b"abc").unwrap();
        assert!(s.adopt(&p, &d, 3).unwrap());
        let (mut f, p2) = s.create_temp().unwrap();
        f.write_all(b"abc").unwrap();
        assert!(!s.adopt(&p2, &d, 3).unwrap());
        assert!(!p2.exists());
        assert_eq!(s.content(&d), b"abc");
    }

    #[test]
    fn test_dropped_session_leaves_nothing() {
        let (tmp, s) = session();
        let d = velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"x");
        s.put(&d, b"x").unwrap();
        let dir = s.dir().to_path_buf();
        assert!(dir.exists());
        drop(s);
        assert!(!dir.exists());
        assert!(!tmp.path().join("files").join(&d[7..9]).exists());
    }

    #[test]
    fn the_temporary_files_are_spread_over_directories() {
        let (_tmp, s) = session();
        let made: Vec<_> = (0..SHARDS * 2)
            .map(|_| s.create_temp().unwrap().1)
            .collect();
        let dirs: std::collections::HashSet<_> = made.iter().map(|p| p.parent()).collect();
        assert_eq!(dirs.len() as u64, SHARDS);
        assert!(made.iter().all(|p| p.is_file()));
    }

    #[test]
    fn test_temp_files_are_exclusive() {
        let (_tmp, s) = session();
        let (_f, p) = s.create_temp().unwrap();
        std::os::unix::fs::symlink("/etc/passwd", s.dir().join("05/tmp-5")).unwrap();
        s.counter.store(5, Ordering::Relaxed);
        assert!(s.create_temp().is_err());
        assert!(p.exists());
    }

    /// The directory of a session is never there before it is held: a look
    /// at the staging directory (a check, a collection) while sessions are
    /// made never finds one nobody holds.
    #[test]
    fn a_session_is_held_from_the_moment_it_is_seen() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let store = Arc::new(FileStore::new(tmp.path().join("files")).unwrap());
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let looking = scope.spawn(|| {
                let mut seen = Vec::new();
                while !done.load(Ordering::Relaxed) {
                    seen.extend(holds::stale(&staging).unwrap());
                }
                seen
            });
            for _ in 0..1000 {
                drop(Session::create(&staging, store.clone()).unwrap());
            }
            done.store(true, Ordering::Relaxed);
            assert_eq!(looking.join().unwrap(), Vec::<PathBuf>::new());
        });
    }

    /// A session is a hold: live while it is, and its name is the hold's.
    #[test]
    fn a_session_is_a_live_hold() {
        let (tmp, s) = session();
        assert!(holds::is_hold_name(&s.name()));
        assert!(matches!(holds::probe(s.dir()).unwrap(), holds::Probe::Live));
        let dir = s.dir().to_path_buf();
        drop(s);
        assert!(!dir.exists());
        drop(tmp);
    }

    /// A commit has one barrier (the staging; the store's is its own) and none
    /// with `[storage] sync = "none"`.
    #[test]
    fn syncfs_setting_decides_the_barriers_of_a_commit() {
        for (sync, barriers) in [
            (velarx_base::sync::SyncMode::Syncfs, 1),
            (velarx_base::sync::SyncMode::None, 0),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let store = Arc::new(
                FileStore::new(tmp.path().join("files"))
                    .unwrap()
                    .with_sync(sync),
            );
            let s = Session::create(&tmp.path().join("staging"), store.clone()).unwrap();
            let d = velarx_storage::fsverity_digest_of(
                velarx_types::digest::Algorithm::Sha256,
                b"content",
            );
            s.put(&d, b"content").unwrap();
            let committed = s.commit(None).unwrap();
            assert_eq!(committed.len(), 1);
            assert!(s.puts().contains_local(&committed[0].object.verity));
            assert_eq!(s.puts().barriers(), barriers);
        }
    }

    /// The files of two layers' stagings and of the session itself are
    /// committed where they are staged, from one call: the two barriers of
    /// a commit, whatever the number of layers, and no link of a file into
    /// the session.
    #[test]
    fn the_files_of_the_stagings_of_layers_are_one_commit() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(
            FileStore::new(tmp.path().join("files"))
                .unwrap()
                .with_sync(velarx_base::sync::SyncMode::Syncfs),
        );
        let root = tmp.path().join("staging");
        let s = Session::create(&root, store.clone()).unwrap();
        let key_of = |data: &[u8]| {
            velarx_types::digest::Digest::of_reader(velarx_types::digest::Algorithm::Sha256, data)
                .unwrap()
                .to_string()
        };
        for (stem, data) in [("one", &b"first"[..]), ("two", &b"second"[..])] {
            let layer = LayerStaging::made_for_test(&root, stem);
            let key = key_of(data);
            let rel = crate::stager::staged_rel(&key).unwrap();
            let path = layer.path().join(&rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, data).unwrap();
            let file = File::open(&path).unwrap();
            assert!(s.adopt_staged(&layer, &file, &key, None).unwrap());
            // (the file is where the fetcher staged it: one name)
            assert_eq!(fs::metadata(&path).unwrap().nlink(), 1);
        }
        let own =
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"third");
        s.put(&own, b"third").unwrap();
        let committed = s.commit(None).unwrap();
        assert_eq!(committed.len(), 3);
        for c in &committed {
            assert!(s.puts().contains_local(&c.object.verity));
        }
        // (two stagings and the session: one barrier before the links, the
        // store's is its own to make)
        assert_eq!(s.puts().barriers(), 1);
        // (the staging of a layer goes with the commit: the last holder
        // lets go)
        let dirs: Vec<_> = ["one", "two"]
            .iter()
            .map(|stem| root.join("layers").join(stem))
            .collect();
        assert!(dirs.iter().all(|d| !d.exists()));
    }

    /// A pull on a store without fs-verity (composefs: the session): the
    /// engine reads each staged byte once to verify it (before the locks) and
    /// names the very inode the fetcher wrote, so that no byte is written a
    /// second time; the locked part reads, hashes and copies nothing.
    #[test]
    fn a_pull_without_verity_reads_each_staged_byte_once_and_writes_none() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(
            FileStore::new(tmp.path().join("files"))
                .unwrap()
                .with_sync(velarx_base::sync::SyncMode::Syncfs),
        );
        let root = tmp.path().join("staging");
        let s = Session::create(&root, store.clone()).unwrap();
        let layer = LayerStaging::made_for_test(&root, "one");
        let mut inodes = Vec::new();
        let mut total = 0u64;
        for data in [&b"first file"[..], b"the second", &[7u8; 100_000][..]] {
            let key = velarx_types::digest::Digest::of_reader(
                velarx_types::digest::Algorithm::Sha256,
                data,
            )
            .unwrap()
            .to_string();
            let path = layer.path().join(crate::stager::staged_rel(&key).unwrap());
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, data).unwrap();
            inodes.push(fs::metadata(&path).unwrap().ino());
            total += data.len() as u64;
            let file = File::open(&path).unwrap();
            assert!(s.adopt_staged(&layer, &file, &key, None).unwrap());
        }
        assert_eq!(
            s.puts().hashed(),
            0,
            "nothing is read before the verification"
        );
        let verified = s.verify(None).unwrap();
        assert_eq!(
            s.puts().hashed(),
            total,
            "each byte is read once, to verify it"
        );
        let before = s.puts().hashed();
        let committed = s.commit_verified(verified).unwrap();
        assert_eq!(
            (s.puts().hashed(), s.puts().copied()),
            (before, 0),
            "nothing moved in the locked part"
        );
        let mut stored: Vec<u64> = committed
            .iter()
            .map(|c| fs::metadata(s.puts().object_path(&c.object)).unwrap().ino())
            .collect();
        stored.sort_unstable();
        inodes.sort_unstable();
        assert_eq!(stored, inodes, "the store has the inodes the fetcher wrote");
    }

    /// A scratch session is inside its parent: what keeps the parent keeps
    /// it, and it goes with it.
    #[test]
    fn a_scratch_session_is_inside_its_parent() {
        let (_tmp, parent) = session();
        let scratch = parent.scratch().unwrap();
        assert_eq!(scratch.dir().parent(), Some(parent.dir()));
        let staging = parent.dir().parent().unwrap().to_path_buf();
        holds::sweep(&staging);
        assert!(scratch.dir().is_dir());
        drop(scratch);
        assert_eq!(parent.temp_files().len(), 0);
    }

    /// What the commit of a lazy layer does to a file of the staging of a
    /// layer it shares with the session: it links the file into `store` as
    /// the object `key`, and its staged name goes unless it is still
    /// `linking`.
    fn lazy_commit_takes(staged: &Path, store: &FileStore, key: &str, linking: bool) {
        let at = store.object_path(&Object::new(key, false).unwrap());
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::hard_link(staged, &at).unwrap();
        if !linking {
            fs::remove_file(staged).unwrap();
        }
    }

    /// A store whose first look for a file, once one is `armed`, is met by
    /// the commit of a lazy layer that takes the file ([`lazy_commit_takes`]):
    /// that look found nothing.
    struct TakenAtLook {
        store: FileStore,
        armed: Mutex<Option<(PathBuf, bool)>>,
        /// The pull counts on no file of the store
        counts_none: bool,
    }

    impl Held for TakenAtLook {
        fn holds(&self, key: &str, size: u64) -> io::Result<bool> {
            let had = !self.counts_none && Held::holds(&self.store, key, size)?;
            if let Some((staged, linking)) = self.armed.locked().take() {
                lazy_commit_takes(&staged, &self.store, key, linking);
            }
            Ok(had)
        }

        fn counts(&self) -> bool {
            !self.counts_none
        }

        fn open(&self, key: &str) -> Option<velarx_storage::ChunkFile> {
            Held::open(&self.store, key)
        }

        fn others(&self) -> bool {
            self.counts_none
        }

        fn sync(&self) -> velarx_base::sync::SyncMode {
            Held::sync(&self.store)
        }
    }

    /// A session with a file known by its fs-verity digest that waits in the
    /// staging of a layer a lazy pull staged: the session, the store, the
    /// file's key and where it is staged.
    fn staged_by_verity(
        tmp: &Path,
        counts_none: bool,
    ) -> (
        Arc<Session>,
        Arc<TakenAtLook>,
        String,
        PathBuf,
        Arc<LayerStaging>,
    ) {
        let store = Arc::new(TakenAtLook {
            store: FileStore::new(tmp.join("files")).unwrap(),
            armed: Mutex::default(),
            counts_none,
        });
        let root = tmp.join("staging");
        let s = Session::create(&root, store.clone()).unwrap();
        let data = b"shared with a lazy layer";
        let key = velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, data);
        let layer = LayerStaging::made_for_test(&root, "one");
        let path = layer.path().join(crate::stager::staged_rel(&key).unwrap());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        let file = File::open(&path).unwrap();
        assert!(s.adopt_staged(&layer, &file, &key, Some("a/file")).unwrap());
        (s, store, key, path, layer)
    }

    /// The commit of a lazy layer takes a file of the session from the
    /// staging of a layer they share as the commit of the session looks at
    /// it (after it asked the store, before it opens the file): the name is
    /// gone, or has the store's name too.  The file is the store's object,
    /// as when the store had it first, and nothing of it is named in the
    /// session.
    #[test]
    fn a_file_a_lazy_commit_takes_as_the_commit_looks_is_the_store_s() {
        for linking in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let (s, store, key, path, _layer) = staged_by_verity(tmp.path(), false);
            *store.armed.locked() = Some((path, linking));
            let committed = s.commit(None).unwrap();
            assert_eq!(
                committed,
                [Committed {
                    digest: key.clone(),
                    object: Object::new(&key, false).unwrap(),
                }],
                "linking: {linking}"
            );
            assert!(!s.puts().contains_local(&key));
        }
    }

    /// A pull that counts on no file of the store cannot take the store's
    /// object for a file a lazy commit took from the staging it shares: it
    /// has its own copy from the start, and commits that whenever the
    /// staged name goes (before the verification, or after it) or gets the
    /// store's name too.
    #[test]
    fn a_pull_that_counts_on_no_store_file_keeps_what_a_lazy_commit_takes() {
        for (linking, after_verify) in [(false, false), (true, false), (false, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let (s, store, key, path, _layer) = staged_by_verity(tmp.path(), true);
            let take = || lazy_commit_takes(&path, &store.store, &key, linking);
            if !after_verify {
                take();
            }
            let verified = s.verify(None).unwrap();
            if after_verify {
                take();
            }
            let (_, at) = verified.objects().unwrap();
            for staged in at.values() {
                assert_eq!(fs::read(staged).unwrap(), b"shared with a lazy layer");
            }
            let committed = s.commit_verified(verified).unwrap();
            assert_eq!(committed.len(), 1, "{linking} {after_verify}");
            assert_eq!(committed[0].digest, key);
            assert!(s.puts().contains_local(&key));
        }
    }

    /// The same, when the commit of the lazy layer takes the file after the
    /// session verified it, before its link.
    #[test]
    fn a_file_a_lazy_commit_took_after_the_verification_is_the_store_s() {
        let tmp = tempfile::tempdir().unwrap();
        let (s, store, key, path, _layer) = staged_by_verity(tmp.path(), false);
        let verified = s.verify(None).unwrap();
        lazy_commit_takes(&path, &store.store, &key, false);
        let committed = s.commit_verified(verified).unwrap();
        assert_eq!(
            committed,
            [Committed {
                digest: key.clone(),
                object: Object::new(&key, false).unwrap(),
            }]
        );
        assert!(!s.puts().contains_local(&key));
    }

    /// A file of the staging of a layer that is gone, and that the store
    /// does not have, still fails the commit.
    #[test]
    fn a_file_gone_that_the_store_does_not_have_fails_the_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let (s, _store, key, path, _layer) = staged_by_verity(tmp.path(), false);
        let verified = s.verify(None).unwrap();
        fs::remove_file(&path).unwrap();
        let e = s.commit_verified(verified).unwrap_err().to_string();
        assert!(e.contains(&key) && e.contains("it is gone"), "{e}");
    }
}
