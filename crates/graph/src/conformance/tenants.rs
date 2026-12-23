// SPDX-License-Identifier: Apache-2.0
//! The cases of a store that several engines use (its TENANTS): what a
//! store in another process must do for `Claim`, whatever its driver is.
//! The cases are plain functions of a [`Store`], the way to reach one store
//! as an engine of a name: the store of a test is served in this process
//! ([`Store::in_process`]), another one is a program or a socket
//! (`tools/store-conformance`).  A case that needs what the store says it
//! lacks (more than one tenant) or what the host does not give (root) says
//! so and stops.

use crate::varlink::{answer, Failed, Remote, Tenancy};
use crate::{DriverErrorKind, DriverResult, Keep, LayerStore, StorageDriver};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;

/// How an engine of a name (as a user, when it can be one) reaches a store.
type Connect = Box<dyn Fn(&str, Option<u32>) -> std::io::Result<Arc<Remote>> + Send + Sync>;

/// A way to reach one store as an engine of a given name.
pub struct Store {
    connect: Connect,
    raw: Box<dyn Fn() -> std::io::Result<UnixStream> + Send + Sync>,
    /// Whether the caller can be another user for the moment of a connection.
    users: bool,
    /// What keeps the store alive (a scratch directory).
    _keep: Box<dyn std::any::Any + Send + Sync>,
}

/// What a case says when it stops for what the host lacks.
macro_rules! skip {
    ($case:expr, $($why:tt)*) => {{
        eprintln!("SKIPPED conformance::tenants::{}: {}", $case, format!($($why)*));
        return;
    }};
}

/// `f`, with the effective user of this thread `uid` (the kernel records
/// the user of a socket when it is made or connected), then back.
pub fn as_user<T>(uid: u32, f: impl FnOnce() -> T) -> std::io::Result<T> {
    let uid = rustix::process::Uid::from_raw(uid);
    let keep = rustix::process::geteuid();
    let none: Option<rustix::process::Uid> = None;
    rustix::thread::set_thread_res_uid(none, Some(uid), none)?;
    let done = f();
    rustix::thread::set_thread_res_uid(none, Some(keep), none)?;
    Ok(done)
}

impl Store {
    /// A store made of `driver`, served by threads of this process: each
    /// connection is a socket pair with a thread of `serve` at its end,
    /// sharing the state directory `state` and keeping `tenants` tenants.
    pub fn in_process(
        driver: Arc<dyn StorageDriver>,
        state: &Path,
        tenants: usize,
        keep: impl std::any::Any + Send + Sync,
    ) -> Self {
        let tenancy = Tenancy {
            state_dir: state.to_path_buf(),
            tenants,
        };
        // (the thread that serves is made before the user changes, and does
        // not take the user of the connection)
        let pair = move |uid: Option<u32>| {
            let (ours, theirs) = match uid {
                Some(uid) => as_user(uid, UnixStream::pair)??,
                None => UnixStream::pair()?,
            };
            let (driver, tenancy) = (driver.clone(), tenancy.clone());
            std::thread::spawn(move || crate::varlink::serve(theirs, driver, &tenancy));
            Ok::<_, std::io::Error>(ours)
        };
        let pair = Arc::new(pair);
        let for_raw = pair.clone();
        Self {
            connect: Box::new(move |tenant, uid| {
                Remote::on(pair(uid)?, None, tenant).map(Arc::new)
            }),
            raw: Box::new(move || for_raw(None)),
            users: true,
            _keep: Box::new(keep),
        }
    }

    /// A store reached by `connect` (as the engine of a name, and as a user
    /// when `users` says the caller can be one) and `raw` (a connection that
    /// said nothing yet).
    pub fn reached_by(
        connect: impl Fn(&str, Option<u32>) -> std::io::Result<Arc<Remote>> + Send + Sync + 'static,
        raw: impl Fn() -> std::io::Result<UnixStream> + Send + Sync + 'static,
        users: bool,
    ) -> Self {
        Self {
            connect: Box::new(connect),
            raw: Box::new(raw),
            users,
            _keep: Box::new(()),
        }
    }

    /// What the store says of itself, which tenant makes none: a store that
    /// cannot be reached or speaks another version is the error.
    pub fn probe(&self) -> std::io::Result<crate::varlink::Info> {
        crate::varlink::probe((self.raw)()?)
    }

    /// The store as the engine `tenant`.
    pub fn tenant(&self, tenant: &str) -> std::io::Result<Arc<Remote>> {
        (self.connect)(tenant, None)
    }

    /// How many tenants the store says it keeps (it is asked, no tenant
    /// is made).
    pub fn tenants(&self) -> usize {
        self.probe()
            .expect("the store answers GetInfo")
            .capabilities
            .tenants
            .max(1)
    }
}

/// What a store answers a call of `method` on a connection that did not
/// claim a tenant.
fn without_a_claim(store: &Store, method: &str) -> DriverResult<()> {
    #[derive(serde::Serialize)]
    struct No {}
    let mut c = velarx_wire::varlink::Conn::from_stream((store.raw)().unwrap());
    c.call(
        &format!("{}.{method}", crate::varlink::INTERFACE),
        &No {},
        false,
        &[],
    )
    .unwrap();
    let bytes = c.message().unwrap();
    match answer::<crate::varlink::Ack>("the store", method, &bytes) {
        Ok(_) => Ok(()),
        Err(Failed::Answer(e)) => Err(e),
        Err(Failed::Conn(m)) => panic!("{m}"),
    }
}

/// The first call of a connection, after `GetInfo`, is `Claim`: a call
/// before it is `Unclaimed`, and `GetInfo` is not one.
pub fn a_call_before_claim_is_unclaimed(store: &Store) {
    without_a_claim(store, "GetInfo").unwrap();
    for method in ["Status", "Usage", "Sync", "Connect"] {
        let e = without_a_claim(store, method).expect_err(method);
        assert!(
            matches!(e.kind, DriverErrorKind::Unclaimed),
            "{method}: {e:?}"
        );
    }
}

/// An engine that comes back is its tenant again, in the same store.
pub fn a_tenant_comes_back_as_itself(store: &Store) {
    let first = store.tenant("again").unwrap();
    let second = store.tenant("again").unwrap();
    assert_eq!(first.claimed().store, second.claimed().store);
    assert_eq!(first.claimed().generation, second.claimed().generation);
}

/// A name that is no name of a tenant is refused, and leads nowhere else.
pub fn a_name_that_is_no_tenant_is_refused(store: &Store) {
    for name in ["", "..", ".", "a/b", "../x", "a b", &"x".repeat(65)] {
        let e = store
            .tenant(name)
            .err()
            .unwrap_or_else(|| panic!("{name:?}"));
        assert!(e.to_string().contains("tenant"), "{name:?}: {e}");
    }
    store.tenant("fine-name_1").unwrap();
}

/// A store of one tenant refuses a second, naming it, and still serves the
/// first.
pub fn a_store_of_one_tenant_refuses_a_second(store: &Store) {
    if store.tenants() != 1 {
        skip!(
            "a_store_of_one_tenant_refuses_a_second",
            "the store keeps several tenants"
        );
    }
    let mine = store.tenant("first").unwrap();
    let e = store.tenant("second").err().expect("refused").to_string();
    assert!(e.contains("second") && e.contains("tenant"), "{e}");
    store.tenant("first").unwrap();
    mine.status().unwrap();
}

/// A tenant that destroyed what it had is forgotten, and its place is free
/// for another engine: a reset of an engine makes a new tenant.
pub fn a_destroyed_tenant_leaves_its_place(store: &Store) {
    let old = store.tenant("old").unwrap();
    old.destroy().unwrap();
    let new = store.tenant("new").unwrap();
    new.status().unwrap();
    assert_eq!(new.claimed().store, old.claimed().store);
}

/// A tenant belongs to the user that claimed it first: another user is
/// refused, whatever the tenant was named (root only: the case becomes a
/// user for the moment of a connection).
pub fn a_tenant_is_bound_to_its_uid(store: &Store) {
    if !velarx_base::ids::rootful().unwrap_or(false) {
        skip!("a_tenant_is_bound_to_its_uid", "not root");
    }
    if !store.users {
        skip!(
            "a_tenant_is_bound_to_its_uid",
            "the store is reached as its caller"
        );
    }
    let name = "bound";
    let mine = (store.connect)(name, Some(0)).unwrap();
    let refused = (store.connect)(name, Some(1000)).err().expect("refused");
    if refused.kind() == std::io::ErrorKind::PermissionDenied {
        skip!(
            "a_tenant_is_bound_to_its_uid",
            "the store cannot be reached by another user"
        );
    }
    let e = refused.to_string();
    assert!(
        e.contains(name) && e.contains("belongs to the user 0"),
        "{e}"
    );
    // (the refused one did not take it)
    (store.connect)(name, Some(0)).unwrap();
    mine.status().unwrap();
}

/// The key and the size of the object that is `content`.
pub fn object_of(content: &[u8]) -> (String, u64) {
    let key = velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, content);
    (key, content.len() as u64)
}

/// The object `content` in `dir`, laid out for a put.
fn lay_out(dir: &Path, content: &[u8]) -> (String, u64) {
    let object = object_of(content);
    let hex = object
        .0
        .strip_prefix("fsverity-sha256-12:")
        .expect("a sha256 name");
    std::fs::create_dir(dir.join(&hex[..2])).unwrap();
    std::fs::write(dir.join(&hex[..2]).join(&hex[2..]), content).unwrap();
    object
}

/// The object `content` put by `driver` and made durable.
pub fn try_put_object(driver: &Remote, content: &[u8]) -> DriverResult<(String, u64)> {
    let dir = tempfile::tempdir().unwrap();
    let object = lay_out(dir.path(), content);
    let put = std::fs::File::open(dir.path()).unwrap();
    driver.put(put.as_fd(), &[])?;
    driver.sync()?;
    Ok(object)
}

/// [`try_put_object`] that must work, and the store has what it took.
pub fn put_object(driver: &Remote, content: &[u8]) -> (String, u64) {
    let object = try_put_object(driver, content).unwrap();
    assert!(holds(driver, &object), "the store has not what it took");
    object
}

/// Whether the store has the object.
pub fn holds(driver: &Remote, (key, size): &(String, u64)) -> bool {
    driver.holds_object(key, *size).unwrap()
}

/// The sweep of `driver`'s engine with the files `live` named by its rows.
pub fn sweep(driver: &Remote, live: &[&(String, u64)]) {
    let live = live.iter().map(|(key, _)| key.clone()).collect();
    driver.sweep(&live, false).unwrap();
}

/// The cases that need two engines on one store say so when it has room for
/// one only.
macro_rules! several {
    ($case:expr, $store:expr) => {
        if $store.tenants() < 2 {
            skip!($case, "the store keeps one tenant");
        }
    };
}

/// What an engine collects and sweeps does not remove what another engine
/// has: both put the object `x`, `b` also `y`; `a` that names nothing
/// removes nothing, `b` that names nothing removes both.
pub fn a_tenant_keeps_what_another_collects(store: &Store) {
    several!("a_tenant_keeps_what_another_collects", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let (x, y) = (put_object(&a, b"x"), put_object(&b, b"y"));
    assert_eq!(put_object(&b, b"x"), x);
    sweep(&a, &[]);
    a.collect(&Keep::default()).unwrap();
    assert!(holds(&a, &x) && holds(&a, &y), "what b has is gone");
    sweep(&b, &[]);
    assert!(!holds(&b, &x) && !holds(&b, &y), "what nobody has is kept");
}

/// What an engine put and has no row for yet is kept until it declares:
/// another engine's sweep does not take it, its own does.
pub fn a_put_is_retained_until_its_tenant_declares(store: &Store) {
    several!("a_put_is_retained_until_its_tenant_declares", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let x = put_object(&a, b"unrecorded");
    sweep(&b, &[]);
    assert!(holds(&a, &x), "a put was removed by another engine");
    sweep(&a, &[&x]);
    sweep(&b, &[]);
    assert!(holds(&a, &x), "a file that its engine names was removed");
    sweep(&a, &[]);
    assert!(!holds(&a, &x), "a file nobody names is kept");
}

/// A layer whose image names the file `x`.
fn layer_naming(x: &(String, u64)) -> crate::NewLayer {
    let digest = velarx_types::digest::Digest::parse_fsverity(&x.0).unwrap();
    crate::NewLayer {
        key: velarx_db::LayerKey::Toc(velarx_types::digest::Digest::of(
            velarx_types::digest::Algorithm::Sha256,
            b"a layer of b",
        )),
        image: crate::feed::MadeImage {
            image: crate::feed::ImageBytes::Memory(b"an image".to_vec()),
            index: velarx_fuse::erofs_tree::write_index(digest.alg(), [(digest, x.1, 0)]),
        },
        artifact: crate::LayerArtifact {
            image_digest: String::new(),
            owners: String::new(),
        },
    }
}

/// The files a layer of a put names are retained with it, those the store
/// held already too (the engine did not put them again): `a` puts `x`, `b`
/// puts a layer whose image names `x` and no file; `a`'s sweep that names
/// nothing keeps `x`, `b`'s removes it.
pub fn the_files_a_put_layer_names_are_retained(store: &Store) {
    several!("the_files_a_put_layer_names_are_retained", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let x = put_object(&a, b"named by a layer of b");
    let layer = layer_naming(&x);
    let empty = tempfile::tempdir().unwrap();
    b.put(std::fs::File::open(empty.path()).unwrap().as_fd(), &[layer])
        .unwrap();
    b.sync().unwrap();
    sweep(&a, &[]);
    assert!(holds(&a, &x), "a file a layer of b names was removed");
    sweep(&b, &[]);
    assert!(!holds(&b, &x), "a file nobody names is kept");
}

/// A file the store had when an engine asked for it and that another
/// engine's collection took since: the put of a layer that names it is
/// refused as `NotFound` and notes nothing, and the one that brings the
/// file too is taken.
pub fn a_put_that_names_a_file_the_store_lost_is_refused(store: &Store) {
    several!("a_put_that_names_a_file_the_store_lost_is_refused", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let x = put_object(&a, b"taken before the put of b");
    assert!(holds(&b, &x));
    sweep(&a, &[]);
    let before = generation(&b);
    let empty = tempfile::tempdir().unwrap();
    let put = std::fs::File::open(empty.path()).unwrap();
    let e = b.put(put.as_fd(), &[layer_naming(&x)]).unwrap_err();
    assert!(matches!(e.kind, DriverErrorKind::NotFound), "{e:?}");
    assert!(e.message().contains(&x.0), "{e}");
    assert_eq!(generation(&b), before, "a refused put was noted");
    let brought = tempfile::tempdir().unwrap();
    lay_out(brought.path(), b"taken before the put of b");
    let put = std::fs::File::open(brought.path()).unwrap();
    b.put(put.as_fd(), &[layer_naming(&x)]).unwrap();
    b.sync().unwrap();
    sweep(&a, &[]);
    assert!(holds(&b, &x));
}

/// A dry run of a sweep changes nothing, not what is retained either.
pub fn a_dry_run_declares_nothing(store: &Store) {
    several!("a_dry_run_declares_nothing", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let x = put_object(&a, b"dry");
    sweep(&a, &[&x]);
    let swept = a.sweep(&std::collections::HashSet::new(), true).unwrap();
    assert_eq!(swept.files, 1);
    assert!(holds(&a, &x));
    // (a would have declared nothing: b's sweep still finds x named)
    sweep(&b, &[]);
    assert!(holds(&a, &x), "a dry run ended what a named");
}

/// An engine that forgets files (`RemoveFiles`) takes them away from itself
/// only: they stay while another engine names them.
pub fn remove_files_spares_another_tenants_file(store: &Store) {
    several!("remove_files_spares_another_tenants_file", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let x = put_object(&a, b"shared");
    assert_eq!(put_object(&b, b"shared"), x);
    sweep(&a, &[&x]);
    sweep(&b, &[&x]);
    a.remove_files(std::slice::from_ref(&x.0)).unwrap();
    assert!(holds(&a, &x), "a file b names was removed");
    b.remove_files(std::slice::from_ref(&x.0)).unwrap();
    assert!(!holds(&b, &x), "a file nobody names stayed");
}

/// The scan of an engine does not find what another names, and does not
/// find the files of another as gone.
pub fn leftovers_are_about_the_tenant_that_asks(store: &Store) {
    several!("leftovers_are_about_the_tenant_that_asks", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let x = put_object(&a, b"scanned");
    sweep(&a, &[&x]);
    let none = std::collections::HashSet::new();
    let scan = |s: &Remote, recorded: &std::collections::HashSet<String>, repair| {
        futures::executor::block_on(s.leftovers(recorded, std::time::Duration::ZERO, repair))
            .unwrap()
    };
    // b names nothing: what a names is not b's orphan, and is not gone for b
    let found = scan(&b, &none, false);
    assert!(found.orphans.is_empty(), "{:?}", found.orphans);
    assert!(found.gone.is_empty());
    // b records a file nobody has: gone for b; gone for a only if a records it
    let lost = "fsverity-sha256-12:".to_string() + &"ab".repeat(32);
    let found = scan(&b, &[lost.clone()].into_iter().collect(), true);
    assert_eq!(found.gone.len(), 1);
    assert!(scan(&a, &none, false).gone.is_empty());
    assert!(holds(&a, &x), "a repair took what a names");
    // what an engine put and has no row for is its own orphan, and no other's
    let own = put_object(&a, b"put, no row");
    let named_x: std::collections::HashSet<String> = [x.0.clone()].into_iter().collect();
    assert_eq!(scan(&a, &named_x, false).orphans.len(), 1);
    assert!(scan(&b, &none, false).orphans.is_empty());
    let repaired = scan(&a, &named_x, true);
    assert!(repaired.orphans.iter().all(|l| l.repaired));
    assert!(!holds(&a, &own) && holds(&a, &x));
}

/// An engine that goes leaves the others what they have, and the last one
/// leaves an empty store.
pub fn destroy_of_one_tenant_leaves_the_others(store: &Store) {
    several!("destroy_of_one_tenant_leaves_the_others", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let x = put_object(&a, b"both");
    assert_eq!(put_object(&b, b"both"), x);
    let own = put_object(&a, b"only a");
    sweep(&a, &[&x, &own]);
    sweep(&b, &[&x]);
    a.destroy().unwrap();
    assert!(holds(&b, &x), "a file b names went with a");
    assert!(!holds(&b, &own), "a file nobody names stayed with a");
    b.destroy().unwrap();
    assert!(!holds(&b, &x), "the last engine left files");
    // (the store takes a new engine)
    let c = store.tenant("c").unwrap();
    assert!(!holds(&c, &x));
}

/// An engine of a tenant forgotten by the store (an administrator) is told
/// so, and the others are not touched.
pub fn a_forgotten_tenant_is_told_so(store: &Store) {
    several!("a_forgotten_tenant_is_told_so", store);
    let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let x = put_object(&a, b"forgotten");
    a.destroy().unwrap();
    let e = a
        .sweep(&std::collections::HashSet::new(), false)
        .unwrap_err();
    assert!(matches!(e.kind, DriverErrorKind::Unclaimed), "{e:?}");
    b.sweep(&std::collections::HashSet::new(), false).unwrap();
    assert!(!holds(&b, &x));
}

/// The generation a sync of the tenant gives now.
fn generation(driver: &Remote) -> u64 {
    driver
        .sync()
        .unwrap()
        .generation
        .expect("a store that counts")
}

/// A sync that made something durable is one more, however many puts came
/// before it; the engine's next claim says it.
pub fn generation_grows_with_each_sync_that_put(store: &Store) {
    let engine = store.tenant("counting").unwrap();
    let start = engine.claimed().generation;
    assert_eq!(generation(&engine), start);
    for (n, content) in [b"one".as_slice(), b"two", b"three"].iter().enumerate() {
        let key = object_of(content);
        assert_eq!(try_put_object(&engine, content).unwrap(), key);
        assert_eq!(
            engine.sync().unwrap().generation,
            Some(start + 1 + n as u64),
            "{n}"
        );
    }
    assert_eq!(
        store.tenant("counting").unwrap().claimed().generation,
        start + 3
    );
}

/// A sync of nothing says the generation it was, and what one engine syncs
/// is not another's count.
pub fn generation_is_the_same_after_a_sync_of_nothing(store: &Store) {
    let engine = store.tenant("counting").unwrap();
    put_object(&engine, b"a layer");
    let now = generation(&engine);
    for _ in 0..3 {
        assert_eq!(generation(&engine), now);
    }
    // (and the store says which store it is, as Claim did)
    let synced = engine.sync().unwrap();
    assert_eq!(
        synced.store.as_deref(),
        Some(engine.claimed().store.as_str())
    );
    if store.tenants() > 1 {
        let other = store.tenant("other").unwrap();
        assert_eq!(generation(&other), 0);
        put_object(&other, b"another layer");
        assert_eq!(generation(&engine), now);
    }
}

/// The cases of this file, as the tests of a test harness: `$cases! { $store;
/// case, case, }`.
#[macro_export]
macro_rules! tenant_conformance_suite_with {
    ($cases:path; $store:expr) => {
        $cases! {
            $store;
            a_call_before_claim_is_unclaimed,
            a_tenant_comes_back_as_itself,
            a_name_that_is_no_tenant_is_refused,
            a_store_of_one_tenant_refuses_a_second,
            a_destroyed_tenant_leaves_its_place,
            a_tenant_is_bound_to_its_uid,
            a_tenant_keeps_what_another_collects,
            a_put_is_retained_until_its_tenant_declares,
            the_files_a_put_layer_names_are_retained,
            a_put_that_names_a_file_the_store_lost_is_refused,
            a_dry_run_declares_nothing,
            remove_files_spares_another_tenants_file,
            leftovers_are_about_the_tenant_that_asks,
            destroy_of_one_tenant_leaves_the_others,
            a_forgotten_tenant_is_told_so,
            generation_grows_with_each_sync_that_put,
            generation_is_the_same_after_a_sync_of_nothing,
        }
    };
}
