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
use crate::{DriverErrorKind, DriverResult, LayerStore, StorageDriver};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;

/// How an engine of a name (as a user, when it can be one) reaches a store.
type Connect = Box<dyn Fn(&str, Option<u32>) -> std::io::Result<Arc<Remote>> + Send + Sync>;

/// A way to reach one store as an engine of a given name.
pub struct Store {
    connect: Connect,
    raw: Box<dyn Fn() -> std::io::Result<UnixStream> + Send + Sync>,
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
fn as_user<T>(uid: u32, f: impl FnOnce() -> T) -> std::io::Result<T> {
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
            _keep: Box::new(keep),
        }
    }

    /// A store reached by `connect` (as the engine of a name, and as a user
    /// when the caller can be one) and `raw` (a connection that said nothing
    /// yet).
    pub fn reached_by(
        connect: impl Fn(&str, Option<u32>) -> std::io::Result<Arc<Remote>> + Send + Sync + 'static,
        raw: impl Fn() -> std::io::Result<UnixStream> + Send + Sync + 'static,
    ) -> Self {
        Self {
            connect: Box::new(connect),
            raw: Box::new(raw),
            _keep: Box::new(()),
        }
    }

    /// The store as the engine `tenant`.
    pub fn tenant(&self, tenant: &str) -> std::io::Result<Arc<Remote>> {
        (self.connect)(tenant, None)
    }

    /// How many tenants the store says it keeps (it is asked, no tenant
    /// is made).
    pub fn tenants(&self) -> usize {
        #[derive(serde::Serialize)]
        struct No {}
        let mut c = velarx_wire::varlink::Conn::from_stream((self.raw)().unwrap());
        let method = format!("{}.GetInfo", crate::varlink::INTERFACE);
        c.call(&method, &No {}, false, &[]).unwrap();
        let bytes = c.message().unwrap();
        match answer::<crate::varlink::Info>("the store", "GetInfo", &bytes) {
            Ok(info) => info.capabilities.tenants.max(1),
            Err(_) => panic!("GetInfo failed"),
        }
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
        }
    };
}
