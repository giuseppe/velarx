// SPDX-License-Identifier: Apache-2.0
//! What a store may remove when several engines (its TENANTS) use it, and
//! whether a store went back since an engine wrote to it.
//!
//! A tenant declares what it keeps: the layers and images of its last
//! collection (`keep`), the files its rows name at its last sweep (`live`),
//! and, since then, what it put (`journal`).  A store removes a key only
//! when no tenant retains it:
//!
//! 1. `retained(t)` is `keep` + `live` + `journal` of `t`, and a key is
//!    removable when no tenant retains it.
//! 2. A declaration of one tenant changes what that tenant retains and no
//!    other tenant's.  It also ends the journal of the tenant: a collection
//!    runs when no put of its engine is in flight.
//! 3. A key put is retained until its tenant declares a set without it.
//! 4. An engine that recorded the id and the generation of a store, and
//!    finds the same store with a smaller generation, knows the store went
//!    back; a generation the store returned is never smaller than itself.
//! 5. The layers an engine marks incomplete after `HasLayers` are exactly
//!    those the store lacks.
//!
//! A set is a list of keys in strictly increasing byte order (the order of
//! [`compare`]): a merge is then one walk of both lists.  What a function
//! takes away from a set (`difference`) assumes it; `union` collects the keys
//! of both, in order when both are sets.
//!
//! Written to be translated (tools/verify): index loops, no closure, no
//! iterator adapter, no library call but `Vec` and slices.

/// A key of the store: a layer key, the name of a file, an image id.
pub type Key = Vec<u8>;

/// How two keys compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Less,
    Equal,
    Greater,
}

/// The order of the bytes of `a` and `b`, the first difference deciding and
/// a prefix being the smaller.
pub fn compare(a: &[u8], b: &[u8]) -> Order {
    let mut i = 0;
    while i < a.len() && i < b.len() {
        if a[i] < b[i] {
            return Order::Less;
        }
        if a[i] > b[i] {
            return Order::Greater;
        }
        i += 1;
    }
    if a.len() < b.len() {
        Order::Less
    } else if a.len() > b.len() {
        Order::Greater
    } else {
        Order::Equal
    }
}

/// Whether `keys` is a set: strictly increasing.
pub fn is_set(keys: &[Key]) -> bool {
    let mut i = 1;
    while i < keys.len() {
        if compare(&keys[i - 1], &keys[i]) != Order::Less {
            return false;
        }
        i += 1;
    }
    true
}

/// The set of the keys of `a` or of `b`.
pub fn union(a: &[Key], b: &[Key]) -> Vec<Key> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match compare(&a[i], &b[j]) {
            Order::Less => {
                out.push(a[i].clone());
                i += 1;
            }
            Order::Greater => {
                out.push(b[j].clone());
                j += 1;
            }
            Order::Equal => {
                out.push(a[i].clone());
                i += 1;
                j += 1;
            }
        }
    }
    while i < a.len() {
        out.push(a[i].clone());
        i += 1;
    }
    while j < b.len() {
        out.push(b[j].clone());
        j += 1;
    }
    out
}

/// The set of the keys of `a` that `b` has not.
pub fn difference(a: &[Key], b: &[Key]) -> Vec<Key> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() {
        if j == b.len() {
            out.push(a[i].clone());
            i += 1;
            continue;
        }
        match compare(&a[i], &b[j]) {
            Order::Less => {
                out.push(a[i].clone());
                i += 1;
            }
            Order::Greater => j += 1,
            Order::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    out
}

/// What one tenant declared to the store, three sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tenant {
    /// What its last collection kept (layers, images, pulls).
    pub keep: Vec<Key>,
    /// What its last sweep named (the files its rows name).
    pub live: Vec<Key>,
    /// What it put since its last declaration.
    pub journal: Vec<Key>,
}

/// What `tenant` retains: its `keep`, its `live` and its `journal`.
pub fn retained(tenant: &Tenant) -> Vec<Key> {
    union(&union(&tenant.keep, &tenant.live), &tenant.journal)
}

/// What some tenant of `tenants` retains.
pub fn retained_by_any(tenants: &[Tenant]) -> Vec<Key> {
    let mut all = Vec::new();
    let mut t = 0;
    while t < tenants.len() {
        all = union(&all, &retained(&tenants[t]));
        t += 1;
    }
    all
}

/// Whether the three lists of `tenant` are sets.
fn tenant_is_sets(tenant: &Tenant) -> bool {
    if !is_set(&tenant.keep) {
        return false;
    }
    if !is_set(&tenant.live) {
        return false;
    }
    is_set(&tenant.journal)
}

/// Whether `held` and the three lists of every tenant are sets.
pub fn are_sets(held: &[Key], tenants: &[Tenant]) -> bool {
    if !is_set(held) {
        return false;
    }
    let mut t = 0;
    while t < tenants.len() {
        if !tenant_is_sets(&tenants[t]) {
            return false;
        }
        t += 1;
    }
    true
}

/// The keys of `held` the store may remove: those no tenant retains.  Each
/// set of each tenant is taken away from `held` in turn, as the sets are, so
/// that the union of what all tenants retain is not made.  A list that is
/// not a set (see [`are_sets`]) cannot be merged: nothing is removable then,
/// so that no key a tenant retains is ever answered, whatever the lists.
pub fn removable(held: &[Key], tenants: &[Tenant]) -> Vec<Key> {
    if !are_sets(held, tenants) {
        return Vec::new();
    }
    let mut left = difference(held, &[]);
    let mut t = 0;
    while t < tenants.len() {
        left = difference(&left, &tenants[t].keep);
        left = difference(&left, &tenants[t].live);
        left = difference(&left, &tenants[t].journal);
        t += 1;
    }
    left
}

/// `tenant` after its collection declared `keep`: its journal is over.
pub fn declare_keep(tenant: &Tenant, keep: Vec<Key>) -> Tenant {
    Tenant {
        keep,
        live: tenant.live.clone(),
        journal: Vec::new(),
    }
}

/// `tenant` after its sweep declared `live`: its journal is over.
pub fn declare_live(tenant: &Tenant, live: Vec<Key>) -> Tenant {
    Tenant {
        keep: tenant.keep.clone(),
        live,
        journal: Vec::new(),
    }
}

/// `tenant` after it put `keys`: they are in its journal.
pub fn put(tenant: &Tenant, keys: &[Key]) -> Tenant {
    Tenant {
        keep: tenant.keep.clone(),
        live: tenant.live.clone(),
        journal: union(&tenant.journal, keys),
    }
}

/// `tenant` after it asked to remove the files `keys`: its rows no longer
/// name them, and nor does its journal.
pub fn forget(tenant: &Tenant, keys: &[Key]) -> Tenant {
    Tenant {
        keep: tenant.keep.clone(),
        live: difference(&tenant.live, keys),
        journal: difference(&tenant.journal, keys),
    }
}

/// `tenants` with the tenant `at` replaced by `tenant`.  An `at` that is
/// none changes nothing.
pub fn replace(tenants: &[Tenant], at: usize, tenant: Tenant) -> Vec<Tenant> {
    let mut out = Vec::new();
    let mut t = 0;
    while t < tenants.len() {
        if t == at {
            out.push(tenant.clone());
        } else {
            out.push(tenants[t].clone());
        }
        t += 1;
    }
    out
}

/// The collection of the tenant at `at` (a place of `tenants`), which
/// declares `keep`: the tenant as it is after, and the keys the store hands
/// its driver to keep, which are what some tenant retains, the declaring one
/// as declared.
pub fn collection(tenants: &[Tenant], at: usize, keep: Vec<Key>) -> (Tenant, Vec<Key>) {
    let declared = declare_keep(&tenants[at], keep);
    let kept = retained_by_any(&replace(tenants, at, declared.clone()));
    (declared, kept)
}

/// The sweep of the tenant at `at`, which declares `live`: as `collection`.
pub fn sweeping(tenants: &[Tenant], at: usize, live: Vec<Key>) -> (Tenant, Vec<Key>) {
    let declared = declare_live(&tenants[at], live);
    let kept = retained_by_any(&replace(tenants, at, declared.clone()));
    (declared, kept)
}

/// The tenant at `at` asked to remove the files `asked`: the tenant as it
/// is after, and those of `asked` that no tenant retains then, the ones the
/// store may remove.  None when `asked` or a list of a tenant is not a set
/// (see [`are_sets`]): nothing is freed then.
pub fn forgetting(tenants: &[Tenant], at: usize, asked: &[Key]) -> Option<(Tenant, Vec<Key>)> {
    if !are_sets(asked, tenants) {
        return None;
    }
    let declared = forget(&tenants[at], asked);
    let free = removable(asked, &replace(tenants, at, declared.clone()));
    Some((declared, free))
}

/// What an engine recorded of the store it writes to: the id the store has
/// and the last generation of this engine it returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub store: Vec<u8>,
    pub generation: u64,
}

/// What an engine finds when it claims its tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The engine recorded no store: it records this one.
    Fresh,
    /// The store it wrote to, as far as it knows.
    Same,
    /// The store it wrote to, but older: it went back (restored, wiped).
    StoreBehind,
    /// Not the store it wrote to.
    OtherStore,
}

/// What the engine that recorded `recorded` makes of the store `found`, at
/// the generation `generation` of its tenant.
pub fn verdict(recorded: Option<&Recorded>, found: &[u8], generation: u64) -> Verdict {
    match recorded {
        None => Verdict::Fresh,
        Some(r) => {
            if compare(&r.store, found) != Order::Equal {
                Verdict::OtherStore
            } else if generation < r.generation {
                Verdict::StoreBehind
            } else {
                Verdict::Same
            }
        }
    }
}

/// What an engine records after a `Sync` that returned `returned`: never
/// less than it had.
pub fn record(recorded: u64, returned: u64) -> u64 {
    if returned > recorded {
        returned
    } else {
        recorded
    }
}

/// The places of the layers the store lacks, from its answers to
/// `HasLayers`: `has[i]` is false.
pub fn missing(has: &[bool]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < has.len() {
        if !has[i] {
            out.push(i);
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests;
