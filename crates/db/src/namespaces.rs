// SPDX-License-Identifier: Apache-2.0
//! The namespaces of a boot in the store's database.
//!
//! `namespaces`, `holders` and `holder_fds` are keyed by the boot (`boot_id`): the rows of
//! another boot describe namespaces that are gone, are never read and are
//! forgotten by the first write of the next boot.  The SQL on them is in
//! `velarx_nsid::store`; what is here is the schema.  The processes that join
//! the namespaces of the rootless user write them before they have a thread,
//! with [`crate::volatile::open`]: they need no durability.

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS namespaces (
    boot_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'mnt', 'net', 'pid', 'ipc', 'uts', 'cgroup', 'time')),
    dev INTEGER NOT NULL,
    ino INTEGER NOT NULL,
    handle_type INTEGER,
    mount_id INTEGER,
    handle BLOB,
    PRIMARY KEY (boot_id, scope, kind)
);

CREATE TABLE IF NOT EXISTS holders (
    boot_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    pid INTEGER NOT NULL,
    start INTEGER NOT NULL,
    role TEXT NOT NULL,
    PRIMARY KEY (boot_id, scope, pid, start)
);

CREATE TABLE IF NOT EXISTS holder_fds (
    boot_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    pid INTEGER NOT NULL,
    start INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'mnt', 'net', 'pid', 'ipc', 'uts', 'cgroup', 'time')),
    fd INTEGER NOT NULL,
    PRIMARY KEY (boot_id, scope, pid, start, kind)
);

-- the number of changes of `namespaces`: a process that holds namespaces
-- looks at their records again only when it moved
CREATE TABLE IF NOT EXISTS namespace_changes (n INTEGER NOT NULL);
INSERT INTO namespace_changes (n) VALUES (0);
CREATE TRIGGER namespaces_inserted AFTER INSERT ON namespaces
    BEGIN UPDATE namespace_changes SET n = n + 1; END;
CREATE TRIGGER namespaces_deleted AFTER DELETE ON namespaces
    BEGIN UPDATE namespace_changes SET n = n + 1; END;
CREATE TRIGGER namespaces_updated AFTER UPDATE ON namespaces
    BEGIN UPDATE namespace_changes SET n = n + 1; END;
";
