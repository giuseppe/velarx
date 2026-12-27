#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""The stress of the store (the persistence contract, docs/STORAGE.md).

  db_stress.py rounds    --velarx SH --socket SOCK --root DIR --state DIR ...
  db_stress.py powerloss --velarx SH --socket SOCK --root DIR --state DIR ...

SH is the command line (with its --config), SOCK the socket of the engine
of the configuration, DIR its storage root (the root of the database, the
bundles and the volumes) and the state directory.  Images are pushed to the
registry REGISTRY (--registry, plain HTTP) under a repository of the run.

rounds: several processes in rounds, each with random operations (pulls,
rmi, tags, creates and removals with and without --rm, renames, volumes,
networks, secrets, the collector, system check, ps), commands of their own
and through an engine service that is killed (SIGKILL) and started again;
another process kills commands at random.  After each round, with nothing
running: the database is whole (integrity_check, foreign_key_check), each
row that claims data has it (the bundle of a container, the directory of a
volume, the file of a secret), what a container needs is there, and a
command that opens the store finishes the interrupted removals; system
check finds no damage.  Each round also runs the steps whose answers are
known: what a container needs comes from the fields that are references
only, and stays with the container through a rename.

powerloss (root): the database, the bundles and the volumes are three file
systems, each on a loop device behind dm-log-writes.  Operations run (some
at the same time), and after each one returns all three logs get a mark
(the database first: a data device is never behind the database at a
mark).  Then, for each mark, the three devices are rebuilt from their logs
up to the mark (dm-log-writes logs a write once a flush covers it, or at
once with FUA), which is what a power loss at that instant may leave (every
write not flushed is lost), mounted where they
were, and checked: the invariants above, and every operation that returned
before the mark is there (what it made) or gone (what it removed).
Exit status 1 and the failures on stderr when any check fails."""

import argparse
import json
import os
import random
import signal
import sqlite3
import struct
import subprocess
import sys
import threading
import time

FAILURES = []


def fail(msg):
    FAILURES.append(msg)
    print("FAIL: " + msg, file=sys.stderr, flush=True)


def log(msg):
    print(msg, file=sys.stderr, flush=True)


class Velarx:
    """The command line of the store, of its own or through the engine."""

    def __init__(self, a):
        self.sh, self.sock, self.root, self.state = a.velarx, a.socket, a.root, a.state
        self.lock = threading.Lock()
        self.procs = set()
        self.daemon = None
        self.tally = {}

    def run(self, args, engine=False, check=False, timeout=300):
        cmd = [self.sh] + (["--socket", self.sock] if engine else []) + args
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        with self.lock:
            self.procs.add(p)
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
            fail("timed out: %s" % " ".join(args))
        finally:
            with self.lock:
                self.procs.discard(p)
        groups = ("image", "container", "volume", "network", "secret", "system")
        key = " ".join(args[:2] if args[0] in groups else args[:1])
        with self.lock:
            done = self.tally.setdefault(key, [0, 0])
            done[p.returncode != 0] += 1
        if check and p.returncode != 0:
            raise RuntimeError("%s: %d: %s" % (" ".join(args), p.returncode, err.strip()))
        return p.returncode, out, err

    def kill_one(self, rng):
        with self.lock:
            running = [p for p in self.procs if p.poll() is None]
        if running:
            victim = rng.choice(running)
            try:
                victim.send_signal(signal.SIGKILL)
            except ProcessLookupError:
                pass

    def start_engine(self):
        # (READY=1 on the socket of NOTIFY_SOCKET: no loop of attempts)
        import socket as s
        path = os.path.join(self.state, "db-stress-notify")
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        n = s.socket(s.AF_UNIX, s.SOCK_DGRAM)
        n.bind(path)
        env = dict(os.environ, NOTIFY_SOCKET=path)
        self.daemon = subprocess.Popen([self.sh, "varlink"], env=env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        n.settimeout(120)
        try:
            while b"READY=1" not in n.recv(4096):
                pass
        except OSError as e:
            fail("the engine does not start: %s" % e)
        n.close()
        os.unlink(path)

    def stop_engine(self, kill):
        d, self.daemon = self.daemon, None
        if d is None:
            return
        d.send_signal(signal.SIGKILL if kill else signal.SIGINT)
        try:
            d.wait(60)
        except subprocess.TimeoutExpired:
            d.kill()
            d.wait()


def db_path(root):
    return os.path.join(root, "db.sqlite")


def query(root, sql, args=()):
    c = sqlite3.connect(db_path(root), timeout=60)
    try:
        return c.execute(sql, args).fetchall()
    finally:
        c.close()


def wait_for_monitors(state):
    """Wait for every monitor of the store to end (a pidfd each: no
    polling), so that nothing changes the store while it is checked."""
    import select
    mine = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            cmd = open("/proc/%s/cmdline" % pid, "rb").read().split(b"\0")
        except OSError:
            continue
        # (the pause process of a rootless store lives as long as it)
        if cmd and os.path.basename(cmd[0]).startswith(b"velarx") and \
                b"--pause" not in cmd and any(state.encode() in a for a in cmd):
            try:
                mine.append(os.pidfd_open(int(pid)))
            except OSError:
                pass
    for fd in mine:
        if not select.select([fd], [], [], 120)[0]:
            fail("a process of the store does not end")
        os.close(fd)


def throw_away(config):
    try:
        c = json.loads(config)
    except ValueError:
        return False
    return bool(c.get("auto_remove") or c.get("volatile") or c.get("build_owner"))


def needed(config):
    """The containers a configuration names: the namespaces it joins and
    what it requires (the fields that are references, not every string)."""
    try:
        c = json.loads(config)
    except ValueError:
        return set()
    out = set(c.get("requires") or [])
    opts = c.get("options") or {}
    for v in [c.get("network_mode"), c.get("userns_mode")] + \
            [opts.get(k + "_ns") for k in ("pid", "ipc", "uts", "cgroup")]:
        if isinstance(v, str) and v.startswith("container:"):
            out.add(v[len("container:"):])
    return out


def check_store(root, where, offline=False, removing_volumes=()):
    """The invariants of a store with nothing running on it (and, offline,
    of one whose removal of the volumes removing_volumes is under way)."""
    db = db_path(root)
    if not os.path.exists(db):
        return
    c = sqlite3.connect(db, timeout=60)
    try:
        ok = c.execute("PRAGMA integrity_check").fetchall()
        if ok != [("ok",)]:
            fail("%s: integrity_check: %s" % (where, ok[:5]))
        fk = c.execute("PRAGMA foreign_key_check").fetchall()
        if fk:
            fail("%s: foreign_key_check: %s" % (where, fk[:5]))
        cols = [r[1] for r in c.execute("PRAGMA table_info(containers)")]
        removing = "removing" if "removing" in cols else "0"
        rows = c.execute("SELECT id, name, config, %s FROM containers" % removing).fetchall()
        ids = {r[0] for r in rows}
        names = {r[1]: r[0] for r in rows if r[1]}
        for cid, name, config, going in rows:
            if going or throw_away(config):
                continue
            if not os.path.exists(os.path.join(root, "bundles", cid, "config.json")):
                fail("%s: container %s (%s) has a row and no bundle" % (where, name, cid[:12]))
        if not offline:
            for cid, name, config, going in rows:
                for n in needed(config):
                    if n not in ids and n not in names and \
                            not any(i.startswith(n) for i in ids):
                        fail("%s: container %s needs %s, which is gone" % (where, name, n))
        vols = c.execute("SELECT name, mountpoint FROM volumes").fetchall()
        for name, mp in vols:
            # (a removal moves the directory away before it deletes the row;
            # the next command finishes it)
            if name not in removing_volumes and \
                    mp.startswith(os.path.join(root, "volumes")) and not os.path.isdir(mp):
                fail("%s: volume %s has a row and no directory" % (where, name))
        for sid, name, going in c.execute("SELECT id, name, deleting FROM secrets"):
            if not going and not os.path.exists(os.path.join(root, "secrets", sid)) \
                    and os.path.isdir(os.path.join(root, "secrets")):
                fail("%s: secret %s has a row and no data" % (where, name))
    finally:
        c.close()


def check_after_open(v, where, boot=True):
    """What a command that opens the store finishes, and the check of the
    images and their files.  After a boot (a power loss) the first open
    repaired what a crash leaves: the check is clean.  Without one (killed
    processes) what they left is a leftover that the repair removes: the
    check is clean after it."""
    v.run(["ps", "-a"])
    cols = [r[1] for r in query(v.root, "PRAGMA table_info(containers)")]
    if "removing" in cols:
        left = query(v.root, "SELECT id FROM containers WHERE removing = 1 AND "
                     "(state != 'created' OR started_at IS NOT NULL)")
        if left:
            fail("%s: removals not finished: %s" % (where, [r[0][:12] for r in left]))
    rc, out, err = v.run(["system", "check", "--quick"])
    if rc != 0 and not boot:
        log("%s: what killed processes left: %s" % (where, (out + err).strip()[-800:]))
        v.run(["system", "check", "--quick", "--repair"])
        rc, out, err = v.run(["system", "check", "--quick"])
    if rc != 0:
        fail("%s: system check: %d %s %s" % (where, rc, out.strip()[-800:], err.strip()[-800:]))


# ---------------------------------------------------------------- images


def make_images(v, a, workdir, n):
    """N images of host binaries, each with a file of its own, pushed to
    the registry under a repository of the run, and removed here."""
    import tarfile
    base = os.path.join(workdir, "dbstress-rootfs")
    os.makedirs(base, exist_ok=True)
    tars = []
    shell = "/bin/sh"
    libs = subprocess.run(["ldd", os.path.realpath(shell)], capture_output=True, text=True).stdout
    paths = [os.path.realpath(shell)] + [w for w in libs.split() if w.startswith("/")]
    for i in range(n):
        t = os.path.join(workdir, "dbstress-%d.tar" % i)
        with tarfile.open(t, "w", dereference=True) as tf:
            tf.add(paths[0], arcname="bin/sh")
            for p in paths[1:]:
                tf.add(p, arcname=p.lstrip("/"))
            for d in ("proc", "sys", "dev", "tmp", "etc"):
                ti = tarfile.TarInfo(d)
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            data = ("image %d of run %s\n" % (i, a.run_id)).encode() * (i + 1)
            ti = tarfile.TarInfo("etc/dbstress")
            ti.size = len(data)
            import io
            tf.addfile(ti, io.BytesIO(data))
        tars.append(t)
    refs = []
    for i, t in enumerate(tars):
        local = "localhost/dbstress-%d:1" % i
        v.run(["image", "import", t, local], check=True)
        ref = "%s/dbstress-%s/img%d:1" % (a.registry, a.run_id, i)
        v.run(["image", "push", "--tls-verify=false", local, ref], check=True)
        v.run(["image", "rm", local], check=True)
        refs.append(ref)
    return refs


# ---------------------------------------------------------------- rounds


class Worker:
    def __init__(self, v, refs, n, seed, engine):
        self.v, self.refs, self.n = v, refs, n
        self.rng = random.Random(seed)
        self.engine = engine
        self.k = 0

    def name(self, kind):
        self.k += 1
        return "%s-%d-%d" % (kind, self.n, self.k)

    def mine(self, sql):
        return [r[0] for r in query(self.v.root, sql)]

    def op(self):
        r, v, e = self.rng, self.v, self.engine and self.rng.random() < 0.5
        ref = r.choice(self.refs)
        x = r.random()
        if x < 0.12:
            v.run(["pull", "--tls-verify=false", ref], engine=e)
        elif x < 0.17:
            v.run(["rmi", ref], engine=e)
        elif x < 0.22:
            v.run(["tag", ref, "localhost/" + self.name("t") + ":1"], engine=e)
        elif x < 0.25:
            tags = self.mine("SELECT repository || ':' || tag FROM image_tags "
                             "WHERE repository LIKE 'localhost/t-%'")
            if tags:
                v.run(["untag", r.choice(tags)], engine=e)
        elif x < 0.38:
            args = ["create", "--name", self.name("c"), "--network", "none"]
            if r.random() < 0.3:
                args += ["-v", self.name("cv") + ":/data"]
            v.run(args + [ref, "/bin/sh", "-c", "true"], engine=e)
        elif x < 0.46:
            v.run(["run", "--rm", "--network", "none", ref, "/bin/sh", "-c", "true"], engine=e)
        elif x < 0.52:
            v.run(["run", "-d", "--network", "none", "--name", self.name("d"),
                   ref, "/bin/sh", "-c", "exit 0"], engine=e)
        elif x < 0.58:
            v.run(["ps", "-a"], engine=e)
        elif x < 0.66:
            cs = self.mine("SELECT name FROM containers WHERE name LIKE '%%-%d-%%'" % self.n)
            if cs:
                v.run(["rm", "-f", r.choice(cs)], engine=e)
        elif x < 0.70:
            cs = self.mine("SELECT name FROM containers WHERE name LIKE '%%-%d-%%'" % self.n)
            if cs:
                v.run(["rename", r.choice(cs), self.name("r")], engine=e)
        elif x < 0.74:
            v.run(["volume", "create", self.name("v")], engine=e)
        elif x < 0.77:
            vs = self.mine("SELECT name FROM volumes")
            if vs:
                v.run(["volume", "rm", r.choice(vs)], engine=e)
        elif x < 0.80:
            v.run(["network", "create", self.name("n")], engine=e)
        elif x < 0.82:
            ns = self.mine("SELECT name FROM networks WHERE name LIKE 'n-%'")
            if ns:
                v.run(["network", "rm", r.choice(ns)], engine=e)
        elif x < 0.86:
            path = os.path.join(v.state, "db-stress-secret-%d" % self.n)
            with open(path, "w") as f:
                f.write("s%d" % self.k)
            v.run(["secret", "create", self.name("s"), path], engine=e)
        elif x < 0.89:
            ss = self.mine("SELECT name FROM secrets WHERE deleting = 0")
            if ss:
                v.run(["secret", "rm", r.choice(ss)], engine=e)
        elif x < 0.93:
            v.run(r.choice([["image", "prune", "-a", "-f"], ["container", "prune", "-f"],
                            ["volume", "prune", "-f"], ["system", "prune", "-f"]]), engine=e)
        else:
            v.run(["system", "check", "--quick"], engine=e)


def known_steps(v, ref, rnd):
    """The steps whose answers are known: a dependency comes from the
    fields that are references only (a label that says container:NAME is
    none), and stays with the container through a rename and a new
    container of its old name."""
    a, b = "ka-%d" % rnd, "kb-%d" % rnd
    v.run(["create", "--name", a, "--network", "none", ref, "/bin/sh"], check=True)
    v.run(["create", "--name", b, "--network", "none", "--label", "peer=container:" + a,
           ref, "/bin/sh", "-c", "echo container:" + a], check=True)
    rc, _, err = v.run(["rm", a])
    if rc != 0:
        fail("round %d: rm of %s that nothing needs: %s" % (rnd, a, err.strip()))
    v.run(["rm", "-f", b])
    v.run(["rm", "-f", a])
    v.run(["create", "--name", a, "--network", "none", ref, "/bin/sh"], check=True)
    v.run(["create", "--name", b, "--network", "none", "--requires", a, ref, "/bin/sh"],
          check=True)
    v.run(["rename", a, a + "-old"], check=True)
    v.run(["create", "--name", a, "--network", "none", ref, "/bin/sh"], check=True)
    rc, _, _ = v.run(["rm", a + "-old"])
    if rc == 0:
        fail("round %d: rm of %s-old that %s requires (named %s when it was made)"
             % (rnd, a, b, a))
    rc, _, err = v.run(["rm", a])
    if rc != 0:
        fail("round %d: rm of the new %s that nothing needs: %s" % (rnd, a, err.strip()))
    for c in (b, a + "-old"):
        v.run(["rm", "-f", c])


def rounds(a):
    v = Velarx(a)
    refs = make_images(v, a, a.workdir, a.images)
    rng = random.Random(a.seed)
    for rnd in range(a.rounds):
        log("round %d" % rnd)
        v.run(["pull", "--tls-verify=false", refs[0]], check=True)
        known_steps(v, refs[0], rnd)
        v.start_engine()
        stop = threading.Event()
        workers = [Worker(v, refs, n, rng.random(), True) for n in range(a.workers)]

        def work(w):
            for _ in range(a.ops):
                w.op()

        def killer():
            kr = random.Random(rng.random())
            while not stop.wait(kr.uniform(0.2, 1.5)):
                if kr.random() < 0.15 and v.daemon is not None:
                    v.stop_engine(kill=True)
                    v.start_engine()
                else:
                    v.kill_one(kr)

        ts = [threading.Thread(target=work, args=(w,)) for w in workers]
        k = threading.Thread(target=killer)
        for t in ts + [k]:
            t.start()
        for t in ts:
            t.join()
        stop.set()
        k.join()
        v.stop_engine(kill=rng.random() < 0.5)
        wait_for_monitors(a.state)
        check_store(a.root, "round %d" % rnd)
        check_after_open(v, "round %d" % rnd, boot=False)
        wait_for_monitors(a.state)
        check_store(a.root, "round %d, opened" % rnd)
    log("commands (succeeded, failed or killed): " + ", ".join(
        "%s %d/%d" % (k, ok, ko) for k, (ok, ko) in sorted(v.tally.items())))


# ---------------------------------------------------------------- power loss

LOG_FLUSH, LOG_FUA, LOG_DISCARD, LOG_MARK = 1, 2, 4, 8
MAGIC = 0x6a736677736872


def read_log(path):
    """The entries of a dm-log-writes log: (sector, nr_sectors, flags,
    offset of the data in the log, mark)."""
    with open(path, "rb") as f:
        magic, version, n, sectorsize = struct.unpack("<QQQI", f.read(28))
        if magic != MAGIC:
            raise RuntimeError("%s: not a log of dm-log-writes" % path)
        pos = sectorsize
        out = []
        for _ in range(n):
            f.seek(pos)
            head = f.read(sectorsize)
            sector, nr, flags, dlen = struct.unpack("<QQQQ", head[:32])
            pos += sectorsize
            mark = None
            if flags & LOG_MARK:
                mark = head[32:32 + dlen].split(b"\0")[0].decode()
                out.append((0, 0, flags, 0, mark))
                continue
            if flags & LOG_DISCARD or nr == 0:
                out.append((sector, nr, flags, 0, None))
                continue
            out.append((sector, nr, flags, pos, None))
            pos += nr * sectorsize
        return out, sectorsize


class Replay:
    """A device rebuilt from its log, entry by entry, forward."""

    def __init__(self, logpath, image, size):
        self.entries, self.ss = read_log(logpath)
        self.log = open(logpath, "rb")
        self.image = image
        with open(image, "wb") as f:
            f.truncate(size)
        self.dev = open(image, "r+b")
        self.at = 0
        self.marks = {e[4]: i for i, e in enumerate(self.entries) if e[4] is not None}

    def upto(self, mark):
        """The entries of the state at MARK: dm-log-writes logs a write
        when a flush covers it (or at once with FUA), so what is before a
        mark in the log is what a power loss at the mark keeps, and no
        write that no flush covered by then."""
        return self.marks[mark]

    def advance(self, upto):
        for sector, nr, flags, off, mark in self.entries[self.at:upto]:
            if mark is not None:
                continue
            self.dev.seek(sector * self.ss)
            if flags & LOG_DISCARD:
                self.dev.write(b"\0" * (nr * self.ss))
            elif nr:
                self.log.seek(off)
                self.dev.write(self.log.read(nr * self.ss))
        self.dev.flush()
        self.at = max(self.at, upto)


def release(points):
    """End the processes of the store that use the file systems at POINTS
    (the services a command started, which outlive it), so that they can be
    unmounted: TERM, then KILL after a minute."""
    import select
    for sig in (signal.SIGTERM, signal.SIGKILL):
        pids = set()
        for p in points:
            out = subprocess.run(["fuser", "-m", p], capture_output=True, text=True).stdout
            pids |= {int(x) for x in out.split() if x.isdigit() and int(x) != os.getpid()}
        fds = []
        for pid in pids:
            try:
                fds.append(os.pidfd_open(pid))
                os.kill(pid, sig)
            except OSError:
                pass
        for fd in fds:
            select.select([fd], [], [], 60)
            os.close(fd)
        if not pids:
            return


def umount(points):
    release(points)
    for p in points:
        r = subprocess.run(["umount", p], capture_output=True, text=True)
        if r.returncode != 0 and os.path.ismount(p):
            raise RuntimeError("umount %s: %s" % (p, r.stderr.strip()))


def sh(*cmd, **kw):
    return subprocess.run(list(cmd), check=True, capture_output=True, text=True, **kw).stdout.strip()


class Devices:
    """Three file systems on loop devices behind dm-log-writes, mounted at
    the database root, the bundles and the volumes."""

    SIZES = {"db": 768 << 20, "bundles": 256 << 20, "volumes": 128 << 20}

    def __init__(self, a):
        self.a, self.dir = a, os.path.join(a.workdir, "powerloss")
        os.makedirs(self.dir, exist_ok=True)
        self.points = {"db": a.root, "bundles": os.path.join(a.root, "bundles"),
                       "volumes": os.path.join(a.root, "volumes")}
        self.loops, self.dm = [], []

    def name(self, k):
        return "velarx-dbstress-%d-%s" % (os.getpid(), k)

    def up(self):
        for k, size in self.SIZES.items():
            data, logf = os.path.join(self.dir, k + ".img"), os.path.join(self.dir, k + ".log")
            for f, s in ((data, size), (logf, size * 4)):
                with open(f, "wb") as fh:
                    fh.truncate(s)
            dl = sh("losetup", "--find", "--show", data)
            ll = sh("losetup", "--find", "--show", logf)
            self.loops += [dl, ll]
            sh("dmsetup", "create", self.name(k), "--table",
               "0 %d log-writes %s %s" % (size // 512, dl, ll))
            self.dm.append(self.name(k))
            dev = "/dev/mapper/" + self.name(k)
            sh("mkfs.ext4", "-q", "-F", dev)
        for k in ("db", "bundles", "volumes"):
            os.makedirs(self.points[k], exist_ok=True)
            sh("mount", "/dev/mapper/" + self.name(k), self.points[k])
            # (no directory of the store that it did not make)
            os.rmdir(os.path.join(self.points[k], "lost+found"))
        os.sync()
        self.mark("start")

    def mark(self, label):
        for k in ("db", "bundles", "volumes"):
            sh("dmsetup", "message", self.name(k), "0", "mark", label)

    def down(self):
        umount([self.points[k] for k in ("volumes", "bundles", "db") if
                os.path.ismount(self.points[k])])
        # (the logs have the last writes once their devices are gone)
        for d in self.dm:
            r = subprocess.run(["dmsetup", "remove", "--retry", d], capture_output=True, text=True)
            if r.returncode != 0:
                fail("dmsetup remove %s: %s" % (d, r.stderr.strip()))
        for l in self.loops:
            subprocess.run(["losetup", "-d", l], capture_output=True)
        self.dm, self.loops = [], []


def powerloss(a):
    v = Velarx(a)
    devs = Devices(a)
    expect = []  # (mark, what, present)
    try:
        devs.up()
        refs = make_images(v, a, a.workdir, 2)
        rng = random.Random(a.seed)
        n = [0]
        mlock = threading.Lock()

        def done(label, checks):
            with mlock:
                n[0] += 1
                m = "op-%d-%s" % (n[0], label)
                devs.mark(m)
                expect.append((m, checks))

        def ok(args, changes=()):
            # (while it runs, what it changes may be either way: a cut in
            # that time expects nothing of it)
            if changes:
                done("begin", [(what, None) for what in changes])
            t0 = time.monotonic()
            rc, out, err = v.run(args)
            if time.monotonic() - t0 > 10:
                log("(%s took %.1f s)" % (" ".join(args), time.monotonic() - t0))
            if rc != 0:
                log("(%s: %s)" % (" ".join(args), err.strip()[-300:]))
            return rc == 0

        def tag(t):
            return ("tag", t)

        def seq(w):
            r = random.Random(rng.random())
            for i in range(a.ops):
                k = "%d-%d" % (w, i)
                x = r.random()
                if x < 0.15 and ok(["pull", "--tls-verify=false", refs[w % 2]],
                                   [tag(refs[w % 2])]):
                    done("pull", [(tag(refs[w % 2]), True)])
                elif x < 0.3 and ok(["tag", refs[w % 2], "localhost/pt-%s:1" % k],
                                    [tag("localhost/pt-%s:1" % k)]):
                    done("tag", [(tag("localhost/pt-%s:1" % k), True)])
                elif x < 0.45 and ok(["create", "--name", "pc-" + k, "--network", "none",
                                      "-v", "pcv-%s:/d" % k, refs[w % 2], "/bin/sh"],
                                     [("container", "pc-" + k), ("volume", "pcv-" + k)]):
                    done("create", [(("container", "pc-" + k), True),
                                    (("volume", "pcv-" + k), True)])
                    if r.random() < 0.5 and ok(["rm", "pc-" + k], [("container", "pc-" + k)]):
                        done("rm", [(("container", "pc-" + k), False)])
                    elif r.random() < 0.5 and ok(["rename", "pc-" + k, "pr-" + k],
                                                 [("container", "pc-" + k),
                                                  ("container", "pr-" + k)]):
                        done("rename", [(("container", "pc-" + k), False),
                                        (("container", "pr-" + k), True)])
                elif x < 0.55 and ok(["volume", "create", "pv-" + k], [("volume", "pv-" + k)]):
                    done("volume", [(("volume", "pv-" + k), True)])
                    if r.random() < 0.5 and ok(["volume", "rm", "pv-" + k],
                                               [("volume", "pv-" + k)]):
                        done("volume-rm", [(("volume", "pv-" + k), False)])
                elif x < 0.65 and ok(["network", "create", "pn-" + k],
                                     [("network", "pn-" + k)]):
                    done("network", [(("network", "pn-" + k), True)])
                    if r.random() < 0.5 and ok(["network", "rm", "pn-" + k],
                                               [("network", "pn-" + k)]):
                        done("network-rm", [(("network", "pn-" + k), False)])
                elif x < 0.75:
                    p = os.path.join(a.workdir, "ps-" + k)
                    with open(p, "w") as f:
                        f.write(k)
                    if ok(["secret", "create", "ps-" + k, p], [("secret", "ps-" + k)]):
                        done("secret", [(("secret", "ps-" + k), True)])
                        if r.random() < 0.5 and ok(["secret", "rm", "ps-" + k],
                                                   [("secret", "ps-" + k)]):
                            done("secret-rm", [(("secret", "ps-" + k), False)])
                elif x < 0.85:
                    ok(["run", "--rm", "--network", "none", refs[w % 2], "/bin/sh", "-c", "true"])
                    done("run-rm", [])
                else:
                    ok(["ps", "-a"])
                    done("ps", [])

        ts = [threading.Thread(target=seq, args=(w,)) for w in range(a.workers)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        wait_for_monitors(a.state)
        # (the end of the run, synced: a replay of all of it is the store)
        os.sync()
        devs.mark("end")
    finally:
        devs.down()
    replay_and_check(a, v, devs, expect)


def present(root, what):
    kind, key = what
    if kind == "tag":
        repo, _, t = key.rpartition(":")
        return bool(query(root, "SELECT 1 FROM image_tags WHERE repository = ? AND tag = ?",
                          (repo, t)))
    if kind == "container":
        cols = [r[1] for r in query(root, "PRAGMA table_info(containers)")]
        going = " AND removing = 0" if "removing" in cols else ""
        return bool(query(root, "SELECT 1 FROM containers WHERE name = ?" + going, (key,)))
    if kind == "volume":
        return bool(query(root, "SELECT 1 FROM volumes WHERE name = ?", (key,)))
    if kind == "network":
        return bool(query(root, "SELECT 1 FROM networks WHERE name = ?", (key,)))
    if kind == "secret":
        return bool(query(root, "SELECT 1 FROM secrets WHERE name = ? AND deleting = 0", (key,)))
    raise ValueError(kind)


def replay_and_check(a, v, devs, expect):
    rdir = os.path.join(devs.dir, "replay")
    os.makedirs(rdir, exist_ok=True)
    reps = {k: Replay(os.path.join(devs.dir, k + ".log"), os.path.join(rdir, k + ".img"), s)
            for k, s in Devices.SIZES.items()}
    # (the whole log is the device: the replay is checked against it)
    marks = [m for m, _ in expect]
    rng = random.Random(a.seed)
    chosen = sorted(set(rng.sample(range(len(marks)), min(a.points, len(marks)))),
                    key=lambda i: i) if marks else []
    states = {}
    for i in chosen:
        m = marks[i]
        log("power loss at %s" % m)
        loops = []
        try:
            for k, r in reps.items():
                r.advance(r.upto(m))
                cut = os.path.join(rdir, "%s.%d.cut" % (k, i))
                sh("cp", "--sparse=always", r.image, cut)
                loops.append(sh("losetup", "--find", "--show", cut))
            for k, l in zip(reps, loops):
                sh("mount", l, devs.points[k])
            # (the state directory is a tmpfs a boot empties)
            subprocess.run(["rm", "-rf", a.state])
            os.makedirs(a.state, exist_ok=True)
            where = "power loss at %s" % m
            settled = {}
            for _, checks in expect[:i + 1]:
                for what, want in checks:
                    # (only the last word on a name counts)
                    states[what] = want
                    if want is not None:
                        settled[what] = want
            # (there, and changing: a removal.  The mark of the volumes is
            # taken after that of the database, and may see its first step)
            removing = {key for (kind, key), want in states.items()
                        if kind == "volume" and want is None and settled.get((kind, key))}
            check_store(a.root, where, offline=True, removing_volumes=removing)
            for what, want in states.items():
                if want is not None and present(a.root, what) != want:
                    row = ""
                    if what[0] == "container":
                        cols = [r[1] for r in query(a.root, "PRAGMA table_info(containers)")]
                        going = ", removing" if "removing" in cols else ""
                        row = " (%s)" % query(a.root, "SELECT id, state%s FROM containers"
                                                      " WHERE name = ?" % going, (what[1],))
                    fail("%s: %s %s should be %s%s" % (where, what[0], what[1],
                                                       "there" if want else "gone", row))
            check_after_open(v, where)
            wait_for_monitors(a.state)
            check_store(a.root, where + ", opened")
            states.clear()
        finally:
            umount([devs.points[k] for k in ("volumes", "bundles", "db")
                    if os.path.ismount(devs.points[k])])
            for l in loops:
                subprocess.run(["losetup", "-d", l], capture_output=True)
            for k in reps:
                os.unlink(os.path.join(rdir, "%s.%d.cut" % (k, i)))
    for k, r in reps.items():
        r.advance(len(r.entries))
        same = subprocess.run(["cmp", "-s", r.image, os.path.join(devs.dir, k + ".img")])
        if same.returncode != 0:
            fail("the replay of the log of %s is not the device" % k)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["rounds", "powerloss"])
    p.add_argument("--velarx", required=True)
    p.add_argument("--socket", required=True)
    p.add_argument("--root", required=True)
    p.add_argument("--state", required=True)
    p.add_argument("--workdir", required=True)
    p.add_argument("--registry", default=os.environ.get("E2E_REGISTRY", "localhost:5000"))
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--ops", type=int, default=25)
    p.add_argument("--images", type=int, default=3)
    p.add_argument("--points", type=int, default=12)
    p.add_argument("--seed", type=int, default=int(os.environ.get("DB_STRESS_SEED", "0")) or None)
    a = p.parse_args()
    if a.seed is None:
        a.seed = random.SystemRandom().randrange(1 << 30)
    a.run_id = "%d-%d" % (os.getpid(), a.seed)
    log("seed %d (DB_STRESS_SEED)" % a.seed)
    (rounds if a.mode == "rounds" else powerloss)(a)
    if FAILURES:
        log("%d failure(s), seed %d" % (len(FAILURES), a.seed))
        sys.exit(1)
    print("ok")


if __name__ == "__main__":
    main()
