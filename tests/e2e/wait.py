#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Waits of the end to end tests that an event ends, with no loop of sleeps.

  wait.py ready SOCKET LIMIT   bind the datagram socket SOCKET and print
                               "bound"; read the pid of the process from
                               stdin; then print "ready" when it notifies
                               READY=1 on SOCKET (sd_notify), exit 1 when
                               it ends first or after LIMIT seconds
  wait.py path PATH LIMIT [PID]
                               until PATH exists (inotify on its directory);
                               with PID, fail as soon as that process ends
  wait.py glob PATTERN LIMIT   until a file of the directory of PATTERN
                               matches it
  wait.py gone PATH LIMIT      until PATH does not exist (inotify on its directory)
  wait.py exit PID LIMIT       until the process PID has ended (a pidfd)
  wait.py pause RUN LIMIT      stop the pause process of the rootless
                               namespaces recorded in the run directory RUN
                               (`RUN/ns/pair`: SIGTERM through its pidfd,
                               when it has the recorded start time) and
                               wait until it has ended; nothing to do when
                               none is recorded or it is gone
  wait.py monitors DIR LIMIT   kill the monitors of the stores whose run
                               directories are below DIR (the processes that
                               hold the lock of a `mon/ID/monitor.lock` there,
                               also of one that is removed by now: a
                               `velarx-monitor`, a `velarx run --no-monitor`)
                               with every process below them, which has their
                               containers, and wait until they have ended
  wait.py group PGID LIMIT     until no process of the group PGID is left
  wait.py line FILE REGEX LIMIT [COUNT]
                               until COUNT (default 1) lines of FILE match
                               REGEX (inotify on the file, which may not
                               exist yet)
  wait.py content FILE REGEX LIMIT
                               until FILE, read as a whole, matches REGEX
                               (cgroup.events: its changes are notified)
  wait.py signals [--user] LIMIT
                               print "subscribed" once subscribed to the
                               signals of the manager, then a line for each
                               batch of them (a unit changed, was removed),
                               until LIMIT
  wait.py unit [--user] UNIT STATE LIMIT
                               until the ActiveState of the systemd unit
                               UNIT is STATE (a connection to the private
                               socket of the manager, as systemctl's, which
                               is sent every change of a unit)

LIMIT is an upper bound, not a delay; the exit status is 0 when the event
came and 1 when the limit passed (with what was waited for, and what was
seen, on stderr); 2 for arguments that name nothing to wait for.
"""
import ctypes, ctypes.util, fcntl, os, re, select, signal, socket, struct, sys, time

IN_MODIFY, IN_CREATE, IN_MOVED_TO, IN_CLOSE_WRITE, IN_DELETE, IN_MOVED_FROM = 0x2, 0x100, 0x80, 0x8, 0x200, 0x40
libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)


def timed_out(what, limit, seen=None):
    """Say on stderr what did not come within LIMIT seconds (and the end of
    what was seen instead): the output of the failed test shows it."""
    print("wait.py: %s within %g s" % (what, limit), file=sys.stderr)
    if seen:
        for l in seen.splitlines()[-5:]:
            print("wait.py:   %s" % l, file=sys.stderr)
    return 1


def tail(file):
    try:
        with open(file, "rb") as f:
            return f.read()[-2000:].decode(errors="replace")
    except OSError as e:
        return str(e)


def inotify(path, mask):
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0 or libc.inotify_add_watch(fd, os.fsencode(path), mask) < 0:
        raise OSError(ctypes.get_errno(), "inotify " + path)
    return fd


def drain(fd):
    try:
        while os.read(fd, 4096):
            pass
    except BlockingIOError:
        pass


def wait_fd(fd, deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        return False
    r, _, _ = select.select([fd], [], [], left)
    return bool(r)


def ready(sock_path, limit):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    s.bind(sock_path)
    print("bound", flush=True)
    # (the pid of the process that was started, on stdin: when it ends
    # without READY=1 the wait ends too, not at the limit)
    pid = sys.stdin.readline().strip()
    try:
        pidfd = os.pidfd_open(int(pid))
    except (ProcessLookupError, ValueError):
        pidfd = None
    deadline = time.monotonic() + limit
    ended = pidfd is None
    while True:
        if ended:
            r = select.select([s], [], [], 0)[0]
        else:
            r = select.select([s, pidfd], [], [], max(deadline - time.monotonic(), 0))[0]
        if s in r:
            if b"READY=1" in s.recv(4096):
                print("ready", flush=True)
                return 0
        elif ended:
            print("wait.py: the process %s ended without READY=1 on %s" % (pid, sock_path), file=sys.stderr)
            return 1
        elif not r:
            return timed_out("no READY=1 on " + sock_path, limit)
        else:
            # (it ended: what it sent before is still read)
            ended = True


def path(p, limit, pid=None):
    p = os.path.abspath(p)
    deadline = time.monotonic() + limit
    pidfd = None
    if pid is not None:
        try:
            pidfd = os.pidfd_open(int(pid))
        except ProcessLookupError:
            pass
    try:
        while True:
            # (the nearest directory above that exists: a directory the daemon makes
            # is a creation too; watched before it is looked at, no creation is lost)
            above = os.path.dirname(p)
            while not os.path.isdir(above):
                above = os.path.dirname(above)
            fd = inotify(above, IN_CREATE | IN_MOVED_TO)
            try:
                if os.path.lexists(p):
                    return 0
                if pid is not None and (pidfd is None or select.select([pidfd], [], [], 0)[0]):
                    print("wait.py: the process %s ended before %s came" % (pid, p), file=sys.stderr)
                    return 1
                left = deadline - time.monotonic()
                fds = [fd] + ([pidfd] if pidfd is not None else [])
                if left <= 0 or not select.select(fds, [], [], left)[0]:
                    return timed_out("no " + p, limit)
                drain(fd)
            finally:
                os.close(fd)
    finally:
        if pidfd is not None:
            os.close(pidfd)


def glob_(pattern, limit):
    import glob
    d = os.path.dirname(os.path.abspath(pattern))
    fd = inotify(d, IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE)
    deadline = time.monotonic() + limit
    try:
        while not glob.glob(pattern):
            if not wait_fd(fd, deadline):
                return timed_out("nothing matches " + pattern, limit)
            drain(fd)
        return 0
    finally:
        os.close(fd)


def gone(p, limit):
    p = os.path.abspath(p)
    fd = inotify(os.path.dirname(p), IN_DELETE | IN_MOVED_FROM)
    deadline = time.monotonic() + limit
    try:
        while os.path.lexists(p):
            if not wait_fd(fd, deadline):
                return timed_out(p + " is still there", limit)
            drain(fd)
        return 0
    finally:
        os.close(fd)


def process_exit(pid, limit):
    # (no pid, or 0, is a bug of the caller: a wait for it would pass for nothing)
    if not pid.isdigit() or int(pid) == 0:
        print("wait.py: no process to wait for: %r" % pid, file=sys.stderr)
        return 2
    try:
        fd = os.pidfd_open(int(pid))
    except ProcessLookupError:
        return 0
    if wait_fd(fd, time.monotonic() + limit):
        return 0
    try:
        with open("/proc/%s/cmdline" % pid, "rb") as f:
            cmd = f.read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        cmd = ""
    return timed_out("the process %s (%s) did not end" % (pid, cmd.strip()), limit)


def stop_pause(run, limit):
    try:
        with open(os.path.join(run, "ns", "pair")) as f:
            fields = [l.split() for l in f if l.startswith("pause ")][0]
    except (OSError, IndexError):
        return 0
    pid, start = int(fields[1]), fields[2]
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return 0
    # (opened first, then its start time: a pid given again is another
    # process, never the one signalled)
    try:
        with open("/proc/%d/stat" % pid) as f:
            started = f.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return 0
    if started != start:
        return 0
    try:
        signal.pidfd_send_signal(fd, signal.SIGTERM)
    except ProcessLookupError:
        return 0
    if wait_fd(fd, time.monotonic() + limit):
        return 0
    return timed_out("the pause process %d of %s did not end" % (pid, run), limit)


def group(pgid, limit):
    deadline = time.monotonic() + limit
    while True:
        members = []
        for d in os.listdir("/proc"):
            if d.isdigit():
                try:
                    with open("/proc/%s/stat" % d) as f:
                        rest = f.read().rsplit(")", 1)[1].split()
                    if int(rest[2]) == int(pgid) and rest[0] != "Z":
                        members.append(int(d))
                except (OSError, IndexError, ValueError):
                    pass
        if not members:
            return 0
        try:
            fd = os.pidfd_open(members[0])
        except ProcessLookupError:
            continue
        if not wait_fd(fd, deadline):
            return timed_out("the process group %s still has %s" % (pgid, members), limit)
        os.close(fd)


def line(file, regex, limit, count=1):
    file = os.path.abspath(file)
    rx = re.compile(regex)
    fd = inotify(os.path.dirname(file), IN_MODIFY | IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE)
    deadline = time.monotonic() + limit
    offset = 0
    pending = b""
    seen = 0
    while True:
        try:
            with open(file, "rb") as f:
                f.seek(offset)
                data = f.read()
                offset += len(data)
        except FileNotFoundError:
            data = b""
        pending += data
        *lines, pending = pending.split(b"\n")
        seen += sum(1 for l in lines if rx.search(l.decode(errors="replace")))
        if seen >= count:
            return 0
        if not wait_fd(fd, deadline):
            return timed_out("%d of %d lines of %s match %r" % (seen, count, file, regex), limit, tail(file))
        drain(fd)


def content(file, regex, limit):
    """Until FILE as a whole matches REGEX (a file of a pseudo file system,
    such as cgroup.events, is read again from its start)."""
    file = os.path.abspath(file)
    rx = re.compile(regex, re.M)
    fd = inotify(os.path.dirname(file), IN_MODIFY | IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE)
    deadline = time.monotonic() + limit
    while True:
        try:
            with open(file, "rb") as f:
                if rx.search(f.read().decode(errors="replace")):
                    return 0
        except FileNotFoundError:
            pass
        if not wait_fd(fd, deadline):
            return timed_out("%s does not match %r" % (file, regex), limit, tail(file))
        drain(fd)


def manager(user):
    """A connection to the private socket of the manager (that of the user
    with USER), subscribed to its signals: the library, the connection and
    the destination and path of the manager; None when there is none."""
    sd = ctypes.CDLL(ctypes.util.find_library("systemd"), use_errno=True)
    for f in ("sd_bus_new", "sd_bus_set_address", "sd_bus_start", "sd_bus_path_encode",
              "sd_bus_get_property_string", "sd_bus_wait", "sd_bus_process", "sd_bus_call_method"):
        getattr(sd, f).restype = ctypes.c_int
    sd.sd_bus_wait.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    sd.sd_bus_process.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    run = os.environ.get("XDG_RUNTIME_DIR", "/run/user/%d" % os.getuid()) if user else "/run"
    bus = ctypes.c_void_p()
    if (sd.sd_bus_new(ctypes.byref(bus)) < 0
            or sd.sd_bus_set_address(bus, b"unix:path=" + os.fsencode(run) + b"/systemd/private") < 0
            or sd.sd_bus_start(bus) < 0):
        print("wait.py: no connection to the manager of %s" % run, file=sys.stderr)
        return None
    dest, mgr = b"org.freedesktop.systemd1", b"/org/freedesktop/systemd1"
    # (the manager sends a direct connection every change; this one asks
    # for them all the same)
    if sd.sd_bus_call_method(bus, dest, mgr, b"org.freedesktop.systemd1.Manager",
                             b"Subscribe", None, None, b"") < 0:
        print("wait.py: the manager of %s refused a subscription" % run, file=sys.stderr)
        return None
    return sd, bus, dest, mgr


def signals(args):
    user = args[0] == "--user"
    limit = float(args[-1])
    m = manager(user)
    if m is None:
        return 2
    sd, bus, _, _ = m
    print("subscribed", flush=True)
    deadline = time.monotonic() + limit
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return 1
        # (0 is no error: what came during the Subscribe is queued already)
        if sd.sd_bus_wait(bus, int(left * 1e6)) < 0:
            print("wait.py: no message from the manager", file=sys.stderr)
            return 2
        n = 0
        while sd.sd_bus_process(bus, None) > 0:
            n += 1
        if n:
            try:
                print("signal", flush=True)
            except BrokenPipeError:
                return 0


def unit(args):
    user = args[0] == "--user"
    name, state, limit = args[1:] if user else args
    limit = float(limit)
    # (a name of no unit type is a service's, as for systemctl)
    types = ("service", "socket", "target", "device", "mount", "automount", "swap",
             "timer", "path", "slice", "scope")
    if name.rsplit(".", 1)[-1] not in types:
        name += ".service"
    m = manager(user)
    if m is None:
        return 2
    sd, bus, dest, mgr = m
    libc.free.argtypes = [ctypes.c_void_p]
    path = ctypes.c_char_p()
    if sd.sd_bus_path_encode(mgr + b"/unit", name.encode(), ctypes.byref(path)) < 0:
        return 2
    deadline = time.monotonic() + limit
    seen = ""
    while True:
        out = ctypes.c_void_p()
        if sd.sd_bus_get_property_string(bus, dest, path, b"org.freedesktop.systemd1.Unit",
                                         b"ActiveState", None, ctypes.byref(out)) >= 0:
            seen = ctypes.cast(out, ctypes.c_char_p).value.decode()
            libc.free(out)
            if seen == state:
                return 0
        left = deadline - time.monotonic()
        if left <= 0:
            return timed_out("the unit %s is %s, not %s," % (name, seen, state), limit)
        # (until a message comes: a signal of a change, then each is taken)
        sd.sd_bus_wait(bus, int(left * 1e6))
        while sd.sd_bus_process(bus, None) > 0:
            pass


def holds_monitor_lock(pid, below):
    """Whether the process PID holds the lock of a monitor of a store below
    BELOW: a `velarx-monitor`, or a `velarx run --no-monitor`, which is the
    monitor of its container itself.  A process that only has the file open
    (it asks whether a monitor lives) holds none."""
    try:
        fds = os.listdir("/proc/%d/fd" % pid)
    except OSError:
        return False
    for fd in fds:
        # (a descriptor may be closed meanwhile: the others are still looked
        # at.  It may also be reused: the file is pinned, and the lock must
        # be on the pinned file, never on one that took the descriptor)
        try:
            pinned = os.open("/proc/%d/fd/%s" % (pid, fd), os.O_PATH)
        except OSError:
            continue
        try:
            target = os.readlink("/proc/self/fd/%d" % pinned).removesuffix(" (deleted)")
            if not (target.startswith(below) and re.search(r"/mon/[^/]+/monitor\.lock$", target)):
                continue
            # (the owner of the lock of the pinned file itself, as the kernel
            # says it; closing this descriptor releases no lock of the owner's)
            with open("/proc/self/fd/%d" % pinned, "rb") as f:
                want = struct.pack("hhqqi4x", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0)
                kind, _, _, _, owner = struct.unpack("hhqqi4x", fcntl.fcntl(f, fcntl.F_GETLK, want))
            if kind == fcntl.F_WRLCK and owner == pid:
                return True
        except OSError:
            pass
        finally:
            os.close(pinned)
    return False


def parent_of(pid):
    """The parent of the process PID, None when it is gone."""
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            return int(f.read().rsplit(b")", 1)[1].split()[1])
    except (OSError, IndexError):
        return None


def stop_monitors(directory, limit):
    below = os.path.realpath(directory) + "/"
    held = {}  # pid: pidfd

    def ended(fd):
        return bool(select.select([fd], [], [], 0)[0])

    def stop(pid, ours):
        """Stop the process PID when OURS() says it is one to kill."""
        try:
            fd = os.pidfd_open(pid)
        except ProcessLookupError:
            return False
        # (the pidfd first, then the check, then that the process still
        # lives: what was checked is the process of the pidfd, never one
        # that took the pid meanwhile)
        if ours() and not ended(fd):
            try:
                signal.pidfd_send_signal(fd, signal.SIGSTOP)
                held[pid] = fd
                return True
            except ProcessLookupError:
                pass
        os.close(fd)
        return False

    for pid in [int(d) for d in os.listdir("/proc") if d.isdigit()]:
        stop(pid, lambda: holds_monitor_lock(pid, below))
    # (what is below them: the OCI runtime and the containers, whose parent
    # a monitor becomes; no cgroup is needed, which a container may not have.
    # A stopped process forks no more and a stopped monitor restarts none:
    # again until none is new)
    passed = set()  # ended, or no longer below: not looked at again

    def below_held(pid):
        parent = parent_of(pid)
        return parent in held and not ended(held[parent])

    while True:
        new = [d for d in os.listdir("/proc") if d.isdigit()]
        new = [p for p in map(int, new)
               if p not in held and p not in passed and parent_of(p) in held]
        if not new:
            break
        for pid in new:
            if not stop(pid, lambda: below_held(pid)):
                passed.add(pid)
    for fd in held.values():
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + limit
    for pid, fd in held.items():
        if not select.select([fd], [], [], max(deadline - time.monotonic(), 0))[0]:
            return timed_out("the process %d of a monitor of %s did not end" % (pid, directory), limit)
    return 0


def main(argv):
    cmd = argv[1]
    if cmd == "ready":
        return ready(argv[2], float(argv[3]))
    if cmd == "path":
        return path(argv[2], float(argv[3]), argv[4] if len(argv) > 4 else None)
    if cmd == "glob":
        return glob_(argv[2], float(argv[3]))
    if cmd == "gone":
        return gone(argv[2], float(argv[3]))
    if cmd == "exit":
        return process_exit(argv[2], float(argv[3]))
    if cmd == "pause":
        return stop_pause(argv[2], float(argv[3]))
    if cmd == "monitors":
        return stop_monitors(argv[2], float(argv[3]))
    if cmd == "group":
        return group(argv[2], float(argv[3]))
    if cmd == "line":
        return line(argv[2], argv[3], float(argv[4]), int(argv[5]) if len(argv) > 5 else 1)
    if cmd == "content":
        return content(argv[2], argv[3], float(argv[4]))
    if cmd == "unit":
        return unit(argv[2:])
    if cmd == "signals":
        return signals(argv[2:])
    sys.exit(__doc__)


sys.exit(main(sys.argv))
