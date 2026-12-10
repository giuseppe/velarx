#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# A client of the engine's ImageMount: it asks for the mount of an image,
# attaches the detached mount it gets where it says and runs actions on it.
#
#   image_mount.py SOCKET REFERENCE MOUNTPOINT [--writable DIR] [-- ACTION...]
#
# --writable passes DIR, a directory this process opened, as the place of the
# writable layer (the engine looks `upper` and `work` up beneath it).  The
# mount belongs to the namespaces of the engine, and so does the directory,
# so the process joins them (the namespaces of the user of a rootless engine,
# `velarx unshare`; none to join for a root engine and a root caller) before it
# opens the directory and attaches the mount.  The actions are words, run in
# order:
#
#   ls PATH            the names in the directory, sorted, on one line
#   cat PATH           the content of the file
#   write PATH TEXT    write TEXT to the file: "wrote", or the name of the error
#   shell COMMAND      run the command with sh (between two reads of the mount)
#   expect-error       the call must fail: print its error and exit 0
#
# The mount is detached again at the end.

import ctypes
import errno
import json
import os
import socket
import struct
import subprocess
import sys

SYS_MOVE_MOUNT = 429
MOVE_MOUNT_F_EMPTY_PATH = 4
AT_FDCWD = -100
MNT_DETACH = 2


def connect(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    pid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
    return sock, pid


def call(sock, reference, writable):
    parameters = {"reference": reference}
    fds = []
    if writable is not None:
        parameters["writable"] = 0
        fds.append(writable)
    message = json.dumps(
        {"method": "org.velarx.Engine.ImageMount", "parameters": parameters}
    ).encode() + b"\0"
    socket.send_fds(sock, [message], fds)
    data, got = b"", []
    while b"\0" not in data:
        chunk, more, _, _ = socket.recv_fds(sock, 65536, 8)
        if not chunk:
            raise SystemExit("the engine closed the connection")
        data += chunk
        got += more
    reply = json.loads(data.split(b"\0")[0])
    return reply, got


def join(pid):
    # the user namespace first: it gives the rights over the mount namespace
    for kind in ("user", "mnt"):
        if os.stat(f"/proc/{pid}/ns/{kind}").st_ino == os.stat(f"/proc/self/ns/{kind}").st_ino:
            continue
        fd = os.open(f"/proc/{pid}/ns/{kind}", os.O_RDONLY)
        os.setns(fd)
        os.close(fd)


def attach(mount, where):
    libc = ctypes.CDLL(None, use_errno=True)
    r = libc.syscall(
        SYS_MOVE_MOUNT,
        mount,
        b"",
        AT_FDCWD,
        where.encode(),
        MOVE_MOUNT_F_EMPTY_PATH,
    )
    if r != 0:
        e = ctypes.get_errno()
        raise SystemExit(f"move_mount: {errno.errorcode.get(e, e)}")
    return libc


def run(actions, root):
    while actions:
        action = actions.pop(0)
        if action == "ls":
            print(" ".join(sorted(os.listdir(os.path.join(root, actions.pop(0).lstrip("/"))))))
        elif action == "cat":
            with open(os.path.join(root, actions.pop(0).lstrip("/"))) as f:
                print(f.read().rstrip("\n"))
        elif action == "write":
            name, text = actions.pop(0), actions.pop(0)
            try:
                with open(os.path.join(root, name.lstrip("/")), "w") as f:
                    f.write(text)
                print("wrote")
            except OSError as e:
                print(errno.errorcode.get(e.errno, e.errno))
        elif action == "shell":
            subprocess.run(["sh", "-c", actions.pop(0)], check=True, stdout=sys.stderr)
        else:
            raise SystemExit(f"unknown action {action}")


def main():
    args = sys.argv[1:]
    sock_path, reference, where = args[:3]
    args = args[3:]
    writable = None
    actions = []
    while args:
        a = args.pop(0)
        if a == "--writable":
            writable = args.pop(0)
        elif a == "--":
            actions = args
            break
        else:
            raise SystemExit(f"unknown argument {a}")
    expect_error = bool(actions) and actions[0] == "expect-error"
    sock, pid = connect(sock_path)
    # (the directory is opened in the mount namespace the engine makes the
    # overlay in: a mount of another one cannot be used)
    join(pid)
    dirfd = None if writable is None else os.open(writable, os.O_RDONLY | os.O_DIRECTORY)
    reply, fds = call(sock, reference, dirfd)
    if "error" in reply:
        print(json.dumps(reply["parameters"] if "parameters" in reply else reply["error"]))
        sys.exit(0 if expect_error else 1)
    if expect_error:
        raise SystemExit("the call did not fail")
    if reply["parameters"].get("mount") is None or len(fds) != 1:
        raise SystemExit(f"no mount in the reply: {reply} with {len(fds)} descriptors")
    libc = attach(fds[reply["parameters"]["mount"]], where)
    try:
        run(actions, where)
    finally:
        libc.umount2(where.encode(), MNT_DETACH)


main()
