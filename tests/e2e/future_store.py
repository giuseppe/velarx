#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""A store that speaks the next version of org.velarx.Storage.

  future_store.py REAL fd3          serve the connection that is descriptor 3
                                    (what `[[store]] kind = "command"` starts)
  future_store.py REAL PATH         serve the socket PATH (`kind = "socket"`);
                                    PATH appears when it is listening

It answers every call as the store listening on the socket REAL answers
GetInfo, with `proto` one more: a store the engine refuses at its start.
"""
import json, os, socket, sys


def message(conn):
    data = b""
    while not data.endswith(b"\0"):
        chunk = conn.recv(65536)
        if not chunk:
            return None
        data += chunk
    return data[:-1]


def serve(conn, reply):
    with conn:
        while message(conn) is not None:
            conn.sendall(reply)


real, where = sys.argv[1:]
with socket.socket(socket.AF_UNIX) as c:
    c.connect(real)
    c.sendall(b'{"method":"org.velarx.Storage.GetInfo","parameters":{}}\0')
    info = json.loads(message(c))
info["parameters"]["proto"] += 1
reply = json.dumps(info).encode() + b"\0"

if where == "fd3":
    serve(socket.socket(fileno=3), reply)
else:
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(where + ".new")
    listener.listen()
    os.rename(where + ".new", where)
    while True:
        serve(listener.accept()[0], reply)
