// SPDX-License-Identifier: Apache-2.0
//! The streams of the monitor: the clients of the attach socket, their
//! input and output, the output of the container and its stdin.

use super::*;

impl Monitor {
    pub(super) fn add_client(&mut self, conn: OwnedFd) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.clients.push(Client::new(id, conn, now()));
        id
    }

    pub(super) fn client(&mut self, id: u64) -> Option<&mut Client> {
        self.clients.iter_mut().find(|c| c.id == id)
    }

    pub(super) fn broadcast_event(&mut self, event: &Event) {
        // (the exit is recorded by the exit job, once the container is
        // over; the others by the record thread, in order)
        if !matches!(event, Event::Exited(_) | Event::Settled(_)) {
            self.settler.push(event);
        }
        let bytes = encode_reply(
            &Subscribed {
                status: None,
                event: Some(EventRecord::from(event)),
            },
            true,
        );
        let t = now();
        for c in &mut self.clients {
            if matches!(c.kind, Kind::Daemon) && c.stream {
                c.reply(bytes.clone(), t);
            }
        }
    }

    /// Send the data of the container's streams to the clients that want
    /// them.
    fn broadcast_data(&mut self, stream: Stream, data: &[u8]) {
        let t = now();
        for c in &mut self.clients {
            if matches!(c.kind, Kind::Attach(_)) && c.wants(stream) {
                c.send_data(stream, data, MAX_CLIENT_QUEUE, t);
            }
        }
    }

    pub(super) fn accept_clients(&mut self) {
        loop {
            let fd = match net::accept_with(
                &self.listener,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            ) {
                Ok(fd) => fd,
                Err(_) => return,
            };
            let ours = rustix::process::getuid().as_raw();
            // (a peer the kernel does not name is refused too)
            let trusted = net::sockopt::socket_peercred(&fd)
                .is_ok_and(|c| c.uid.as_raw() == ours || c.uid.as_raw() == 0);
            if !velarx_monitor_core::accepts_client(self.clients.len(), MAX_CLIENTS, trusted) {
                continue;
            }
            self.add_client(fd);
        }
    }

    pub(super) fn read_output(&mut self, stream: Stream, pipe: bool) {
        let fd = match (stream, pipe) {
            (Stream::Stdout, true) => self.out_r.as_ref(),
            (Stream::Stderr, true) => self.err_r.as_ref(),
            _ => self.pty.as_ref(),
        };
        let Some(fd) = fd else {
            return;
        };
        let mut buf = vec![0u8; READ_CHUNK];
        match rustix::io::read(fd, &mut buf) {
            Ok(0) | Err(rustix::io::Errno::IO) => self.close_output(stream, pipe),
            Ok(n) => {
                let data = &buf[..n];
                if let Err(e) = self.logger.write(stream, data) {
                    diag(&format!("write the log: {e}"));
                }
                self.broadcast_data(stream, data);
            }
            Err(rustix::io::Errno::AGAIN) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => {
                diag(&format!("read the output: {e}"));
                self.close_output(stream, pipe);
            }
        }
    }

    fn close_output(&mut self, stream: Stream, pipe: bool) {
        match (stream, pipe) {
            (Stream::Stdout, true) => self.out_r = None,
            (Stream::Stderr, true) => self.err_r = None,
            // A terminal that hangs up has no more output; the fd stays
            // for the input until the container is finalized.
            _ => self.pty = None,
        }
    }

    pub(super) fn outputs_closed(&self) -> bool {
        self.out_r.is_none() && self.err_r.is_none() && self.pty.is_none()
    }

    pub(super) fn write_stdin(&mut self) {
        let fd = self.pty.as_ref().or(self.stdin_w.as_ref());
        if !velarx_wire::monitor::sys::flush_stdin(fd, &mut self.stdin_buf) {
            return;
        }
        if self.stdin_close && self.stdin_buf.is_empty() {
            self.close_stdin();
        }
    }

    fn close_stdin(&mut self) {
        self.stdin_close = false;
        if self.pty.is_some() {
            // End of transmission: the terminal has no way to close.
            self.stdin_buf.push_back(0x04);
            self.write_stdin();
        } else {
            self.stdin_w = None;
        }
    }

    fn queue_stdin(&mut self, data: &[u8]) {
        if self.pty.is_none() && self.stdin_w.is_none() {
            return;
        }
        self.stdin_buf.extend(data);
        self.write_stdin();
    }

    /// Give the clients a moment to take what is queued for them.
    pub(super) fn flush_all(&mut self, limit: Duration) {
        let deadline = after(limit);
        loop {
            let t = now();
            for c in &mut self.clients {
                c.advance(t);
            }
            self.clients.retain(|c| !c.gone);
            if self.clients.iter().all(|c| c.queued() == 0) {
                return;
            }
            let left = deadline.saturating_duration_since(now());
            if left.is_zero() {
                return;
            }
            let mut fds: Vec<PollFd<'_>> = self
                .clients
                .iter()
                .flat_map(|c| c.write_fds())
                .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::OUT))
                .collect();
            if proto::poll(&mut fds, poll_ms(left)).is_err() {
                return;
            }
        }
    }

    pub(super) fn handle_client(&mut self, id: u64, flags: PollFlags) {
        let t = now();
        if flags.contains(PollFlags::OUT) {
            if let Some(c) = self.client(id) {
                c.advance(t);
            }
        }
        if !flags.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
            return;
        }
        let Some(c) = self.client(id) else {
            return;
        };
        if c.gone || c.hung_up {
            return;
        }
        let (calls, hung_up) = c.read_calls();
        for call in calls {
            self.handle_message(id, &call);
        }
        if hung_up {
            self.client_closed(id);
        }
    }

    /// The client hung up.  An attach client whose input pipe is still
    /// open goes once that is read to its end: what it wrote reaches the
    /// container.
    fn client_closed(&mut self, id: u64) {
        // (the command of an exec goes on, as when it detached)
        if let Some(e) = self.execs.iter_mut().find(|e| e.client == id) {
            e.detached = true;
        }
        let Some(c) = self.client(id) else { return };
        c.hung_up = true;
        if matches!(c.kind, Kind::Attach(_)) && c.input.is_some() {
            return;
        }
        self.client_left(id);
    }

    /// An attach client is gone, its input read.
    fn client_left(&mut self, id: u64) {
        let mut close_stdin = false;
        if let Some(c) = self.client(id) {
            if let Kind::Attach(a) = &c.kind {
                close_stdin = a.stdin_once;
            }
            c.gone = true;
        }
        if close_stdin {
            self.stdin_close = true;
            self.write_stdin();
        }
    }

    /// Read the input a client wrote to its pipe, for the container or its
    /// exec session.
    pub(super) fn read_client_input(&mut self, id: u64) {
        let mut buf = vec![0u8; READ_CHUNK];
        // (a few reads while the input has room: the other descriptors
        // wait too)
        for _ in 0..8 {
            let Some(c) = self.client(id) else { return };
            let Some(fd) = c.input.as_ref() else { return };
            let n = match rustix::io::read(fd, &mut buf) {
                Ok(n) => n,
                Err(rustix::io::Errno::AGAIN) | Err(rustix::io::Errno::INTR) => return,
                Err(_) => 0,
            };
            let exec = matches!(c.kind, Kind::Exec);
            if n == 0 {
                c.input = None;
                let (asked, hung_up) = (c.input_eof_asked, c.hung_up);
                if asked {
                    self.close_input_of(id, exec);
                }
                if hung_up && !exec {
                    self.client_left(id);
                }
                return;
            }
            let full = if exec {
                match self.execs.iter_mut().find(|e| e.client == id) {
                    Some(e) => {
                        e.queue_stdin(&buf[..n]);
                        e.input_full()
                    }
                    None => true,
                }
            } else {
                self.queue_stdin(&buf[..n]);
                self.stdin_buf.len() >= STDIN_LIMIT
            };
            if full || n < buf.len() {
                return;
            }
        }
    }

    /// The input of a session ends (`CloseStdin` and its pipe read out).
    pub(super) fn close_input_of(&mut self, id: u64, exec: bool) {
        if exec {
            if let Some(e) = self.execs.iter_mut().find(|e| e.client == id) {
                e.close_stdin();
            }
        } else {
            self.stdin_close = true;
            self.write_stdin();
        }
    }
}
