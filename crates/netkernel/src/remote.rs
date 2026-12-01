// SPDX-License-Identifier: Apache-2.0
//! A network driver that is a process of its own: the interface
//! `org.velarx.Network` it serves on a unix socket, and [`Remote`], the
//! [`NetDriver`] that calls it.  A network of such a driver (`[[network.driver]]`
//! of the configuration) is a row that names it, like a bridge network.
//!
//! The calls are those of the trait, with its types ([`Attachment`],
//! [`NetnsFate`]): `Attach` carries the network namespace of the container
//! as its one descriptor (never a pid, which could be reused), `Detach` is
//! the second half of a detach, with the namespace as its descriptor when it
//! is still there (idempotent: the engine and the monitor of the container
//! may both make it), and `GetInfo` says the [`Words`] in its
//! capabilities.  `Prepare` comes first, before the spec of the container
//! is made: the interfaces of the host the runtime moves into it, and its
//! name server.
//!
//! The definition (`interfaces/org.velarx.Network.varlink`) is made from
//! these types by the test `remote::tests::the_interface_file_is_current`
//! (`VELARX_WRITE_INTERFACES=1 cargo test -p velarx-netkernel --lib remote`
//! writes it).  Each call is made on a connection of its own, to a peer of
//! a trusted user, after its `GetInfo`: a driver of another `proto` is
//! refused.

use crate::bridge::NetnsFate;
use crate::driver::{Attachment, NetDriver, Rest, Words};
use crate::error::{NetworkError, NetworkResult};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use velarx_proto::info::Info;
use velarx_wire::varlink::{CallError, Conn, Method};
use zlink_core::introspect::{CustomType, Type};

pub const INTERFACE: &str = "org.velarx.Network";

/// The version of the protocol: a client refuses another one.
pub const PROTO: u32 = 2;

/// How long a call may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// An interface of the host to move into the container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, CustomType)]
#[zlink(crate = "zlink_core")]
pub struct Device {
    /// The name of the interface on the host
    pub host: String,
    /// The name it has in the container
    pub container: String,
}

/// What a driver made ready for a container before it is created.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[zlink(crate = "zlink_core")]
pub struct Prepared {
    /// The interfaces of the host the runtime moves into the container
    pub devices: Vec<Device>,
    /// The name server of the network, for `resolv.conf`
    pub dns: Option<Ipv4Addr>,
}

/// The parameters of `GetInfo`.
#[derive(Debug, Default, Serialize, Deserialize, Type)]
#[zlink(crate = "zlink_core")]
pub struct GetInfoCall {}

impl Method for GetInfoCall {
    const INTERFACE: &'static str = INTERFACE;
    const NAME: &'static str = "GetInfo";
    type Reply = Info;
}

/// The parameters of `Prepare`.
#[derive(Debug, Serialize, Deserialize, Type)]
#[zlink(crate = "zlink_core")]
pub struct PrepareCall {
    /// The name of the network
    pub network: String,
    pub attachment: Attachment,
}

impl Method for PrepareCall {
    const INTERFACE: &'static str = INTERFACE;
    const NAME: &'static str = "Prepare";
    type Reply = Prepared;
}

/// The parameters of `Attach`.
#[derive(Debug, Serialize, Deserialize, Type)]
#[zlink(crate = "zlink_core")]
pub struct AttachCall {
    /// The name of the network
    pub network: String,
    pub attachment: Attachment,
}

impl Method for AttachCall {
    const INTERFACE: &'static str = INTERFACE;
    const NAME: &'static str = "Attach";
    type Reply = Empty;
}

/// The parameters of `Detach`.
#[derive(Debug, Serialize, Deserialize, Type)]
#[zlink(crate = "zlink_core")]
pub struct DetachCall {
    /// The name of the network
    pub network: String,
    pub attachment: Attachment,
    pub fate: NetnsFate,
}

impl Method for DetachCall {
    const INTERFACE: &'static str = INTERFACE;
    const NAME: &'static str = "Detach";
    type Reply = Empty;
}

/// What a call that returns nothing answers.
#[derive(Debug, Default, Serialize, Deserialize, Type)]
#[zlink(crate = "zlink_core")]
pub struct Empty {}

/// The peer of `stream` is served by a trusted user.
pub fn check_peer(stream: &UnixStream) -> std::io::Result<()> {
    let uid = rustix::net::sockopt::socket_peercred(stream)?.uid.as_raw();
    if velarx_base::ipc::trusted_uid(uid) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("the service is served by uid {uid}"),
        ))
    }
}

/// The driver DRIVER on the unix socket SOCKET, for its network NETWORK.
#[derive(Debug, Clone)]
pub struct Remote {
    driver: String,
    socket: PathBuf,
    network: String,
}

impl Remote {
    pub fn new(driver: &str, socket: &Path, network: &str) -> Self {
        Self {
            driver: driver.to_string(),
            socket: socket.to_path_buf(),
            network: network.to_string(),
        }
    }

    fn error(&self, reason: String) -> NetworkError {
        NetworkError::Driver {
            driver: self.driver.clone(),
            reason,
        }
    }

    fn call_error(&self, e: CallError) -> NetworkError {
        self.error(match e {
            CallError::Remote { reason, .. } => reason,
            e => e.to_string(),
        })
    }

    /// A connection to the driver, and what its `GetInfo` answered.
    fn connect(&self) -> NetworkResult<(Conn, Info)> {
        let unreachable =
            |e: std::io::Error| self.error(format!("no answer on {}: {e}", self.socket.display()));
        let stream = UnixStream::connect(&self.socket).map_err(unreachable)?;
        check_peer(&stream).map_err(unreachable)?;
        let mut conn = Conn::from_stream(stream);
        conn.set_deadline(Instant::now() + TIMEOUT);
        let (info, _) = conn
            .call_method(&GetInfoCall {}, &[])
            .map_err(|e| self.call_error(e))?;
        velarx_proto::info::check(INTERFACE, &info, PROTO)
            .map_err(|e| self.error(e.to_string()))?;
        Ok((conn, info))
    }

    fn call<M: Method>(&self, m: &M, fds: &[BorrowedFd<'_>]) -> NetworkResult<M::Reply> {
        let (mut conn, _) = self.connect()?;
        conn.call_method(m, fds)
            .map(|(reply, _)| reply)
            .map_err(|e| self.call_error(e))
    }

    /// Before the spec of the container is made: the interfaces of the
    /// host to move into it, and its name server.
    pub fn prepare(&self, a: &Attachment) -> NetworkResult<Prepared> {
        self.call(
            &PrepareCall {
                network: self.network.clone(),
                attachment: a.clone(),
            },
            &[],
        )
    }
}

impl NetDriver for Remote {
    fn words(&self) -> NetworkResult<Words> {
        let (_, info) = self.connect()?;
        Ok(Words::of(&info.capabilities))
    }

    /// `Attach`, with the namespace at NETNS opened as its descriptor.
    fn attach(&self, netns: &Path, a: &Attachment) -> NetworkResult<()> {
        let ns = File::open(netns)?;
        self.call(
            &AttachCall {
                network: self.network.clone(),
                attachment: a.clone(),
            },
            &[ns.as_fd()],
        )
        .map(drop)
    }

    /// The namespace at NETNS opened, when it is still there (a confined
    /// thread may not): `Detach`, with it as its descriptor, is the rest.
    fn begin_detach(
        &self,
        netns: Option<&Path>,
        a: &Attachment,
        fate: NetnsFate,
    ) -> NetworkResult<Rest> {
        let ns = netns.and_then(|p| File::open(p).ok());
        let (me, call) = (
            self.clone(),
            DetachCall {
                network: self.network.clone(),
                attachment: a.clone(),
                fate,
            },
        );
        Ok(Box::new(move || {
            let fds: Vec<BorrowedFd<'_>> = ns.iter().map(|f| f.as_fd()).collect();
            me.call(&call, &fds).map(drop)
        }))
    }
}

/// A driver of this process served on a socket, for the tests of the
/// crates that use drivers (`test-support`).
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::*;
    use serde::de::DeserializeOwned;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixListener;
    use velarx_wire::varlink::{encode_error, encode_reply, parse_call};

    #[derive(Deserialize)]
    struct Body<T> {
        parameters: T,
    }

    fn parameters<T: DeserializeOwned>(message: &[u8]) -> Option<T> {
        serde_json::from_slice::<Body<T>>(message)
            .ok()
            .map(|b| b.parameters)
    }

    #[derive(Serialize, Default)]
    struct Reason {
        reason: String,
    }

    /// The path of the descriptor NS of this process.
    fn path_of(ns: &std::os::fd::OwnedFd) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", ns.as_raw_fd()))
    }

    /// Answer one call of a connection to DRIVER.
    fn answer(driver: &dyn NetDriver, conn: &mut Conn) -> Option<Vec<u8>> {
        let message = conn.message().ok()?;
        let fds = conn.take_fds();
        let method = parse_call(&message).ok()?.method;
        let failed = |e: NetworkError| {
            encode_error(
                &format!("{INTERFACE}.Failed"),
                &Reason {
                    reason: e.to_string(),
                },
            )
        };
        let bad = || encode_error("org.varlink.service.InvalidParameter", &Reason::default());
        Some(match method.strip_prefix(&format!("{INTERFACE}."))? {
            "GetInfo" => match driver.words() {
                Ok(w) => {
                    let words = [
                        ("ports", w.ports),
                        ("shareable", w.shareable),
                        ("live", w.live),
                    ];
                    encode_reply(
                        &Info {
                            name: "test".into(),
                            version: "test".into(),
                            proto: PROTO,
                            capabilities: words
                                .iter()
                                .filter(|(_, has)| *has)
                                .map(|(w, _)| w.to_string())
                                .collect(),
                            ..Info::default()
                        },
                        false,
                    )
                }
                Err(e) => failed(e),
            },
            "Prepare" => encode_reply(&Prepared::default(), false),
            "Attach" => match (parameters::<AttachCall>(&message), fds.as_slice()) {
                (Some(call), [ns]) => match driver.attach(&path_of(ns), &call.attachment) {
                    Ok(()) => encode_reply(&Empty {}, false),
                    Err(e) => failed(e),
                },
                _ => bad(),
            },
            "Detach" => match (parameters::<DetachCall>(&message), fds.as_slice()) {
                (Some(call), ns @ ([] | [_])) => {
                    let ns = ns.first().map(path_of);
                    match crate::driver::detach(driver, ns.as_deref(), &call.attachment, call.fate)
                    {
                        Ok(()) => encode_reply(&Empty {}, false),
                        Err(e) => failed(e),
                    }
                }
                _ => bad(),
            },
            _ => encode_error("org.varlink.service.MethodNotFound", &Reason::default()),
        })
    }

    /// Serve DRIVER on SOCKET, made now, until the process ends.
    pub fn serve(socket: &Path, driver: Box<dyn NetDriver + Sync>) -> std::io::Result<()> {
        let listener = UnixListener::bind(socket)?;
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut conn = Conn::from_stream(stream);
                while let Some(reply) = answer(&*driver, &mut conn) {
                    if conn.send(&reply, &[]).is_err() {
                        break;
                    }
                }
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zlink_core::idl;

    /// The fields of a parameter or reply struct, as the parameters of a
    /// method.
    fn fields<T: Type>() -> Vec<idl::Parameter<'static>> {
        T::TYPE
            .as_object()
            .expect("parameters are an object")
            .iter()
            .cloned()
            .collect()
    }

    fn comments(text: &'static str) -> Vec<idl::Comment<'static>> {
        text.lines().map(idl::Comment::new).collect()
    }

    fn method<I: Type, O: Type>(name: &'static str, doc: &'static str) -> idl::Method<'static> {
        idl::Method::new_owned(name, fields::<I>(), fields::<O>(), comments(doc))
    }

    fn reason_error(name: &'static str, doc: &'static str) -> idl::Error<'static> {
        static REASON: idl::Field<'static> = idl::Field::new("reason", &idl::Type::String, &[]);
        idl::Error::new_owned(name, vec![REASON.clone()], comments(doc))
    }

    /// The definition, from the types.
    fn definition() -> String {
        let types = vec![
            Attachment::CUSTOM_TYPE.clone(),
            NetnsFate::CUSTOM_TYPE.clone(),
            Device::CUSTOM_TYPE.clone(),
        ];
        let methods = vec![
            method::<GetInfoCall, Info>(
                "GetInfo",
                "Who serves this interface and what it can do: the first call of a\n\
                 connection.  `capabilities`: the words of the driver (`ports`: it\n\
                 publishes the ports of an attachment; `shareable`: an attachment can\n\
                 stay in a pooled namespace; `live`: a container that runs can be\n\
                 attached and detached); a client ignores those it does not know.",
            ),
            method::<PrepareCall, Prepared>(
                "Prepare",
                "Before the spec of the container is made: the interfaces of the host the\n\
                 runtime moves into it, and its name server.",
            ),
            method::<AttachCall, Empty>(
                "Attach",
                "Make the attachment in the network namespace of the container, the one\n\
                 descriptor the call carries.  What was done is undone on failure.",
            ),
            method::<DetachCall, Empty>(
                "Detach",
                "Undo `Prepare` and `Attach`, in the network namespace of the container,\n\
                 the one descriptor the call carries when the namespace is still there.\n\
                 Idempotent: the detach of an attachment that is not there, or was\n\
                 detached, is a success (the engine and the monitor of the container may\n\
                 both make it).",
            ),
        ];
        let errors = vec![
            reason_error("InvalidArgument", "A request the driver does not take"),
            reason_error("NotFound", "The driver knows no such attachment"),
            reason_error("Failed", "The driver tried and failed"),
        ];
        let header = format!(
            "# SPDX-License-Identifier: Apache-2.0\n\
             #\n\
             # The interface org.velarx.Network: a network driver that is a process of\n\
             # its own, on a unix socket (`[[network.driver]]` of the configuration),\n\
             # which makes the networks that name it.  The calls are those of the\n\
             # trait NetDriver of velarx-netkernel, with its types.  A client calls\n\
             # GetInfo on each connection and refuses a `proto` other than its own\n\
             # ({PROTO}).  Generated from the Rust types (crates/netkernel/src/remote.rs\n\
             # and driver.rs) by the test `remote::tests::the_interface_file_is_current`:\n\
             # VELARX_WRITE_INTERFACES=1 cargo test -p velarx-netkernel --lib remote\n\
             # writes it.\n\
             # Who may call: a peer of the same user or root (SO_PEERCRED); any\n\
             # accepted peer may make every call.\n\n"
        );
        let interface = idl::Interface::new_owned(INTERFACE, methods, types, errors, Vec::new());
        format!("{header}{interface}\n")
    }

    /// The file is made from the types: when they change it changes.
    #[test]
    fn the_interface_file_is_current() {
        velarx_base::testing::assert_interface_file(
            "interfaces/org.velarx.Network.varlink",
            &definition(),
        );
    }

    /// A driver that records what it is asked, and refuses `bad`.
    struct Recorder(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl NetDriver for Recorder {
        fn words(&self) -> NetworkResult<Words> {
            Ok(Words {
                live: true,
                ..Words::default()
            })
        }

        fn attach(&self, netns: &Path, a: &Attachment) -> NetworkResult<()> {
            if a.container == "bad" {
                return Err(NetworkError::InvalidConfig("no veth".into()));
            }
            let open = File::open(netns).is_ok();
            self.0.lock().unwrap().push(format!(
                "attach {} {} {open} {}",
                a.container, a.name, a.default_route
            ));
            Ok(())
        }

        fn begin_detach(
            &self,
            _netns: Option<&Path>,
            a: &Attachment,
            fate: NetnsFate,
        ) -> NetworkResult<Rest> {
            self.0
                .lock()
                .unwrap()
                .push(format!("detach {} {fate:?}", a.container));
            Ok(Box::new(|| Ok(())))
        }
    }

    fn attachment(id: &str) -> Attachment {
        Attachment {
            container: id.into(),
            name: "web".into(),
            ifname: String::new(),
            ip: None,
            ip6: None,
            mac: None,
            aliases: Vec::new(),
            ports: Vec::new(),
            default_route: true,
        }
    }

    /// The client makes the calls of the trait over the socket and gets
    /// the driver's answers and errors.
    #[test]
    fn a_driver_is_called_over_its_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("net.sock");
        let seen = std::sync::Arc::default();
        testing::serve(&socket, Box::new(Recorder(std::sync::Arc::clone(&seen)))).unwrap();
        let remote = Remote::new("test", &socket, "net");
        assert!(remote.words().unwrap().live);
        assert_eq!(
            remote.prepare(&attachment("c1")).unwrap(),
            Prepared::default()
        );
        remote
            .attach(Path::new("/proc/self/ns/net"), &attachment("c1"))
            .unwrap();
        let err = remote
            .attach(Path::new("/proc/self/ns/net"), &attachment("bad"))
            .unwrap_err();
        assert!(err.to_string().contains("no veth"), "{err}");
        crate::driver::detach(&remote, None, &attachment("c1"), NetnsFate::Released).unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            ["attach c1 web true true", "detach c1 Released"]
        );
    }

    #[test]
    fn a_driver_that_is_not_running_is_said() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new("test", &dir.path().join("none.sock"), "net");
        let err = remote.words().unwrap_err().to_string();
        assert!(err.contains("network driver test: no answer"), "{err}");
    }
}
