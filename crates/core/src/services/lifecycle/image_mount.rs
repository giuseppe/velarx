// SPDX-License-Identifier: Apache-2.0
//! An image mounted for a caller of the engine (`ImageMount`): one detached
//! mount of the file system of a local image, read only, or an overlay whose
//! upper and work directories are in a directory the caller passed.
//!
//! The mount is made as the root file system and the image mounts of a
//! container are: the digests are enforced and the answer of the storage
//! driver is checked as a start does, and the overlay is stacked by the same
//! function (`storage_driver::overlay`), over the layers of the driver, which
//! are the kernel's mounts or a FUSE mount that a process of its own serves
//! (`velarx-monitor --fs-server`).  Nothing of it is tracked: that process
//! exits by itself when the kernel ends its session, and what the answer of the driver carries
//! besides the mount (the pidfd of the server, the lease of the layers) is
//! not kept past the call.

use super::chain_rule::Root;
use super::root_fd::{self, Ask};
use super::start::VerifyCtx;
use super::*;
use crate::services::image::seal::Enforcing;
use crate::services::SignatureJudging;
use crate::storage_driver::overlay::Upper;
use velarx_graph::{MountRequest, Purpose, VerityAsk};
use velarx_types::digest::Digest;

/// The directory of the engine that holds the logs of the file system servers
/// of the mounts made for callers (a mount has no bundle of a container).
const MOUNTS_DIR: &str = "image-mounts";

/// Why the descriptor `fd` is not a directory the caller can pass as the
/// place of the writable layer of a mount, if it is not.
fn writable_dir_refusal(fd: std::os::fd::BorrowedFd<'_>) -> Option<String> {
    match rustix::fs::fstat(fd) {
        Err(e) => Some(format!("the writable directory: {e}")),
        Ok(st) => (rustix::fs::FileType::from_raw_mode(st.st_mode)
            != rustix::fs::FileType::Directory)
            .then(|| "the writable directory is not a directory".to_string()),
    }
}

/// The digest a reference carries (`name@sha256:...`), which the caller
/// typed as the root of trust of the image.
fn typed_digest(reference: &str) -> ContainerResult<Vec<Digest>> {
    let Some((_, digest)) = reference.rsplit_once('@') else {
        return Ok(Vec::new());
    };
    digest.parse().map(|d| vec![d]).map_err(|e| {
        ContainerError::InvalidArgument(format!(
            "{}: not a digest: {e}",
            velarx_types::printable(reference)
        ))
    })
}

impl ContainerService {
    /// The image `reference` (a local one, as `run` finds it: nothing is
    /// pulled) as a detached mount, and its id.  With `writable`, a
    /// directory of the caller, the mount is an overlay whose writable
    /// layer is the directories `upper` and `work` of it (made if they are
    /// not there, looked up beneath the descriptor); without it the mount is
    /// read only.
    pub async fn mount_image(
        &self,
        reference: &str,
        writable: Option<OwnedFd>,
    ) -> ContainerResult<(String, OwnedFd)> {
        if let Some(why) = writable
            .as_ref()
            .and_then(|d| writable_dir_refusal(d.as_fd()))
        {
            return Err(ContainerError::InvalidArgument(why));
        }
        let (record, tags, staged) = match self.image_service.get_for_run(reference).await {
            Ok(found) => found,
            Err(velarx_types::ImageError::NotFound(_)) => {
                return Err(ContainerError::ImageNotFound(reference.to_string()))
            }
            Err(e) => return Err(e.into()),
        };
        // (the signature of the image, where the node requires it, as a
        // start of a container judges it)
        if let Some(judging) = signature_policy(&self.containers_config.image_signature) {
            match &staged {
                Some(pull) => {
                    self.image_service
                        .verify_staged(reference, pull, judging)
                        .await?
                }
                None => {
                    self.image_service
                        .verify_stored(reference, &record, &tags, judging)
                        .await?
                }
            }
        }
        let layers = self.image_layers(&record).await?;
        let name = format!("image {}", &record.id[..record.id.len().min(12)]);
        let typed = typed_digest(reference)?;
        // (the digests the node asks for, else the chain the engine holds by
        // default where the image has a root of trust, as for a container)
        let (enforcing, root) = match self.image_service.enforcing(false) {
            Enforcing::No => {
                let off = (self.image_service.verity_chain() == velarx_config::VerityChain::Off)
                    .then_some("[storage] verity_chain is \"off\"");
                let target = [(record.id.as_str(), !typed.is_empty())];
                match self
                    .held_by_default(&name, &target, &[], &typed, off)
                    .await?
                {
                    Ok(roots) => (Enforcing::Record, roots.first().copied()),
                    Err(_) => (Enforcing::No, None),
                }
            }
            asked => (asked, None),
        };
        let accepted = match enforcing {
            Enforcing::No => None,
            enforcing => {
                let ctx = VerifyCtx {
                    reference,
                    why: enforcing.reason(),
                    image: &record,
                    layers: &layers,
                    scope: "",
                    settings: 0,
                    signature: root == Some(Root::Signature),
                };
                let (chain, _) = self
                    .verify_root(Some(&typed), typed.first().copied(), &ctx)
                    .await
                    .map_err(|e| ContainerError::InvalidArgument(format!("{name}: {e}")))?;
                Some(
                    self.image_service
                        .start_digests_in(&record, &layers, enforcing, &chain)
                        .map_err(|e| ContainerError::InvalidArgument(format!("{name}: {e}")))?,
                )
            }
        };
        let dir = self.root_dir.join(MOUNTS_DIR);
        let id = format!("{}-{}-{}", std::process::id(), engine_start(), unique());
        let own = dir.join(&id);
        let made = Made {
            driver: self.storage().clone(),
            translate: self.translation(&[], &[]),
            writable: velarx_graph::Writable::for_caller(id, &own),
            record,
            layers,
            accepted,
            dir: writable,
            name,
        };
        let image = made.record.id.clone();
        let mount = crate::off_thread(move || {
            forget_old_logs(&dir)?;
            std::fs::create_dir_all(&own)?;
            Ok(made.assemble())
        })
        .await??;
        Ok((image, mount))
    }
}

/// The most directories of logs of file system servers that are kept.
const MOST_LOGS: usize = 32;

/// Remove the directories of the logs of the servers of the oldest mounts
/// but the newest `MOST_LOGS - 1`: each server has a directory of its own
/// for its log, and nobody tells the engine when a mount ends.  The log of a
/// server that is there is locked by it (`velarx_wire::fsserve`), and its directory is
/// kept, as is one whose log is not made yet.
fn forget_old_logs(dir: &Path) -> io::Result<()> {
    let mut logs = match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
            .collect::<Vec<_>>(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    logs.sort();
    let surplus = logs.len().saturating_sub(MOST_LOGS - 1);
    for (_, old) in logs.into_iter().take(surplus) {
        if server_ended(&old) {
            let _ = velarx_base::tree::remove_dir_all(old);
        }
    }
    Ok(())
}

/// Whether the server whose log is in `dir` has ended: its log is there
/// and nobody holds the lock on it.
fn server_ended(dir: &Path) -> bool {
    let log = dir.join(velarx_composefs::serve::LOG_FILE);
    let Ok(file) = std::fs::File::open(log) else {
        return false;
    };
    velarx_sys::flock::Held::lock(file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .is_ok()
}

/// What a node that requires signatures asks of the image of a mount
/// (`[containers] image_signature`), as it asks it of a container's.
pub(super) fn signature_policy(image_signature: &str) -> Option<SignatureJudging> {
    (image_signature == "require").then_some(SignatureJudging::Require(
        "[containers] image_signature is \"require\"",
    ))
}

/// The writable layer of the mount: the directory of the caller, or none.
fn upper(dir: Option<&OwnedFd>) -> Upper<'_> {
    match dir {
        Some(dir) => Upper::Dir(dir.as_fd()),
        None => Upper::None,
    }
}

/// Eight hex digits of this start of the engine: a process id that is reused
/// by a later engine does not name the scope or the log of a server of the
/// first.
fn engine_start() -> &'static str {
    static START: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    START.get_or_init(|| {
        let mut bytes = [0u8; 4];
        let _ = rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty());
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    })
}

/// A number no other mount of this process has.
fn unique() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// What the mount of an image is made from.
struct Made {
    driver: Arc<dyn velarx_graph::StorageDriver>,
    /// The ids of the engine: nothing is mapped.
    translate: velarx_fuse::IdTranslate,
    /// The mount as the driver knows a container.
    writable: velarx_graph::Writable,
    record: velarx_db::ImageRecord,
    layers: Vec<velarx_db::LayerRecord>,
    /// The digests the image is held to, for each layer.
    accepted: Option<Vec<Vec<String>>>,
    /// The directory of the caller that holds the writable layer.
    dir: Option<OwnedFd>,
    name: String,
}

impl Made {
    /// The mount of the driver's layers, stacked as a container's, and
    /// checked as a start checks it.
    fn assemble(self) -> ContainerResult<OwnedFd> {
        let request = MountRequest {
            container: &self.writable,
            purpose: Purpose::Volume { index: 0 },
            image: &self.record,
            layers: &self.layers,
            mapping: None,
            translate: Some(&self.translate),
            idmap_mount: false,
            label: None,
            verity: match &self.accepted {
                Some(accepted) => VerityAsk::Enforce { accepted },
                None => VerityAsk::Off,
            },
            volatile: false,
        };
        let answer = crate::storage_driver::overlay::image_mount(
            &*self.driver,
            &request,
            upper(self.dir.as_ref()),
        )
        .map_err(velarx_types::ImageError::from)?;
        // (a lease keeps the images of a kernel mount from being collected
        // while the mount lasts, and nothing here knows when it ends: the
        // driver is asked to serve the layers, whose server holds them)
        if answer.lease.is_some() {
            return Err(ContainerError::InvalidArgument(format!(
                "{}: the storage driver {} mounts the layers with the kernel and keeps them with a lease that only a container's monitor holds: an image cannot be mounted for a caller with this driver",
                self.name,
                self.driver.name()
            )));
        }
        root_fd::check_answer(
            &self.name,
            self.driver.name(),
            "image mount",
            &Ask::from(&request),
            &answer,
        )?;
        answer.fd.ok_or_else(|| {
            ContainerError::InvalidArgument(format!(
                "{}: the storage driver {} made no mount of the image",
                self.name,
                self.driver.name()
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The place of the writable layer is a directory; a file or a pipe is
    /// refused.
    #[test]
    fn the_writable_place_is_a_directory() {
        let d = tempfile::tempdir().unwrap();
        let dir = std::fs::File::open(d.path()).unwrap();
        assert_eq!(writable_dir_refusal(dir.as_fd()), None);
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(writable_dir_refusal(file.as_fd())
            .unwrap()
            .contains("not a directory"));
        let (read, _write) = rustix::pipe::pipe().unwrap();
        assert!(writable_dir_refusal(read.as_fd()).is_some());
    }

    /// Without a directory the mount has no upper layer.
    #[test]
    fn no_directory_is_no_upper_layer() {
        assert!(matches!(upper(None), Upper::None));
        let dir: OwnedFd = std::fs::File::open("/").unwrap().into();
        assert!(matches!(upper(Some(&dir)), Upper::Dir(_)));
    }

    /// A node that requires signatures asks for one of the image of a mount
    /// as of a container's; no other setting does.
    #[test]
    fn a_required_signature_is_asked_of_a_mount() {
        assert!(matches!(
            signature_policy("require"),
            Some(SignatureJudging::Require(why)) if why.contains("image_signature")
        ));
        for other in ["", "check", "reject", "off"] {
            assert!(signature_policy(other).is_none(), "{other}");
        }
    }

    /// A reference by digest gives the root the chain of the image hangs
    /// from, the one a container made from a digest has (its image index
    /// is looked up by it); a name gives none.
    #[test]
    fn a_digest_of_the_reference_is_the_recorded_root() {
        let digest = format!("sha256:{}", "cd".repeat(32));
        let typed = typed_digest(&format!("name@{digest}")).unwrap();
        assert_eq!(typed.first().map(ToString::to_string), Some(digest));
        assert!(typed_digest("name").unwrap().is_empty());
    }

    /// The directories of the logs of the servers of mounts are bounded,
    /// and the one of a server that is there (its log locked) stays.
    #[test]
    fn the_logs_of_old_mounts_are_forgotten_but_not_of_a_live_server() {
        let d = tempfile::tempdir().unwrap();
        let mut live = None;
        for n in 0..MOST_LOGS + 5 {
            let m = d.path().join(format!("m{n}"));
            std::fs::create_dir(&m).unwrap();
            let log = std::fs::File::create(m.join(velarx_composefs::serve::LOG_FILE)).unwrap();
            if n == 0 {
                rustix::fs::flock(&log, rustix::fs::FlockOperation::LockShared).unwrap();
                live = Some(log);
            }
        }
        forget_old_logs(d.path()).unwrap();
        assert!(d.path().join("m0").exists());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), MOST_LOGS);
        drop(live);
        forget_old_logs(&d.path().join("none")).unwrap();
    }

    /// A reference carries the digest it names, or none.
    #[test]
    fn a_digest_of_a_reference_is_the_root_of_the_image() {
        assert!(typed_digest("alpine:3").unwrap().is_empty());
        let digest = format!("sha256:{}", "ab".repeat(32));
        let typed = typed_digest(&format!("alpine@{digest}")).unwrap();
        assert_eq!(typed.len(), 1);
        assert_eq!(typed[0].to_string(), digest);
        assert!(typed_digest("alpine@sha256:zz").is_err());
    }
}
