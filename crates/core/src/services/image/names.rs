// SPDX-License-Identifier: Apache-2.0
//! The names and ids of images as podman's API says them: the id of an
//! image, the name a new one gets, and the image a name designates.

use super::ImageService;
use velarx_db::ImageRecord;

/// The id podman shows for an image: the digest of its config, without the
/// algorithm (64 hex digits for a sha256, 128 for a sha512).
pub fn image_id(rec: &ImageRecord) -> String {
    rec.config_digest.hex()
}

/// `name` with the registry a new name gets: its own, else Docker Hub for
/// the Docker API (not `libpod`) when the configuration asks, else
/// `localhost`.
pub fn qualify_name(config: &velarx_config::Config, libpod: bool, name: &str) -> String {
    let qualified = name
        .split_once('/')
        .is_some_and(|(first, _)| velarx_base::reference::is_registry_domain(first));
    if qualified {
        docker_hub_name(name)
    } else if !libpod && config.api.compat_api_enforce_docker_hub {
        if name.contains('/') {
            format!("docker.io/{name}")
        } else {
            format!("docker.io/library/{name}")
        }
    } else {
        format!("localhost/{name}")
    }
}

/// A name of Docker Hub as podman normalises it: `docker.io/foo` is
/// `docker.io/library/foo` (and `index.docker.io` is `docker.io`).
fn docker_hub_name(name: &str) -> String {
    let rest = name
        .strip_prefix("docker.io/")
        .or_else(|| name.strip_prefix("index.docker.io/"));
    match rest {
        Some(r) if !r.contains('/') => format!("docker.io/library/{r}"),
        Some(r) => format!("docker.io/{r}"),
        None => name.to_string(),
    }
}

/// Why [`ImageService::resolve_image`] found no image, in podman's words.
#[derive(Debug)]
pub struct Unresolved {
    pub message: String,
    /// The name is not a reference: the cause of the parse error, which
    /// podman gives
    pub invalid: Option<String>,
}

impl ImageService {
    /// The image `name` designates: a name, an id or id prefix (config or
    /// manifest digest, with or without `sha256:`).
    pub async fn resolve_image(&self, name: &str) -> Result<ImageRecord, Unresolved> {
        use velarx_types::ImageError;
        match self.get(name).await {
            Ok(rec) => Ok(rec),
            // (podman refuses these before it looks, with the cause of the parse)
            Err(ImageError::Invalid(m)) => {
                let cause = m
                    .strip_prefix("parsing reference")
                    .and_then(|_| m.rsplit(": ").next())
                    .unwrap_or(&m)
                    .to_string();
                Err(Unresolved {
                    message: m,
                    invalid: Some(cause),
                })
            }
            Err(ImageError::Pulling(m)) => Err(Unresolved {
                message: m,
                invalid: None,
            }),
            Err(_) => Err(Unresolved {
                message: format!("{name}: image not known"),
                invalid: None,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_hub_names_are_normalised() {
        assert_eq!(
            docker_hub_name("docker.io/foo:1"),
            "docker.io/library/foo:1"
        );
        assert_eq!(
            docker_hub_name("index.docker.io/foo"),
            "docker.io/library/foo"
        );
        assert_eq!(docker_hub_name("docker.io/a/foo:1"), "docker.io/a/foo:1");
        assert_eq!(docker_hub_name("quay.io/foo:1"), "quay.io/foo:1");
    }
}
