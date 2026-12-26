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
    velarx_base::reference::qualify_name(!libpod && config.api.compat_api_enforce_docker_hub, name)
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
