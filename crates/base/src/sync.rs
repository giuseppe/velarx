// SPDX-License-Identifier: Apache-2.0
//! How a pull or a commit makes its files durable (`[storage] sync`).

/// The `[storage] sync` setting: how a pull or a commit makes its files
/// durable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncMode {
    #[default]
    Syncfs,
    None,
}

impl std::fmt::Display for SyncMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Syncfs => "syncfs",
            Self::None => "none",
        })
    }
}

/// A mutex whose holder panicked still has its data: what was there is
/// used, as the guard of `lock` would give it.
pub trait Locked<T> {
    fn locked(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> Locked<T> for std::sync::Mutex<T> {
    fn locked(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}
