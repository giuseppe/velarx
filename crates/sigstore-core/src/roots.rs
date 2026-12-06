// SPDX-License-Identifier: Apache-2.0
//! The shape of the trust roots of a `sigstoreSigned` requirement, as
//! containers/image checks it.

/// What the requirement holds, as counts and flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Roots {
    /// The public keys of the requirement.
    pub public_keys: usize,
    /// There is a Fulcio root.
    pub fulcio: bool,
    /// The OIDC issuer or the subject email of Fulcio is empty.
    pub fulcio_incomplete: bool,
    /// The Rekor public keys of the requirement.
    pub rekor_keys: usize,
    /// There is a PKI.
    pub pki: bool,
    /// The PKI has neither a subject email nor a subject hostname.
    pub pki_nameless: bool,
}

/// Why the roots are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not exactly one of public keys, Fulcio and a PKI.
    Sources,
    /// Fulcio without a Rekor key.
    FulcioWithoutRekor,
    /// A PKI with a Rekor key.
    PkiWithRekor,
    /// Fulcio lacks its issuer or its email.
    FulcioIncomplete,
    /// A PKI lacks a subject.
    PkiNameless,
}

/// The reason `shape` is refused, or none when it is accepted.  The first
/// rule decides how many sources there are; after it at most one of Fulcio
/// and a PKI is there, so the order of the rules after it does not matter
/// between them.
pub fn check(shape: &Roots) -> Option<Refusal> {
    let keys = shape.public_keys > 0;
    let one_source = if keys {
        !shape.fulcio && !shape.pki
    } else {
        (shape.fulcio && !shape.pki) || (!shape.fulcio && shape.pki)
    };
    if !one_source {
        return Some(Refusal::Sources);
    }
    if shape.fulcio {
        if shape.rekor_keys == 0 {
            return Some(Refusal::FulcioWithoutRekor);
        }
        if shape.fulcio_incomplete {
            return Some(Refusal::FulcioIncomplete);
        }
    }
    if shape.pki {
        if shape.rekor_keys > 0 {
            return Some(Refusal::PkiWithRekor);
        }
        if shape.pki_nameless {
            return Some(Refusal::PkiNameless);
        }
    }
    None
}
