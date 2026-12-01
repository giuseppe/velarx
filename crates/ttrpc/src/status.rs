// SPDX-License-Identifier: Apache-2.0
//! The status of a call: a code of gRPC and a text.

use crate::message::WireStatus;

/// The codes of gRPC (`google.rpc.Code`), which ttrpc uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Code {
    Ok = 0,
    Cancelled,
    Unknown,
    InvalidArgument,
    DeadlineExceeded,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    ResourceExhausted,
    FailedPrecondition,
    Aborted,
    OutOfRange,
    Unimplemented,
    Internal,
    Unavailable,
    DataLoss,
    Unauthenticated,
}

impl Code {
    const ALL: [Code; 17] = [
        Code::Ok,
        Code::Cancelled,
        Code::Unknown,
        Code::InvalidArgument,
        Code::DeadlineExceeded,
        Code::NotFound,
        Code::AlreadyExists,
        Code::PermissionDenied,
        Code::ResourceExhausted,
        Code::FailedPrecondition,
        Code::Aborted,
        Code::OutOfRange,
        Code::Unimplemented,
        Code::Internal,
        Code::Unavailable,
        Code::DataLoss,
        Code::Unauthenticated,
    ];

    /// The number on the wire.
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    /// The code of a number of the wire; a number that is no code is
    /// `Unknown`, as gRPC reads it.
    pub fn from_i32(n: i32) -> Code {
        usize::try_from(n)
            .ok()
            .and_then(|i| Code::ALL.get(i))
            .copied()
            .unwrap_or(Code::Unknown)
    }
}

/// How a call ended when it did not work: the code and the text the other
/// side gave.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message} (code {code:?})")]
pub struct Status {
    pub code: Code,
    pub message: String,
}

impl Status {
    pub fn new(code: Code, message: impl Into<String>) -> Status {
        Status {
            code,
            message: message.into(),
        }
    }

    /// The status of a response that has one; `None` when it says the call
    /// worked.
    pub(crate) fn from_wire(w: Option<WireStatus>) -> Option<Status> {
        let w = w?;
        if w.code == 0 {
            return None;
        }
        Some(Status::new(Code::from_i32(w.code), w.message))
    }

    pub(crate) fn to_wire(&self) -> WireStatus {
        WireStatus {
            code: self.code.as_i32(),
            message: self.message.clone(),
            details: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_has_its_number_back() {
        for (n, c) in Code::ALL.iter().enumerate() {
            assert_eq!(c.as_i32(), n as i32);
            assert_eq!(Code::from_i32(n as i32), *c);
        }
    }

    #[test]
    fn a_number_that_is_no_code_is_unknown() {
        for n in [-1, 17, 1000, i32::MAX, i32::MIN] {
            assert_eq!(Code::from_i32(n), Code::Unknown);
        }
    }

    /// A number that is no code is an error, not a call that worked.
    #[test]
    fn only_code_zero_is_success() {
        assert_eq!(Status::from_wire(None), None);
        let ok = WireStatus {
            code: 0,
            message: "ignored".into(),
            details: vec![],
        };
        assert_eq!(Status::from_wire(Some(ok)), None);
        let odd = WireStatus {
            code: -4,
            message: "m".into(),
            details: vec![],
        };
        assert_eq!(
            Status::from_wire(Some(odd)),
            Some(Status::new(Code::Unknown, "m"))
        );
    }
}
