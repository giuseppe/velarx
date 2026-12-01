// SPDX-License-Identifier: Apache-2.0
//! The protobuf messages of a ttrpc call: `Request` and `Response` of
//! containerd/ttrpc (`request.proto`, Apache-2.0), with `google.rpc.Status`
//! and `google.protobuf.Any` as the Response carries them.  Field names and
//! numbers are those of the proto files, which this module is the
//! transcription of (prost derives the code; there is no `protoc` step).

/// The message of a call, the payload of a message of kind request.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Request {
    /// The full name of the service: `package.Service`.
    #[prost(string, tag = "1")]
    pub service: String,
    #[prost(string, tag = "2")]
    pub method: String,
    /// The protobuf of the argument of the method.
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
    /// What the caller waits at most for the answer, in nanoseconds; 0 for
    /// no limit.
    #[prost(int64, tag = "4")]
    pub timeout_nano: i64,
    #[prost(message, repeated, tag = "5")]
    pub metadata: Vec<KeyValue>,
}

/// The answer to a call, the payload of a message of kind response.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Response {
    /// Absent (or code 0) when the call worked.
    #[prost(message, optional, tag = "1")]
    pub status: Option<WireStatus>,
    #[prost(bytes = "vec", tag = "2")]
    pub payload: Vec<u8>,
}

/// `google.rpc.Status`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct WireStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(message, repeated, tag = "3")]
    pub details: Vec<Any>,
}

/// `google.protobuf.Any`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Any {
    #[prost(string, tag = "1")]
    pub type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// A pair of strings of the metadata of a call.
#[derive(Clone, PartialEq, prost::Message)]
pub struct KeyValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    /// The bytes a Go peer sends for `Request{Service: "a", Method: "b",
    /// Payload: [1], TimeoutNano: 5}`, written out by hand from the proto.
    #[test]
    fn a_request_has_the_wire_form_of_the_proto() {
        let bytes = [0x0a, 1, b'a', 0x12, 1, b'b', 0x1a, 1, 1, 0x20, 5];
        let r = Request::decode(&bytes[..]).unwrap();
        assert_eq!(
            r,
            Request {
                service: "a".into(),
                method: "b".into(),
                payload: vec![1],
                timeout_nano: 5,
                metadata: vec![],
            }
        );
        assert_eq!(r.encode_to_vec(), bytes);
    }

    #[test]
    fn a_response_with_a_status_has_the_wire_form_of_the_proto() {
        let bytes = [0x0a, 4, 0x08, 5, 0x12, 0, 0x12, 1, 7];
        let r = Response::decode(&bytes[..]).unwrap();
        let status = r.status.unwrap();
        assert_eq!((status.code, status.message.as_str()), (5, ""));
        assert_eq!(r.payload, vec![7]);
    }
}
