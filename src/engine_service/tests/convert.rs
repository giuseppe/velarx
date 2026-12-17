// SPDX-License-Identifier: Apache-2.0
//! The conversions and the checks of the arguments of a call.

use super::*;

/// A create that is refused because the NRI plugins were shown another
/// container is an `InvalidState` with the cause the CRI frontend asks
/// them again by; a refusal of the policy is an `InvalidArgument`.
#[test]
fn a_changed_draft_is_an_invalid_state_with_its_cause() {
    use crate::api::ops::container::{container_state, container_status};
    use velarx_core::services::ContainerError;
    let failed = |e: ContainerError| {
        let (status, state, cause) = (container_status(&e), container_state(&e), e.cause());
        let op = crate::api::ops::Error::new(status, e.to_string())
            .with_state(state)
            .with_cause(cause);
        api_error(container_failure(op), ErrorKind::Container)
    };
    match failed(ContainerError::NriDraftChanged("changed".into())) {
        EngineError::InvalidState { cause, .. } => {
            assert_eq!(cause, velarx_proto::nri::DRAFT_CHANGED)
        }
        e => panic!("{e:?}"),
    }
    match failed(ContainerError::InvalidArgument(
        "NRI plugin 10-a: no".into(),
    )) {
        EngineError::InvalidArgument { message, .. } => assert!(message.contains("10-a")),
        e => panic!("{e:?}"),
    }
}

/// A start of the service manager (`ContainerStart`, `PodRun` with
/// `service`) goes by the records: digests given to it are refused, not
/// dropped.
#[test]
fn a_start_of_the_service_manager_takes_no_digest() {
    use velarx_core::services::StartCheck;
    let digests = vec![format!("sha256:{}", "a".repeat(64))];
    let e = start_check(digests.clone(), Some(true), None).unwrap_err();
    assert!(e.message().contains("it takes none"), "{e:?}");
    assert!(matches!(
        start_check(Vec::new(), Some(true), None),
        Ok(StartCheck::Engine)
    ));
    assert!(matches!(
        start_check(digests, None, None),
        Ok(StartCheck::User { option: true, .. })
    ));
}

#[test]
fn filters_are_bounded() {
    let many = vec![Filter::default(); MAX_FILTERS + 1];
    assert!(matches!(
        filters_of(many),
        Err(EngineError::InvalidArgument { .. })
    ));
    let ok = filters_of(vec![Filter {
        key: "label".into(),
        values: vec!["a".into()],
        empty_value_only: None,
    }])
    .unwrap();
    assert_eq!(ok.get("label"), ["a".to_string()]);
}

/// An annotation filter value is read as given too, and is never the empty
/// value only: `KEY=NUL` is the value NUL, `KEY=` any value.
#[test]
fn an_annotation_filter_value_is_read_as_given() {
    use velarx_proto::godecode::label_matches;
    let (nul, empty, other) = ([("k", "\0")], [("k", "")], [("k", "v")]);
    for key in ["annotation", "annotation!"] {
        let spec = |value: &str| {
            let f = filters_of(vec![Filter {
                key: key.into(),
                values: vec![value.into()],
                empty_value_only: Some(true),
            }])
            .unwrap();
            f.get(key)[0].clone()
        };
        let literal = spec("k=\0");
        assert!(label_matches(nul, &literal), "{key}");
        assert!(!label_matches(empty, &literal), "{key}");
        let any = spec("k=");
        assert!(
            label_matches(empty, &any) && label_matches(other, &any),
            "{key}"
        );
    }
}

/// A label filter value of a typed call is read as given: `KEY=` is any
/// value and `KEY=NUL` the value NUL; only the typed flag makes `KEY=` the
/// empty value only.
#[test]
fn a_label_filter_value_selects_no_mode() {
    use velarx_proto::godecode::label_matches;
    let spec = |value: &str, empty_value_only| {
        let f = filters_of(vec![Filter {
            key: "label".into(),
            values: vec![value.into()],
            empty_value_only,
        }])
        .unwrap();
        f.get("label")[0].clone()
    };
    let (nul, empty, other) = ([("k", "\0")], [("k", "")], [("k", "v")]);
    let literal = spec("k=\0", None);
    assert!(label_matches(nul, &literal) && !label_matches(empty, &literal));
    let any = spec("k=", None);
    assert!(label_matches(empty, &any) && label_matches(other, &any));
    let exact = spec("k=", Some(true));
    assert!(label_matches(empty, &exact) && !label_matches(other, &exact));
    assert!(!label_matches(nul, &exact));
    let literal = spec("k=\0", Some(true));
    assert!(label_matches(nul, &literal) && !label_matches(empty, &literal));
}

#[test]
fn a_filter_given_twice_is_refused() {
    // (the first would be the only one some of the calls read)
    let pod = |values: &[&str]| Filter {
        key: "pod".into(),
        values: values.iter().map(|v| v.to_string()).collect(),
        empty_value_only: None,
    };
    let e = filters_of(vec![pod(&[]), pod(&["web"])]).unwrap_err();
    assert!(matches!(e, EngineError::InvalidArgument { .. }), "{e:?}");
    assert!(e.message().contains("pod"), "{e:?}");
}
