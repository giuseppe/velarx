// SPDX-License-Identifier: Apache-2.0
//! What a JSON value of a request says.

use serde_json::Value;

/// Whether a setting has a value, as the clients of the API send the zero
/// values of what they do not use: null, false, zero, an empty string, and
/// a list or an object that holds nothing that has one (`[]`, `[0]`,
/// `[""]`, `{"a": []}`) are none.
pub fn is_set(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => a.iter().any(is_set),
        Value::Object(o) => o.values().any(is_set),
    }
}

#[cfg(test)]
mod tests {
    use super::is_set;
    use serde_json::json;

    #[test]
    fn a_zero_value_sets_nothing() {
        for none in [
            json!(null),
            json!(false),
            json!(0),
            json!(0.0),
            json!(""),
            json!([]),
            json!([0]),
            json!([""]),
            json!([null, false, []]),
            json!({}),
            json!({"a": [0], "b": {"c": ""}}),
        ] {
            assert!(!is_set(&none), "{none}");
        }
    }

    #[test]
    fn a_value_anywhere_sets_it() {
        for some in [
            json!(true),
            json!(1),
            json!(-1),
            json!("x"),
            json!([0, 1]),
            json!(["", "x"]),
            json!({"a": {"b": [0, "x"]}}),
        ] {
            assert!(is_set(&some), "{some}");
        }
    }
}
