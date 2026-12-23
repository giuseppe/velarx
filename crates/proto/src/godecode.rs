// SPDX-License-Identifier: Apache-2.0
//! Request bodies decoded the way podman's handlers decode them, with Go's
//! `json.NewDecoder(r.Body).Decode(&v)`: the names of the members of an
//! object match the fields of a struct without regard to case when no name
//! matches exactly, and what follows the first JSON value is ignored.

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, IntoDeserializer, MapAccess, SeqAccess,
    Visitor,
};
use serde_json::{Map, Value};

/// A field the Go clients encode as `null` when it is empty.
pub fn nullable<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    Ok(<Option<T> as serde::Deserialize>::deserialize(d)?.unwrap_or_default())
}

/// Go's strconv.ParseBool.
pub fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// podman's label match (MatchLabelFilters) of a label filter as the
/// engine keeps it ([`engine_label_spec`]): `KEY` is a label that is there,
/// `KEY=VALUE` one with that value; an empty VALUE is any value, a NUL alone
/// the empty one.  A KEY with a `*` is a pattern found anywhere in the name of
/// a label (`matchPattern`).
pub fn label_matches<K: AsRef<str>, V: AsRef<str>>(
    labels: impl IntoIterator<Item = (K, V)>,
    spec: &str,
) -> bool {
    let (k, v) = spec.split_once('=').unwrap_or((spec, ""));
    let any = v.is_empty();
    let v = v.strip_prefix('\0').unwrap_or(v);
    labels.into_iter().any(|(lk, lv)| {
        (any || v == lv.as_ref()) && (lk.as_ref() == k || key_pattern_matches(k, lk.as_ref()))
    })
}

/// podman's `matchPattern`: Go's `filepath.Match` of `*PATTERN*`, where a
/// slash is a character as any other; only a PATTERN with a `*` is one.
fn key_pattern_matches(pattern: &str, name: &str) -> bool {
    if !pattern.contains('*') {
        return false;
    }
    let pattern: Vec<char> = format!("*{pattern}*").chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut p, mut n) = (0, 0);
    // the last `*` and the character it ends before: it takes one more when
    // what follows it does not match
    let mut star = None;
    while n < name.len() || p < pattern.len() {
        if pattern.get(p) == Some(&'*') {
            star = Some((p, n));
            p += 1;
            continue;
        }
        if let Some(next) = name.get(n).and_then(|c| match_one(&pattern[p..], *c)) {
            p += next;
            n += 1;
            continue;
        }
        match star {
            Some((at, from)) if from < name.len() => {
                star = Some((at, from + 1));
                (p, n) = (at + 1, from + 1);
            }
            _ => return false,
        }
    }
    true
}

/// How long the item at the start of a pattern of Go's `filepath.Match` is
/// (a character, `?`, `[a-z]`, `[^a-z]`, a `\\` and what it escapes) if it
/// matches `c`; none too for one that is not whole.
fn match_one(pattern: &[char], c: char) -> Option<usize> {
    // (the character at `i`, maybe escaped, and where the next one is)
    let plain = |i: usize| match pattern.get(i)? {
        '\\' => Some((*pattern.get(i + 1)?, i + 2)),
        other => Some((*other, i + 1)),
    };
    match pattern.first()? {
        '?' => Some(1),
        '[' => {
            let negated = pattern.get(1) == Some(&'^');
            let mut i = 1 + usize::from(negated);
            let (mut found, first) = (false, i);
            loop {
                match pattern.get(i)? {
                    ']' if i > first => return (found != negated).then_some(i + 1),
                    ']' | '-' => return None,
                    _ => {}
                }
                let (low, next) = plain(i)?;
                let mut high = low;
                i = next;
                if pattern.get(i) == Some(&'-') {
                    if matches!(pattern.get(i + 1)?, ']' | '-') {
                        return None;
                    }
                    (high, i) = plain(i + 1)?;
                }
                found |= low <= c && c <= high;
            }
        }
        _ => {
            let (want, next) = plain(0)?;
            (want == c).then_some(next)
        }
    }
}

/// The label filter `spec` of a call as the engine keeps it: a VALUE of
/// `KEY=VALUE` that starts with a NUL gets one more, and an empty one is a
/// NUL alone when it is the empty value only (`empty_value_only`).  So no
/// value a call gives is read as the empty value only.
pub fn engine_label_spec(mut spec: String, empty_value_only: bool) -> String {
    if let Some(eq) = spec.find('=') {
        let value = &spec[eq + 1..];
        if value.starts_with('\0') || (value.is_empty() && empty_value_only) {
            spec.insert(eq + 1, '\0');
        }
    }
    spec
}

/// Query filters: key to values.
#[derive(Debug, Default, Clone)]
pub struct Filters(pub Vec<(String, Vec<String>)>);

/// Why the `filters` of a query do not parse: the error of Go's JSON decoder.
#[derive(Debug)]
pub struct FiltersError(pub String);

impl Filters {
    /// The `filters` of a query; podman's handlers fail with a 500 and the
    /// error of Go's JSON decoder as the cause (the pods' with a 400).
    pub fn parse(s: &str) -> Result<Self, FiltersError> {
        let v: Value =
            serde_json::from_str(s).map_err(|e| FiltersError(go_error(s.as_bytes(), &e)))?;
        let obj = v.as_object().ok_or_else(|| {
            FiltersError("json: cannot unmarshal into Go value of type map[string][]string".into())
        })?;
        let mut out = Vec::new();
        for (k, v) in obj {
            let values = match v {
                Value::Array(a) => a
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect(),
                Value::Object(o) => o
                    .iter()
                    .filter(|(_, v)| v.as_bool().unwrap_or(true))
                    .map(|(k, _)| k.clone())
                    .collect(),
                Value::String(s) => vec![s.clone()],
                _ => Vec::new(),
            };
            out.push((k.clone(), values));
        }
        Ok(Self(out))
    }

    pub fn get(&self, key: &str) -> &[String] {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }
}

/// The first JSON value of `b` as a `T`.
pub fn from_slice<T: DeserializeOwned>(b: &[u8]) -> Result<T, serde_json::Error> {
    T::deserialize(GoValue(first_value(b)?))
}

/// The first JSON value of `b`; an empty body is an error, as for Go.
pub fn first_value(b: &[u8]) -> Result<Value, serde_json::Error> {
    match serde_json::Deserializer::from_slice(b)
        .into_iter::<Value>()
        .next()
    {
        Some(v) => v,
        None => Err(de::Error::custom("EOF")),
    }
}

/// The message of Go's JSON decoder for the error `e` of decoding `input`,
/// for the clients that match it: the two that podman's handlers give for
/// bad filters, else serde's.
pub fn go_error(input: &[u8], e: &serde_json::Error) -> String {
    if e.is_eof() {
        return "unexpected end of JSON input".into();
    }
    // serde counts lines and columns from 1, in bytes
    let line_start = input
        .split(|&b| b == b'\n')
        .take(e.line().saturating_sub(1))
        .map(|l| l.len() + 1)
        .sum::<usize>();
    let at = input
        .get(line_start + e.column().saturating_sub(1))
        .copied();
    match at {
        Some(c) if e.is_syntax() && e.to_string().starts_with("expected value") => {
            format!(
                "invalid character {:?} looking for beginning of value",
                c as char
            )
        }
        _ => e.to_string(),
    }
}

/// A `Value` that gives the members of its objects to the fields of a
/// struct like Go does, and so do its elements.
struct GoValue(pub Value);

/// Rename the members of `map` to the field of `fields` they match without
/// case, unless they match one exactly.
fn match_fields(map: Map<String, Value>, fields: &[&str]) -> Map<String, Value> {
    if map.keys().all(|k| fields.contains(&k.as_str())) {
        return map;
    }
    let mut out = Map::new();
    for (k, v) in map {
        let name = if fields.contains(&k.as_str()) {
            k
        } else {
            match fields.iter().find(|f| f.eq_ignore_ascii_case(&k)) {
                Some(f) => f.to_string(),
                None => k,
            }
        };
        // Go keeps the last of the members that match the same field.
        out.insert(name, v);
    }
    out
}

struct GoMap {
    iter: serde_json::map::IntoIter,
    value: Option<Value>,
}

impl<'de> MapAccess<'de> for GoMap {
    type Error = serde_json::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        match self.iter.next() {
            Some((k, v)) => {
                self.value = Some(v);
                seed.deserialize(k.into_deserializer()).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        match self.value.take() {
            Some(v) => seed.deserialize(GoValue(v)),
            None => Err(de::Error::custom("a value without a key")),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct GoSeq(std::vec::IntoIter<Value>);

impl<'de> SeqAccess<'de> for GoSeq {
    type Error = serde_json::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        match self.0.next() {
            Some(v) => seed.deserialize(GoValue(v)).map(Some),
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.0.len())
    }
}

fn visit_map<'de, V: Visitor<'de>>(
    map: Map<String, Value>,
    visitor: V,
) -> Result<V::Value, serde_json::Error> {
    visitor.visit_map(GoMap {
        iter: map.into_iter(),
        value: None,
    })
}

impl<'de> Deserializer<'de> for GoValue {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Object(map) => visit_map(map, visitor),
            Value::Array(a) => visitor.visit_seq(GoSeq(a.into_iter())),
            v => v.deserialize_any(visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Null => visitor.visit_none(),
            v => visitor.visit_some(GoValue(v)),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Object(map) => visit_map(match_fields(map, fields), visitor),
            v => GoValue(v).deserialize_any(visitor),
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_enum(name, variants, visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map identifier
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::collections::HashMap;

    /// A label key with a `*` is podman's pattern: a prune with
    /// `label!=keep*` keeps every volume with a label that has `keep`.
    #[test]
    fn a_label_key_with_a_star_is_a_pattern() {
        let has = |label: &str, spec: &str| {
            let (k, v) = label.split_once('=').unwrap_or((label, ""));
            label_matches([(k, v)], spec)
        };
        for (label, spec) in [
            ("keep-this", "keep*"),
            ("my.keep/it", "keep*"),
            ("a/b/c", "a*c"),
            ("keep=1", "ke*p=1"),
            ("abc", "*"),
            ("xb1y", "[a-c][^x]*"),
            ("a*b", "a\\**"),
        ] {
            assert!(has(label, spec), "{label} {spec}");
        }
        for (label, spec) in [
            // (no `*`: the name itself)
            ("keep-this", "keep"),
            ("keep-this", "kee?-this"),
            ("kept", "keep*"),
            ("keep=1", "ke*p=2"),
            // (a pattern that is not one matches nothing)
            ("keep", "keep*["),
            ("keep", "[]*"),
        ] {
            assert!(!has(label, spec), "{label} {spec}");
        }
    }

    /// podman's label match, whatever map the labels are in: `KEY` is a
    /// label that is there (any value, the empty one too), `KEY=VALUE` one
    /// with that value, `KEY=` one with any; a value may hold `=`.
    #[test]
    fn a_label_matches_by_key_or_by_key_and_value() {
        let labels: std::collections::BTreeMap<String, String> =
            [("a", "1"), ("e", ""), ("x", "y=z")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        for (spec, want) in [
            ("a", true),
            ("a=1", true),
            ("a=2", false),
            ("a=", true),
            ("e", true),
            ("e=", true),
            ("x=y=z", true),
            ("x=y", false),
            ("b", false),
            ("1", false),
        ] {
            assert_eq!(label_matches(&labels, spec), want, "{spec}");
        }
    }

    /// A NUL that starts a value is kept as an escape, and a NUL alone is
    /// the empty value only: no value a call gives is.
    #[test]
    fn a_label_spec_of_the_engine_reads_a_nul_as_given() {
        let (nul, empty, other) = ([("k", "\0")], [("k", "")], [("k", "v")]);
        for (spec, exact, want) in [
            ("k=", false, [true, true, true]),
            ("k=", true, [false, true, false]),
            ("k=\0", false, [true, false, false]),
            ("k=\0", true, [true, false, false]),
            ("k=\0v", false, [false, false, false]),
            ("k=v", true, [false, false, true]),
            ("k", true, [true, true, true]),
        ] {
            let spec = engine_label_spec(spec.to_string(), exact);
            let got = [nul, empty, other].map(|l| label_matches(l, &spec));
            assert_eq!(got, want, "{spec:?} {exact}");
        }
    }

    #[test]
    fn filters_shapes() {
        let f = Filters::parse(r#"{"a":["x","y"],"b":{"z":true,"w":false},"c":"s"}"#).unwrap();
        assert_eq!(f.get("a"), ["x", "y"]);
        assert_eq!(f.get("b"), ["z"]);
        assert_eq!(f.get("c"), ["s"]);
        assert!(f.get("none").is_empty());
        assert!(Filters::parse("[1]").is_err());
    }

    /// Go's ParseBool: three spellings of each case, not any mix of case
    /// (the build route lower-cased the value before).
    #[test]
    fn a_bool_is_read_as_go_reads_it() {
        for t in ["1", "t", "T", "true", "TRUE", "True"] {
            assert_eq!(parse_bool(t), Some(true), "{t}");
        }
        for f in ["0", "f", "F", "false", "FALSE", "False"] {
            assert_eq!(parse_bool(f), Some(false), "{f}");
        }
        for bad in ["tRUE", "yes", "", " true", "2"] {
            assert_eq!(parse_bool(bad), None, "{bad}");
        }
    }

    #[derive(Deserialize, Debug, PartialEq, Default)]
    struct Inner {
        #[serde(rename = "Subnet")]
        subnet: String,
    }

    #[derive(Deserialize, Debug, PartialEq, Default)]
    #[serde(default)]
    struct Outer {
        name: String,
        #[serde(rename = "Labels")]
        labels: HashMap<String, String>,
        inner: Option<Inner>,
        list: Vec<Inner>,
        count: u32,
    }

    #[test]
    fn members_match_fields_without_case() {
        let o: Outer = from_slice(
            br#"{"Name":"a","labels":{"Keep":"Case"},"Inner":{"subnet":"x"},"LIST":[{"SUBNET":"y"}],"Count":3}"#,
        )
        .unwrap();
        assert_eq!(o.name, "a");
        assert_eq!(o.labels.get("Keep").map(String::as_str), Some("Case"));
        assert_eq!(o.inner, Some(Inner { subnet: "x".into() }));
        assert_eq!(o.list, vec![Inner { subnet: "y".into() }]);
        assert_eq!(o.count, 3);
    }

    #[test]
    fn an_exact_name_wins() {
        let o: Outer = from_slice(br#"{"NAME":"no","name":"yes"}"#).unwrap();
        assert_eq!(o.name, "yes");
    }

    #[test]
    fn what_follows_the_first_value_is_ignored() {
        let o: Outer = from_slice(br#"{"name":"a"}} trailing"#).unwrap();
        assert_eq!(o.name, "a");
        assert!(from_slice::<Outer>(b"  ").is_err());
        assert!(from_slice::<Outer>(br#"{"name":"#).is_err());
    }

    #[test]
    fn errors_read_like_go() {
        let err = |s: &str| {
            let e = serde_json::from_str::<Value>(s).unwrap_err();
            go_error(s.as_bytes(), &e)
        };
        assert_eq!(
            err("garb1age}"),
            "invalid character 'g' looking for beginning of value"
        );
        assert_eq!(err("{\"label\":[\"testl"), "unexpected end of JSON input");
        assert_eq!(err(""), "unexpected end of JSON input");
        assert_eq!(
            err("{\"a\":\n x}"),
            "invalid character 'x' looking for beginning of value"
        );
    }

    #[test]
    fn types_are_still_checked() {
        assert!(from_slice::<Outer>(br#"{"count":"x"}"#).is_err());
        let v: Value = from_slice(br#"{"A":[1,{"b":null}]}"#).unwrap();
        assert_eq!(v, serde_json::json!({"A":[1,{"b":null}]}));
    }
}
