//! Strict JSON for files that decide what is signed, and their text on a screen.

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// A JSON value with no repeated object key at any depth. serde_json's own `Value` keeps the last of two equal keys, so
/// a second `used_leaf_ranges` in an item would hide the leaves of the first.
struct UniqueKeys(Value);

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Value;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
                let mut m = Map::new();
                while let Some((k, UniqueKeys(v))) = entries.next_entry::<String, _>()? {
                    if m.contains_key(&k) {
                        return Err(A::Error::custom(format!("repeated key {k:?}")));
                    }
                    m.insert(k, v);
                }
                Ok(Value::Object(m))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
                let mut s = Vec::new();
                while let Some(UniqueKeys(v)) = items.next_element()? {
                    s.push(v);
                }
                Ok(Value::Array(s))
            }

            fn visit_str<E>(self, s: &str) -> Result<Value, E> {
                Ok(s.into())
            }

            fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
                Ok(b.into())
            }

            fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
                Ok(n.into())
            }

            fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
                Ok(n.into())
            }

            fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
                Ok(n.into())
            }

            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
        }
        d.deserialize_any(V).map(UniqueKeys)
    }
}

/// Parses a JSON document. A key that is twice in one object is an error.
pub fn strict(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(bytes).map(|UniqueKeys(v)| v).map_err(|e| printable(&e.to_string(), 200))
}

/// `s` as it may go to a screen: printable ASCII only, `?` for the rest, at most `max` characters. Text from a file
/// could otherwise move the cursor or fill the screen.
pub fn printable(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).map(|c| if c == ' ' || c.is_ascii_graphic() { c } else { '?' }).collect();
    if s.chars().nth(max).is_some() {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_for_the_screen() {
        assert_eq!(printable("a\x1b[2Jb\n\u{202e}c", 20), "a?[2Jb??c");
        assert_eq!(printable("abcdef", 3), "abc...");
        assert_eq!(printable("abc", 3), "abc");
    }

    #[test]
    fn repeated_keys_and_numbers_that_are_none() {
        assert!(strict(br#"{"a":{"b":1,"b":1}}"#).unwrap_err().contains("repeated key"));
        assert!(strict(br#"{"a":NaN}"#).is_err());
        assert!(strict(br#"[1,2,{}]"#).is_ok());
    }
}
