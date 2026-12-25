//! What several targets share.

use std::path::PathBuf;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// A JSON document that keeps repeated object keys, which `serde_json::Value` drops. The targets use it to read a
/// file independently of the code under test.
#[derive(Debug)]
pub enum Json {
    Map(Vec<(String, Json)>),
    Seq(Vec<Json>),
    Str(String),
    Other,
}

impl Json {
    /// Every value of `key`, repeated ones included.
    pub fn all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Json> {
        let entries = if let Json::Map(m) = self { m.as_slice() } else { &[] };
        entries.iter().filter(move |(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn items(&self) -> &[Json] {
        if let Json::Seq(s) = self { s } else { &[] }
    }

    pub fn str(&self) -> Option<&str> {
        if let Json::Str(s) = self { Some(s) } else { None }
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Json;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut m = Vec::new();
                while let Some(e) = a.next_entry()? {
                    m.push(e);
                }
                Ok(Json::Map(m))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut s = Vec::new();
                while let Some(e) = a.next_element()? {
                    s.push(e);
                }
                Ok(Json::Seq(s))
            }
            fn visit_str<E>(self, s: &str) -> Result<Json, E> {
                Ok(Json::Str(s.into()))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Other)
            }
        }
        d.deserialize_any(V)
    }
}

/// Equal, except that two non-integer numbers may differ in the last digits: serde_json reads those to the nearest
/// or next-nearest f64.
pub fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) if x.is_f64() && y.is_f64() => {
            let (x, y) = (x.as_f64().unwrap(), y.as_f64().unwrap());
            (x - y).abs() <= x.abs().max(y.abs()) * 1e-12 + f64::MIN_POSITIVE
        }
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same(x, y)),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| same(v, w)))
        }
        _ => a == b,
    }
}

/// This process's scratch directory, in RAM where there is /dev/shm: the code under test syncs every file.
pub fn scratch(name: &str) -> PathBuf {
    let shm = PathBuf::from("/dev/shm");
    let base = if shm.is_dir() { shm } else { std::env::temp_dir() };
    let dir = base.join(format!("pqkeygen-fuzz-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
