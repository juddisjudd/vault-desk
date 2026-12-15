use serde_json::{Map, Value};

pub fn normalize_keys(value: Value) -> Value {
    match value {
        Value::Object(mut map) => {
            if map.keys().any(|k| k.as_bytes().first().is_some_and(u8::is_ascii_uppercase)) {
                Value::Object(
                    map.into_iter().map(|(k, v)| (lower_first(k), normalize_keys(v))).collect::<Map<String, Value>>(),
                )
            } else {
                for v in map.values_mut() {
                    let owned = std::mem::replace(v, Value::Null);
                    *v = normalize_keys(owned);
                }
                Value::Object(map)
            }
        }
        Value::Array(mut items) => {
            for item in &mut items {
                let owned = std::mem::replace(item, Value::Null);
                *item = normalize_keys(owned);
            }
            Value::Array(items)
        }
        other => other,
    }
}

fn lower_first(mut key: String) -> String {
    if let Some(first) = key.as_bytes().first()
        && first.is_ascii_uppercase()
    {
        // ASCII uppercase bytes are single-byte UTF-8 scalars, so mutating byte 0 preserves UTF-8.
        unsafe { key.as_bytes_mut()[0] = first.to_ascii_lowercase() };
    }
    key
}

pub fn str_field(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lowercases_first_letter_recursively() {
        let v = normalize_keys(json!({ "Key": 1, "PrivateKey": { "Inner": [ { "A": 2 } ] }, "access_token": "x" }));
        assert_eq!(v, json!({ "key": 1, "privateKey": { "inner": [ { "a": 2 } ] }, "access_token": "x" }));
    }
}
