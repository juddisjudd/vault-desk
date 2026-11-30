use serde_json::{Map, Value};

pub fn normalize_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter().map(|(k, v)| (lower_first(&k), normalize_keys(v))).collect::<Map<String, Value>>(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(normalize_keys).collect()),
        other => other,
    }
}

fn lower_first(key: &str) -> String {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) if first.is_ascii_uppercase() => first.to_ascii_lowercase().to_string() + chars.as_str(),
        _ => key.to_string(),
    }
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
