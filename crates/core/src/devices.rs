use serde_json::Value;

use crate::json::str_field;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    Desktop,
    Mobile,
    Browser,
    Extension,
    Cli,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub type_code: u64,
    pub created: Option<String>,
    pub last_active: Option<String>,
    pub current: bool,
}

impl Device {
    pub fn kind(&self) -> DeviceKind {
        match self.type_code {
            0 | 1 | 15 => DeviceKind::Mobile,
            2..=5 | 19 | 20 => DeviceKind::Extension,
            6..=8 | 16 => DeviceKind::Desktop,
            9..=14 | 17 | 18 | 26 => DeviceKind::Browser,
            23..=25 => DeviceKind::Cli,
            _ => DeviceKind::Other,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self.type_code {
            0 => "Android",
            1 => "iOS",
            2 => "Chrome extension",
            3 => "Firefox extension",
            4 => "Opera extension",
            5 => "Edge extension",
            6 => "Windows app",
            7 => "macOS app",
            8 => "Linux app",
            9 => "Web vault in Chrome",
            10 => "Web vault in Firefox",
            11 => "Web vault in Opera",
            12 => "Web vault in Edge",
            13 => "Web vault in Internet Explorer",
            14 => "Web vault",
            15 => "Android (Amazon)",
            16 => "Windows (UWP)",
            17 => "Web vault in Safari",
            18 => "Web vault in Vivaldi",
            19 => "Vivaldi extension",
            20 => "Safari extension",
            21 => "SDK",
            22 => "Server",
            23 => "Windows command line",
            24 => "macOS command line",
            25 => "Linux command line",
            26 => "Web vault in DuckDuckGo",
            _ => "Unknown device",
        }
    }

    pub fn last_seen(&self) -> Option<&str> {
        self.last_active.as_deref().or(self.created.as_deref())
    }
}

pub fn parse_devices(response: &Value, current_identifier: &str) -> Vec<Device> {
    let list = response.get("data").unwrap_or(response).as_array().cloned().unwrap_or_default();
    let mut devices: Vec<Device> = list
        .iter()
        .filter_map(|d| {
            let identifier = str_field(d, "identifier").unwrap_or_default();
            Some(Device {
                id: str_field(d, "id")?,
                current: !identifier.is_empty() && identifier.eq_ignore_ascii_case(current_identifier),
                identifier,
                name: str_field(d, "name").unwrap_or_default(),
                type_code: d.get("type").and_then(Value::as_u64).unwrap_or(u64::MAX),
                created: str_field(d, "creationDate"),
                last_active: str_field(d, "lastActivityDate"),
            })
        })
        .collect();
    devices.sort_by(|a, b| b.current.cmp(&a.current).then_with(|| b.last_seen().cmp(&a.last_seen())));
    devices
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lists_this_device_first_then_most_recent() {
        let response = json!({ "data": [
            { "id": "a", "identifier": "id-a", "name": "chrome", "type": 9, "creationDate": "2026-01-01T00:00:00Z" },
            { "id": "b", "identifier": "ID-ME", "name": "windows", "type": 6, "creationDate": "2025-01-01T00:00:00Z" },
            { "id": "c", "identifier": "id-c", "name": "android", "type": 0, "creationDate": "2025-06-01T00:00:00Z",
              "lastActivityDate": "2026-06-01T00:00:00Z" },
            { "identifier": "no-id" }
        ]});
        let devices = parse_devices(&response, "id-me");
        let order: Vec<&str> = devices.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(order, ["b", "c", "a"]);
        assert!(devices[0].current && !devices[1].current);
        assert_eq!((devices[0].kind(), devices[0].type_name()), (DeviceKind::Desktop, "Windows app"));
        assert_eq!((devices[1].kind(), devices[2].kind()), (DeviceKind::Mobile, DeviceKind::Browser));
        assert_eq!(devices[1].last_seen(), Some("2026-06-01T00:00:00Z"));
    }
}
