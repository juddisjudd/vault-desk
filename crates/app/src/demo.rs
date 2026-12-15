use serde_json::{Value, json};
use vault_desk_core::api::{ApiClient, DeviceInfo};
use vault_desk_core::crypto::{KdfParams, SymmetricKey, derive_master_key};
use vault_desk_core::sends::{SendDraft, SendKind};
use vault_desk_core::session::Session;
use vault_desk_core::store::AccountState;
use vault_desk_core::vault::Vault;

pub const EMAIL: &str = "demo@vaultdesk.app";
pub const PASSWORD: &str = "demo";

fn demo_sends(key: &SymmetricKey) -> Vec<Value> {
    let now = jiff::Timestamp::now();
    let days = |n: i64| now + jiff::SignedDuration::from_hours(24 * n);
    let mut wifi = SendDraft::new(SendKind::Text);
    wifi.name = "Guest Wi-Fi".into();
    wifi.text = "Network: Pine-Guest
Password: maple-otter-42"
        .into();
    wifi.hidden = true;
    wifi.max_access_count = Some(5);
    wifi.deletion_date = days(3);
    let mut lease = SendDraft::new(SendKind::File);
    lease.name = "Signed lease".into();
    lease.file_name = "lease-2027.pdf".into();
    lease.password = Some("demo".into());
    lease.notes = "Sent to the landlord.".into();
    lease.deletion_date = days(14);
    lease.expiration_date = Some(days(7));
    let mut code = SendDraft::new(SendKind::Text);
    code.name = "Door code for the sitter".into();
    code.text = "4719#".into();
    code.max_access_count = Some(1);
    code.deletion_date = days(2);
    [("s-wifi", wifi, 2, None), ("s-lease", lease, 0, Some(&b"%PDF-1.7 demo"[..])), ("s-code", code, 1, None)]
        .into_iter()
        .map(|(id, draft, opens, file)| {
            let mut raw = draft.encrypt(key, None, file).expect("demo send").body;
            raw["id"] = json!(id);
            raw["accessId"] = json!(format!("{id}-access"));
            raw["accessCount"] = json!(opens);
            raw["revisionDate"] = json!("2026-11-30T09:40:00Z");
            if raw["file"].is_object() {
                raw["file"]["id"] = json!("file-1");
                raw["file"]["size"] = json!("248913");
            }
            raw
        })
        .collect()
}

pub fn session() -> Session {
    let key = SymmetricKey::generate();
    let e = |s: &str| Value::String(key.encrypt_str(s).unwrap());
    let login = |id: &str,
                 name: &str,
                 user: &str,
                 pass: &str,
                 uri: &str,
                 folder: Option<&str>,
                 fav: bool,
                 totp: Option<&str>| {
        json!({
            "id": id, "type": 1, "name": e(name), "favorite": fav, "folderId": folder, "organizationId": null,
            "revisionDate": "2026-11-28T14:12:00Z", "edit": true, "viewPassword": true, "reprompt": 0, "deletedDate": null,
            "login": { "username": e(user), "password": e(pass), "totp": totp.map(e),
                       "uris": [ { "uri": e(uri), "match": null } ] },
            "fields": null, "passwordHistory": null
        })
    };
    let mut ciphers = vec![
        login(
            "c01",
            "GitHub",
            "octo-dev",
            "x7#Lq9!vT2mZ",
            "https://github.com",
            Some("f-work"),
            true,
            Some("JBSWY3DPEHPK3PXP"),
        ),
        login(
            "c02",
            "Proxmox",
            "root@pam",
            "N0t-the-real-one",
            "https://pve.home.arpa:8006",
            Some("f-home"),
            false,
            None,
        ),
        login(
            "c03",
            "Cloudflare",
            "ops@example.com",
            "cF!8sd0-2kq",
            "https://dash.cloudflare.com",
            Some("f-work"),
            true,
            Some("otpauth://totp/Cloudflare?secret=KRSXG5CTMVRXEZLU&digits=6"),
        ),
        login(
            "c04",
            "Bank of the Pines",
            "jordan.p",
            "Spr1ng-river-42",
            "https://bankofthepines.example",
            Some("f-finance"),
            false,
            None,
        ),
        login("c05", "Steam", "pinegamer", "hunter2hunter2", "https://store.steampowered.com", None, false, None),
        login("c06", "Unraid", "admin", "tower-pass-9", "http://tower.local", Some("f-home"), false, None),
        login("c07", "Discord", "pine#0042", "d1sc0rd-!", "https://discord.com", None, false, Some("GEZDGNBVGY3TQOJQ")),
        login("c08", "Router", "admin", "admin", "192.168.1.1", Some("f-home"), false, None),
    ];
    ciphers[1]["fields"] = json!([ { "name": e("API token ID"), "value": e("root@pam!deploy"), "type": 0, "linkedId": null },
                                   { "name": e("API secret"), "value": e("2f1c-9a7e-44b1"), "type": 1, "linkedId": null } ]);
    ciphers[3]["notes"] = e("Branch: Pine Street\nSecurity questions are in the identity item.");
    ciphers[3]["passwordHistory"] =
        json!([ { "password": e("Winter-river-41"), "lastUsedDate": "2026-08-01T09:00:00Z" } ]);
    ciphers[3]["reprompt"] = json!(1);
    ciphers.push(json!({
        "id": "c10", "type": 3, "name": e("Visa Everyday"), "favorite": false, "folderId": "f-finance", "organizationId": null,
        "revisionDate": "2026-10-03T10:00:00Z", "edit": true, "viewPassword": true, "reprompt": 0, "deletedDate": null,
        "card": { "cardholderName": e("Jordan Pine"), "brand": e("Visa"), "number": e("4111111111111111"),
                  "expMonth": e("8"), "expYear": e("2029"), "code": e("123") }
    }));
    ciphers.push(json!({
        "id": "c11", "type": 4, "name": e("Personal identity"), "favorite": false, "folderId": null, "organizationId": null,
        "revisionDate": "2026-09-14T10:00:00Z", "edit": true, "viewPassword": true, "reprompt": 0, "deletedDate": null,
        "identity": { "firstName": e("Jordan"), "lastName": e("Pine"), "email": e("jordan@example.com"), "phone": e("+1 555 0100"),
                      "city": e("Portland"), "state": e("OR"), "country": e("US") }
    }));
    ciphers.push(json!({
        "id": "c12", "type": 2, "name": e("Wi-Fi"), "favorite": false, "folderId": "f-home", "organizationId": null,
        "revisionDate": "2026-07-01T10:00:00Z", "edit": true, "viewPassword": true, "reprompt": 0, "deletedDate": null,
        "secureNote": { "type": 0 }, "notes": e("SSID: PineNet\nPassword: correct-horse-battery-staple")
    }));
    ciphers.push(json!({
        "id": "c13", "type": 5, "name": e("Homelab deploy key"), "favorite": false, "folderId": "f-home", "organizationId": null,
        "revisionDate": "2026-11-01T10:00:00Z", "edit": true, "viewPassword": true, "reprompt": 0, "deletedDate": null,
        "sshKey": { "privateKey": e("demo-only placeholder, not a real private key"),
                    "publicKey": e("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0x deploy@homelab"),
                    "keyFingerprint": e("SHA256:q1vU3nJx0b6C1oE7m3d0iX9w5Gv0sK2fR8yT4aZpLcQ") }
    }));
    let mut old = login("c14", "Old forum account", "pine", "forum123", "https://forum.example", None, false, None);
    old["deletedDate"] = json!("2026-11-20T10:00:00Z");
    ciphers.push(old);
    let mut retired =
        login("c15", "Old ISP portal", "jpine", "Isp-2019!", "https://my.oldisp.example", None, false, None);
    retired["archivedDate"] = json!("2026-10-12T10:00:00Z");
    ciphers.push(retired);
    let attachment_key = SymmetricKey::generate();
    ciphers[0]["attachments"] = json!([
        { "id": "a01", "fileName": e("github-recovery-codes.txt"), "size": "182", "object": "attachment",
          "key": key.encrypt_bytes(&attachment_key.to_bytes()).unwrap() },
        { "id": "a02", "fileName": e("ssh-deploy-key.pub"), "size": "96", "key": null, "object": "attachment" }
    ]);
    for cipher in &mut ciphers {
        cipher.as_object_mut().unwrap().entry("archivedDate").or_insert(Value::Null);
    }

    let sends = demo_sends(&key);
    let sync = json!({
        "profile": { "id": "demo-user", "email": EMAIL, "name": "Demo", "organizations": [] },
        "folders": [ { "id": "f-work", "name": e("Work") }, { "id": "f-home", "name": e("Homelab") }, { "id": "f-finance", "name": e("Finance") } ],
        "collections": [],
        "ciphers": ciphers,
        "sends": sends,
    });
    let vault = Vault::from_sync(key.clone(), &sync).expect("demo vault");

    let kdf = KdfParams { kdf: KdfParams::PBKDF2, iterations: 5_000, memory: None, parallelism: None };
    let master = derive_master_key(PASSWORD, EMAIL, &kdf).expect("demo master key");
    let protected_user_key = master.stretch().encrypt_bytes(&key.to_bytes()).expect("demo user key");
    let account = AccountState {
        server_url: "https://demo.invalid".into(),
        email: EMAIL.into(),
        kdf,
        protected_user_key,
        last_sync: Some(jiff::Timestamp::now().to_string()),
        pin: None,
        pin_failures: 0,
    };
    let api = ApiClient::new(&account.server_url, Vec::new(), DeviceInfo::for_this_platform("demo".into()))
        .expect("demo api");
    Session { api, vault, account }
}
