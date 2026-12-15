#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod provider;

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    init_log();
    let command = std::env::args().nth(1).unwrap_or_default();
    let result = match command.as_str() {
        "serve" => provider::serve(),
        "register" => provider::register(),
        "unregister" => provider::unregister(),
        "status" => provider::status().map(|state| println!("{state}")),
        other => Err(format!("unknown command {other:?}; use serve, register, unregister or status").into()),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{command}: {e}");
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn init_log() {
    let Some(dir) = std::env::var_os("APPDATA").map(|d| std::path::PathBuf::from(d).join("VaultDesk")) else { return };
    let _ = std::fs::create_dir_all(&dir);
    let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("passkeys.log")) else { return };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .target(env_logger::Target::Pipe(Box::new(file)))
        .init();
}

#[cfg(test)]
mod tests {
    #[test]
    fn identity_matches_the_package_manifest() {
        let package = include_str!("../../../packaging/AppxManifest.xml");
        let exe = include_str!("../identity.manifest");
        for (exe_attr, package_attr) in [("publisher", "Publisher"), ("packageName", "Name"), ("applicationId", "Id")] {
            let value = attr(exe, exe_attr);
            assert!(
                package.contains(&format!(r#"{package_attr}="{value}""#)),
                "{exe_attr} {value} is not in AppxManifest.xml"
            );
        }
        let clsid =
            include_str!("provider.rs").split("pub const CLSID: &str = \"{").nth(1).unwrap().split('}').next().unwrap();
        assert!(package.contains(&format!(r#"<com:Class Id="{clsid}""#)));
    }

    fn attr<'a>(text: &'a str, name: &str) -> &'a str {
        text.split(&format!(r#"{name}=""#)).nth(1).and_then(|rest| rest.split('"').next()).unwrap()
    }
}
