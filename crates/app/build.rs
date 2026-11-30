use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest_dir.join("../../assets/vault-desk.ico").canonicalize().expect("assets/vault-desk.ico exists");
    println!("cargo:rerun-if-changed={}", icon.display());

    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let parts: Vec<u16> = version.split(['.', '-']).take(3).map(|p| p.parse().unwrap_or(0)).collect();
    let (major, minor, patch) = (parts[0], parts[1], parts[2]);
    let icon_path = icon.display().to_string().trim_start_matches(r"\\?\").replace('\\', "\\\\");

    // No manifest here: gpui embeds its own and two RT_MANIFEST resources would collide.
    let rc = format!(
        r#"#include <winver.h>
1 ICON "{icon_path}"
VS_VERSION_INFO VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEOS VOS_NT_WINDOWS32
FILETYPE VFT_APP
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "VaultDesk"
      VALUE "FileDescription", "VaultDesk"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "vault-desk"
      VALUE "OriginalFilename", "vault-desk.exe"
      VALUE "ProductName", "VaultDesk"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("vault-desk.rc");
    std::fs::write(&out, rc).unwrap();
    embed_resource::compile(&out, embed_resource::NONE).manifest_optional().unwrap();
}
