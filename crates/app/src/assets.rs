use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString};

gpui_kit::assets::icon_assets!(
    ExtraIcons,
    [
        Archive,
        ArchiveRestore,
        ArrowUpDown,
        ChevronsUpDown,
        Building,
        Building2,
        CloudOff,
        CopyPlus,
        CreditCard,
        Dices,
        Download,
        FingerprintPattern,
        FolderInput,
        Globe,
        IdCard,
        Keyboard,
        KeyRound,
        Laptop,
        Link,
        Lock,
        Mail,
        MonitorSmartphone,
        Paperclip,
        Pencil,
        Puzzle,
        ScanFace,
        Send,
        Server,
        ShieldCheck,
        ShieldQuestionMark,
        Smartphone,
        SquareTerminal,
        StickyNote,
        Timer,
        Trash,
        UserPlus,
        Vault,
        WandSparkles,
        X,
    ]
);

pub struct AppAssets;

pub const VAULTWARDEN_MARK: &str = "vaultwarden/mark.svg";
pub const VAULTWARDEN_WORDMARK: &str = "vaultwarden/wordmark.svg";

const OWN_ASSETS: [(&str, &[u8]); 2] = [
    (VAULTWARDEN_MARK, include_bytes!("../../../assets/vaultwarden/mark.svg")),
    (VAULTWARDEN_WORDMARK, include_bytes!("../../../assets/vaultwarden/wordmark.svg")),
];

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Some((_, bytes)) = OWN_ASSETS.iter().find(|(p, _)| *p == path) {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        if let Some(bytes) = ExtraIcons.load(path)? {
            return Ok(Some(bytes));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut paths = gpui_kit::assets::Assets.list(path)?;
        paths.extend(OWN_ASSETS.iter().map(|(p, _)| *p).filter(|p| p.starts_with(path)).map(SharedString::from));
        paths.extend(ExtraIcons.list(path)?);
        paths.sort();
        paths.dedup();
        Ok(paths)
    }
}
