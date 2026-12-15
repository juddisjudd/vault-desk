use gpui_kit::*;

#[derive(Clone, Debug)]
pub struct CopyToken {
    #[cfg(windows)]
    sequence: Option<u32>,
    #[cfg(not(windows))]
    text: String,
}

#[cfg(windows)]
pub fn write_secret(text: &str, _cx: &mut App) -> Option<CopyToken> {
    use clipboard_win::{Clipboard, raw};
    let _guard = Clipboard::new_attempts(10).ok()?;
    raw::set_string(text).ok()?;
    // Keeps secrets out of Windows clipboard history, cloud clipboard sync and clipboard monitors.
    if let Some(f) = raw::register_format("ExcludeClipboardContentFromMonitorProcessing") {
        let _ = raw::set_without_clear(f.get(), &[0]);
    }
    for name in ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"] {
        if let Some(f) = raw::register_format(name) {
            let _ = raw::set_without_clear(f.get(), &0u32.to_le_bytes());
        }
    }
    Some(CopyToken { sequence: raw::seq_num().map(|n| n.get()) })
}

#[cfg(windows)]
pub fn clear_if_unchanged(token: &CopyToken, _cx: &mut App) {
    use clipboard_win::{Clipboard, raw};
    if token.sequence.is_some()
        && raw::seq_num().map(|n| n.get()) == token.sequence
        && let Ok(_guard) = Clipboard::new_attempts(10)
        && raw::seq_num().map(|n| n.get()) == token.sequence
    {
        let _ = raw::empty();
    }
}

#[cfg(not(windows))]
pub fn write_secret(text: &str, cx: &mut App) -> Option<CopyToken> {
    cx.write_to_clipboard(ClipboardItem::new_string(text.to_string()));
    Some(CopyToken { text: text.to_string() })
}

#[cfg(not(windows))]
pub fn clear_if_unchanged(token: &CopyToken, cx: &mut App) {
    if cx.read_from_clipboard().and_then(|i| i.text()).as_deref() == Some(token.text.as_str()) {
        cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
    }
}
