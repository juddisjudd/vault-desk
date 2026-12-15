use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::{ActiveTheme, Icon, WindowExt};
use gpui_kit::component::{Sizable, h_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::health::Strength;

pub use gpui_kit::assets::IconName as Ico;

use crate::{clipboard, state};

pub fn icon(name: Ico) -> Icon {
    Icon::new(name)
}

pub fn btn(id: impl Into<ElementId>) -> Button {
    Button::new(id).cursor_pointer()
}

pub fn selectable(row: Stateful<Div>, active: bool, cx: &App) -> Stateful<Div> {
    let theme = cx.theme();
    let (fill, hover, edge) = (theme.list_active, theme.list_hover, theme.list_active_border);
    row.rounded(theme.radius)
        .border_1()
        .cursor_pointer()
        .when(active, |el| el.bg(fill).border_color(edge).text_color(theme.foreground))
        .when(!active, |el| el.border_color(transparent_black()).hover(|s| s.bg(hover)))
}

pub fn keycap(keys: &'static str, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .px_1()
        .flex_none()
        .rounded(px(4.))
        .border_1()
        .border_color(theme.border)
        .text_xs()
        .font_family(theme.mono_font_family.clone())
        .text_color(theme.muted_foreground)
        .child(keys)
}

pub fn dialog_title(title: impl Into<SharedString>) -> impl IntoElement {
    dialog_title_on_close(title, |_, _| {})
}

pub fn dialog_title_on_close(
    title: impl Into<SharedString>,
    on_close: impl Fn(&mut Window, &mut App) + 'static,
) -> impl IntoElement {
    h_flex().w_full().justify_between().items_center().child(title.into()).child(
        btn("dialog-close").ghost().xsmall().icon(icon(Ico::X)).tooltip("Close").on_click(move |_, window, cx| {
            on_close(window, cx);
            window.close_dialog(cx);
        }),
    )
}

pub fn field(state: &Entity<InputState>, cx: &App) -> Input {
    let theme = cx.theme();
    // The kit fills light-mode inputs with the page color, which hides a borderless field.
    Input::new(state).bordered(false).when(!theme.is_dark(), |input| input.bg(theme.secondary))
}

pub fn brand_mark(size: f32, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .size(px(size))
        .flex_none()
        .rounded(px(size * 0.25))
        .bg(theme.secondary)
        .flex()
        .items_center()
        .justify_center()
        .child(icon(Ico::Vault).size(px(size * 0.55)).text_color(theme.primary))
}

pub fn vaultwarden_mark(size: f32, color: Hsla) -> Svg {
    svg().path(crate::assets::VAULTWARDEN_MARK).size(px(size)).flex_none().text_color(color)
}

pub fn vaultwarden_wordmark(height: f32, color: Hsla) -> Svg {
    // The source artwork is 1365.83 x 280.49.
    svg().path(crate::assets::VAULTWARDEN_WORDMARK).h(px(height)).w(px(height * 4.8695)).flex_none().text_color(color)
}

pub fn field_icon(name: Ico, cx: &App) -> Icon {
    icon(name).size(px(15.)).text_color(cx.theme().muted_foreground)
}

pub fn time_ago(iso: &str) -> String {
    let Ok(ts) = iso.parse::<jiff::Timestamp>() else { return "never".into() };
    let secs = jiff::Timestamp::now().as_second() - ts.as_second();
    match secs {
        s if s < 45 => "just now".into(),
        s if s < 90 => "1 minute ago".into(),
        s if s < 3600 => format!("{} minutes ago", s / 60),
        s if s < 7200 => "1 hour ago".into(),
        s if s < 86_400 => format!("{} hours ago", s / 3600),
        s if s < 172_800 => "yesterday".into(),
        s => format!("{} days ago", s / 86_400),
    }
}

pub fn format_date(iso: &str) -> String {
    iso.parse::<jiff::Timestamp>()
        .map(|ts| ts.to_zoned_datetime(jiff::tz::TimeZone::system()).strftime("%b %-d, %Y, %-I:%M %p").to_string())
        .unwrap_or_default()
}

pub fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        return if bytes == 1 { "1 byte".into() } else { format!("{bytes} bytes") };
    }
    let units = ["KB", "MB", "GB"];
    let mut size = bytes as f64 / 1024.;
    let mut unit = 0;
    while size >= 1024. && unit < units.len() - 1 {
        size /= 1024.;
        unit += 1;
    }
    if size < 10. { format!("{size:.1} {}", units[unit]) } else { format!("{size:.0} {}", units[unit]) }
}

pub fn copy_value(label: &str, value: &str, sensitive: bool, window: &mut Window, cx: &mut App) {
    if value.is_empty() {
        return;
    }
    let clear_after = state::settings(cx).clipboard_clear_seconds;
    let token = if sensitive {
        let Some(token) = clipboard::write_secret(value, cx) else {
            window.push_notification(Notification::error("Could not copy to the clipboard."), cx);
            return;
        };
        Some(token)
    } else {
        cx.write_to_clipboard(ClipboardItem::new_string(value.to_string()));
        None
    };
    let message = match (&token, clear_after) {
        (Some(_), secs) if secs > 0 => format!("{label} copied. Clipboard clears in {secs} seconds."),
        _ => format!("{label} copied."),
    };
    window.push_notification(Notification::success(message).autohide(true), cx);
    if let (Some(token), true) = (token, clear_after > 0) {
        cx.spawn(async move |cx: &mut AsyncApp| {
            cx.background_executor().timer(Duration::from_secs(clear_after as u64)).await;
            cx.update(|cx| clipboard::clear_if_unchanged(&token, cx));
        })
        .detach();
    }
    if state::settings(cx).minimize_on_copy {
        window.minimize_window();
    }
}

pub fn strength_meter(strength: Option<Strength>, cx: &App) -> Div {
    let theme = cx.theme();
    let Some(strength) = strength else { return div() };
    let color = match strength {
        Strength::VeryWeak | Strength::Weak => theme.danger,
        Strength::Fair => theme.warning,
        Strength::Good | Strength::Strong => theme.success,
    };
    let filled = strength.level() + 1;
    h_flex()
        .gap_2()
        .items_center()
        .child(h_flex().gap_1().children(
            (1..=5u8).map(|i| {
                div().w(px(18.)).h(px(4.)).rounded_full().bg(if i <= filled { color } else { theme.secondary })
            }),
        ))
        .child(div().text_xs().text_color(color).child(strength.label()))
}

pub fn error_text(message: impl Into<SharedString>, cx: &App) -> Div {
    div().text_sm().text_color(cx.theme().danger).child(message.into())
}

pub fn mono_font(cx: &App) -> SharedString {
    cx.theme().mono_font_family.clone()
}

pub fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
}
