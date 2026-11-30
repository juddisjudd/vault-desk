use gpui_kit::component::{Theme, ThemeColor, ThemeMode};
use gpui_kit::*;
use vault_desk_core::store::ThemePreference;

const SLATE_HUE: f32 = 218.0 / 360.0;

fn hex(rgb: u32) -> Hsla {
    rgba((rgb << 8) | 0xff).into()
}

pub fn accent(dark: bool) -> Hsla {
    if dark { hex(0xFFC799) } else { hsla(28. / 360., 0.62, 0.40, 1.) }
}

pub fn apply(pref: ThemePreference, window: Option<&mut Window>, cx: &mut App) {
    let mode = match pref {
        ThemePreference::Light => ThemeMode::Light,
        ThemePreference::Dark => ThemeMode::Dark,
        ThemePreference::System => {
            match window.as_ref().map(|w| w.appearance()).unwrap_or_else(|| cx.window_appearance()) {
                WindowAppearance::Light | WindowAppearance::VibrantLight => ThemeMode::Light,
                _ => ThemeMode::Dark,
            }
        }
    };
    Theme::change(mode, window, cx);
    Theme::update(cx, |theme| {
        let dark = theme.mode.is_dark();
        if dark {
            amoled(&mut theme.colors);
        } else {
            light(&mut theme.colors);
        }
        let c = &mut theme.colors;
        let a = accent(dark);
        let (hover, pressed) = if dark {
            (a.blend(hsla(0., 0., 1., 0.14)), a.blend(hsla(0., 0., 0., 0.12)))
        } else {
            (a.blend(hsla(0., 0., 0., 0.10)), a.blend(hsla(0., 0., 0., 0.20)))
        };
        let on_accent = if dark { hex(0x000000) } else { hex(0xFFFFFF) };
        c.primary = a;
        c.primary_hover = hover;
        c.primary_active = pressed;
        c.primary_foreground = on_accent;
        c.button_primary = a;
        c.button_primary_hover = hover;
        c.button_primary_active = pressed;
        c.button_primary_foreground = on_accent;
        c.sidebar_primary = a;
        c.sidebar_primary_foreground = on_accent;
        c.progress_bar = a;
        c.slider_bar = a;
        c.caret = a;
        c.link = a;
        c.link_hover = hover;
        c.link_active = pressed;
        c.list_active_border = c.list_active;
        c.selection = a.opacity(0.25);
        // Focus is shown through fills and the caret, never an outline.
        c.ring = hsla(0., 0., 0., 0.);
    });
}

fn amoled(c: &mut ThemeColor) {
    let bg = hex(0x000000);
    let surface = hex(0x0B0B0B);
    let raised = hex(0x151515);
    let hover = hex(0x1C1C1C);
    let active = hex(0x242424);
    let divider = hex(0x141414);
    let text = hex(0xFFFFFF);
    let muted = hex(0xA0A0A0);

    c.background = bg;
    c.foreground = text;
    c.border = divider;
    c.input = hex(0x1A1A1A);
    c.muted = raised;
    c.muted_foreground = muted;
    c.accent = hover;
    c.accent_foreground = text;
    c.popover = surface;
    c.popover_foreground = text;
    c.secondary = raised;
    c.secondary_hover = hover;
    c.secondary_active = active;
    c.secondary_foreground = text;
    c.sidebar = bg;
    c.sidebar_foreground = text;
    c.sidebar_border = divider;
    c.sidebar_accent = raised;
    c.sidebar_accent_foreground = text;
    c.list = bg;
    c.list_even = bg;
    c.list_head = bg;
    c.list_hover = hex(0x101010);
    c.list_active = raised;
    c.title_bar = bg;
    c.title_bar_border = divider;
    c.window_border = divider;
    c.button = raised;
    c.button_hover = hover;
    c.button_active = active;
    c.button_foreground = text;
    c.button_secondary = raised;
    c.button_secondary_hover = hover;
    c.button_secondary_active = active;
    c.button_secondary_foreground = text;
    c.overlay = hsla(0., 0., 0., 0.6);
    c.scrollbar_thumb = hex(0x2A2A2A);
    c.scrollbar_thumb_hover = hex(0x3A3A3A);
    c.switch = hex(0x2A2A2A);
    c.switch_thumb = text;
    c.skeleton = raised;
    c.tab_bar = bg;
    c.tab = bg;
    c.tab_active = raised;
    c.status_bar = bg;
    c.status_bar_border = divider;

    let danger = hex(0xFF8080);
    c.danger = danger;
    c.danger_hover = danger.blend(hsla(0., 0., 1., 0.12));
    c.danger_active = danger.blend(hsla(0., 0., 0., 0.12));
    c.danger_foreground = bg;
    c.button_danger = danger;
    c.button_danger_hover = c.danger_hover;
    c.button_danger_active = c.danger_active;
    c.button_danger_foreground = bg;
    c.success = hex(0x99FFE4);
    c.success_foreground = bg;
    c.warning = hex(0xFFD580);
    c.warning_foreground = bg;
}

fn light(c: &mut ThemeColor) {
    let tint = |x: Hsla| if x.s < 0.08 && x.l < 0.995 { Hsla { h: SLATE_HUE, s: 0.08, ..x } } else { x };
    macro_rules! tint_all {
        ($($f:ident),* $(,)?) => { $( c.$f = tint(c.$f); )* };
    }
    tint_all!(
        foreground,
        border,
        muted,
        muted_foreground,
        accent,
        secondary,
        secondary_hover,
        secondary_active,
        sidebar,
        sidebar_border,
        sidebar_accent,
        list_hover,
        list_active,
        button,
        button_hover,
        button_active,
        button_secondary,
        button_secondary_hover,
        button_secondary_active,
    );
    c.input = c.secondary;
}
