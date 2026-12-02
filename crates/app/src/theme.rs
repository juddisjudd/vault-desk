use gpui_kit::component::{ActiveTheme, Theme, ThemeColor, ThemeMode};
use gpui_kit::*;
use vault_desk_core::store::ThemePreference;

use crate::state;

const SLATE_HUE: f32 = 218.0 / 360.0;

pub struct Palette {
    pub id: &'static str,
    pub name: &'static str,
    pub stops: [u32; 5],
    dark_accent: u32,
    light_accent: u32,
}

const fn palette(id: &'static str, name: &'static str, stops: [u32; 5], dark: u32, light: u32) -> Palette {
    Palette { id, name, stops, dark_accent: dark, light_accent: light }
}

pub const PALETTES: [Palette; 21] = [
    palette("black", "Black", [0x000000, 0x1C1C1C, 0x3B332E, 0x9C7A62, 0xFFC799], 0xFFC799, 0xA5621F),
    palette("fuji-morning", "Fuji morning", [0xF4EAE2, 0xECC8B8, 0xC0B7BE, 0x7989A7, 0x3E5079], 0xECC8B8, 0x3E5079),
    palette("aurora-field", "Aurora field", [0x8AAEDB, 0x9BC79F, 0x487F48, 0x0F271A, 0x050807], 0x9BC79F, 0x487F48),
    palette("moon-haze", "Moon haze", [0x3A404E, 0xA19D98, 0xE2D8C7, 0x747883, 0x232836], 0xE2D8C7, 0x3A404E),
    palette("autumn-ridge", "Autumn ridge", [0x24160F, 0x5D2E1C, 0xA45631, 0xD38D5C, 0xEAC08C], 0xD38D5C, 0xA45631),
    palette("yuzu-grove", "Yuzu grove", [0xF3EFD2, 0xE9DEA1, 0xCFC770, 0x99A454, 0x5B6E3B], 0xCFC770, 0x5B6E3B),
    palette("lantern-dusk", "Lantern dusk", [0x28344F, 0x65637A, 0xC1AC9A, 0xBDA6A3, 0x8E939E], 0xC1AC9A, 0x28344F),
    palette("shrine-gate", "Shrine gate", [0x10121E, 0x2D1827, 0x7C2D32, 0xC57B71, 0xE2D3CE], 0xC57B71, 0x7C2D32),
    palette("red-horizon", "Red horizon", [0x0C0B0C, 0x7A2621, 0xD7585E, 0xEEB0BD, 0xC2C6CD], 0xD7585E, 0xD7585E),
    palette("kelp-forest", "Kelp forest", [0x08130F, 0x15332F, 0x51664D, 0xA5A36E, 0xE3D7A4], 0xA5A36E, 0x51664D),
    palette("plum-ember", "Plum ember", [0x2A0E16, 0x8F302B, 0xBB866C, 0x8CBBC4, 0xD8D3DC], 0xBB866C, 0x8F302B),
    palette("cedar-smoke", "Cedar smoke", [0x1E1A17, 0x3A312A, 0x685B50, 0xA09487, 0xCFC6BA], 0xA09487, 0x685B50),
    palette("tottori-dunes", "Tottori dunes", [0x1A2B4A, 0x476285, 0xB2B4AF, 0xCCA371, 0xA9733F], 0xCCA371, 0xA9733F),
    palette("kyoto-dusk", "Kyoto dusk", [0x0A1633, 0x1E3D6E, 0x8294A8, 0xEBAE7E, 0xE66C27], 0xE66C27, 0xE66C27),
    palette("moss-light", "Moss light", [0xDFE3D3, 0xA6B79C, 0x5D765D, 0x223225, 0x090D0A], 0xA6B79C, 0x5D765D),
    palette("low-tide", "Low tide", [0xC8D5C7, 0x86B1AC, 0x3E767E, 0x173C4A, 0x0A1A24], 0x86B1AC, 0x3E767E),
    palette("snow-country", "Snow country", [0xD6DADF, 0xC7CDD4, 0x9BA2AC, 0x59606B, 0x252A32], 0xC7CDD4, 0x59606B),
    palette("sage-horizon", "Sage horizon", [0x0E1A31, 0x2B4872, 0x7C9FC4, 0x9DBB87, 0x6F9658], 0x9DBB87, 0x6F9658),
    palette("harbor-dawn", "Harbor dawn", [0x0F1A30, 0x263953, 0x62687C, 0xB28887, 0xD9AB9E], 0xD9AB9E, 0xB28887),
    palette("persimmon-haze", "Persimmon haze", [0xC4CCD3, 0xD3BEB8, 0xE0A68F, 0xE28058, 0xD45530], 0xE28058, 0xD45530),
    palette("indigo-hour", "Indigo hour", [0x23284F, 0x403D6E, 0x826897, 0xDBA29E, 0xF4C99E], 0xDBA29E, 0x403D6E),
];

pub fn palette_by_id(id: &str) -> &'static Palette {
    PALETTES.iter().find(|p| p.id == id).unwrap_or(&PALETTES[0])
}

fn hex(rgb: u32) -> Hsla {
    rgba((rgb << 8) | 0xff).into()
}

fn luminance(c: Hsla) -> f32 {
    let rgb = c.to_rgb();
    let lin = |v: f32| if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) };
    0.2126 * lin(rgb.r) + 0.7152 * lin(rgb.g) + 0.0722 * lin(rgb.b)
}

fn contrast(a: Hsla, b: Hsla) -> f32 {
    let (x, y) = (luminance(a), luminance(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

fn legible(mut c: Hsla, bg: Hsla, dark: bool) -> Hsla {
    while contrast(c, bg) < 4.5 && c.l > 0.0 && c.l < 1.0 {
        c.l = (c.l + if dark { 0.01 } else { -0.01 }).clamp(0.0, 1.0);
    }
    c
}

struct Surfaces {
    bg: Hsla,
    surface: Hsla,
    raised: Hsla,
    hover: Hsla,
    active: Hsla,
    border: Hsla,
    input: Hsla,
    list_hover: Hsla,
    pill: Hsla,
    pill_border: Hsla,
    scroll: Hsla,
    scroll_hover: Hsla,
    text: Hsla,
    muted: Hsla,
}

pub struct Scheme {
    pub bg: Hsla,
    pub accent: Hsla,
    surfaces: Option<Surfaces>,
}

impl Palette {
    fn is_black(&self) -> bool {
        self.id == PALETTES[0].id
    }

    fn by_lightness(&self) -> [Hsla; 5] {
        let mut stops = self.stops.map(hex);
        stops.sort_by(|a, b| luminance(*a).total_cmp(&luminance(*b)));
        stops
    }

    pub fn scheme(&self, dark: bool) -> Scheme {
        let sorted = self.by_lightness();
        let (ink, paper) = (sorted[0], sorted[4]);
        let surfaces = if self.is_black() {
            dark.then(black_surfaces)
        } else if dark {
            Some(dark_surfaces(ink, paper))
        } else {
            Some(light_surfaces(ink, paper))
        };
        let bg = surfaces.as_ref().map_or(hex(0xFFFFFF), |s| s.bg);
        let accent = hex(if dark { self.dark_accent } else { self.light_accent });
        let accent = if self.is_black() { accent } else { legible(accent, bg, dark) };
        Scheme { bg, accent, surfaces }
    }

    fn dots(&self, dark: bool) -> [Hsla; 5] {
        let (low, high) = if dark { (0.50, 0.82) } else { (0.30, 0.58) };
        let mut dots = self.by_lightness();
        let chroma = dots.map(|d| d.s * (1.0 - (2.0 * d.l - 1.0).abs()));
        for (rank, dot) in dots.iter_mut().enumerate() {
            dot.s = dot.s.min(0.6);
            dot.l = low + (high - low) * rank as f32 / 4.0;
        }
        let mut order = [0, 1, 2, 3, 4];
        order.sort_by(|a, b| chroma[*b].total_cmp(&chroma[*a]));
        order.map(|i| dots[i])
    }
}

pub fn dots(cx: &App) -> [Hsla; 5] {
    let c = &cx.theme().colors;
    [c.chart_1, c.chart_2, c.chart_3, c.chart_4, c.chart_5]
}

fn black_surfaces() -> Surfaces {
    Surfaces {
        bg: hex(0x000000),
        surface: hex(0x0B0B0B),
        raised: hex(0x151515),
        hover: hex(0x1C1C1C),
        active: hex(0x242424),
        border: hex(0x1C1C1C),
        input: hex(0x1A1A1A),
        list_hover: hex(0x101010),
        pill: hex(0x151515),
        pill_border: hex(0x262626),
        scroll: hex(0x2A2A2A),
        scroll_hover: hex(0x3A3A3A),
        text: hex(0xFFFFFF),
        muted: hex(0xA0A0A0),
    }
}

fn dark_surfaces(ink: Hsla, paper: Hsla) -> Surfaces {
    let base = ink.l.min(0.075);
    let tone = |lift: f32| hsla(ink.h, ink.s.min(0.45), base + lift, 1.);
    let text_s = paper.s.min(0.3) * 0.5;
    Surfaces {
        bg: tone(0.),
        surface: tone(0.043),
        raised: tone(0.082),
        hover: tone(0.11),
        active: tone(0.14),
        border: tone(0.11),
        input: tone(0.10),
        list_hover: tone(0.063),
        pill: tone(0.082),
        pill_border: tone(0.16),
        scroll: tone(0.165),
        scroll_hover: tone(0.227),
        text: hsla(paper.h, text_s, 0.95, 1.),
        muted: hsla(paper.h, text_s * 0.8, 0.66, 1.),
    }
}

fn light_surfaces(ink: Hsla, paper: Hsla) -> Surfaces {
    let tone = |l: f32| hsla(paper.h, paper.s.min(0.35), l, 1.);
    Surfaces {
        bg: tone(0.965),
        surface: tone(0.99),
        raised: tone(0.925),
        hover: tone(0.90),
        active: tone(0.87),
        border: tone(0.86),
        input: tone(0.925),
        list_hover: tone(0.94),
        pill: tone(0.99),
        pill_border: tone(0.82),
        scroll: tone(0.80),
        scroll_hover: tone(0.70),
        text: hsla(ink.h, ink.s.min(0.4), 0.13, 1.),
        muted: hsla(ink.h, ink.s.min(0.3), 0.40, 1.),
    }
}

pub fn apply(window: Option<&mut Window>, cx: &mut App) {
    let pref = state::settings(cx).theme;
    let palette = palette_by_id(&state::settings(cx).palette);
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
        let scheme = palette.scheme(dark);
        match &scheme.surfaces {
            Some(s) => surfaces(&mut theme.colors, s, dark),
            None => slate_light(&mut theme.colors),
        }
        let c = &mut theme.colors;
        let a = scheme.accent;
        let (hover, pressed) = if dark {
            (a.blend(hsla(0., 0., 1., 0.14)), a.blend(hsla(0., 0., 0., 0.12)))
        } else {
            (a.blend(hsla(0., 0., 0., 0.10)), a.blend(hsla(0., 0., 0., 0.20)))
        };
        let on_accent = if dark { scheme.bg } else { hex(0xFFFFFF) };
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
        c.selection = a.opacity(0.25);
        [c.chart_1, c.chart_2, c.chart_3, c.chart_4, c.chart_5] = palette.dots(dark);
        // Focus is shown through fills and the caret, never an outline.
        c.ring = hsla(0., 0., 0., 0.);
    });
}

fn surfaces(c: &mut ThemeColor, s: &Surfaces, dark: bool) {
    c.background = s.bg;
    c.foreground = s.text;
    c.border = s.border;
    c.input = s.input;
    c.muted = s.raised;
    c.muted_foreground = s.muted;
    c.accent = s.hover;
    c.accent_foreground = s.text;
    c.popover = s.surface;
    c.popover_foreground = s.text;
    c.secondary = s.raised;
    c.secondary_hover = s.hover;
    c.secondary_active = s.active;
    c.secondary_foreground = s.text;
    c.sidebar = s.bg;
    c.sidebar_foreground = s.text;
    c.sidebar_border = s.border;
    c.sidebar_accent = s.pill;
    c.sidebar_accent_foreground = s.text;
    c.list = s.bg;
    c.list_even = s.bg;
    c.list_head = s.bg;
    c.list_hover = s.list_hover;
    c.list_active = s.pill;
    c.list_active_border = s.pill_border;
    c.title_bar = s.bg;
    c.title_bar_border = s.border;
    c.window_border = s.border;
    c.button = s.raised;
    c.button_hover = s.hover;
    c.button_active = s.active;
    c.button_foreground = s.text;
    c.button_secondary = s.raised;
    c.button_secondary_hover = s.hover;
    c.button_secondary_active = s.active;
    c.button_secondary_foreground = s.text;
    c.scrollbar_thumb = s.scroll;
    c.scrollbar_thumb_hover = s.scroll_hover;
    c.switch = s.scroll;
    c.switch_thumb = if dark { s.text } else { s.surface };
    c.skeleton = s.raised;
    c.tab_bar = s.bg;
    c.tab = s.bg;
    c.tab_active = s.raised;
    c.status_bar = s.bg;
    c.status_bar_border = s.border;
    if !dark {
        return;
    }
    c.overlay = hsla(0., 0., 0., 0.6);
    let danger = hex(0xFF8080);
    c.danger = danger;
    c.danger_hover = danger.blend(hsla(0., 0., 1., 0.12));
    c.danger_active = danger.blend(hsla(0., 0., 0., 0.12));
    c.danger_foreground = s.bg;
    c.button_danger = danger;
    c.button_danger_hover = c.danger_hover;
    c.button_danger_active = c.danger_active;
    c.button_danger_foreground = s.bg;
    c.success = hex(0x99FFE4);
    c.success_foreground = s.bg;
    c.warning = hex(0xFFD580);
    c.warning_foreground = s.bg;
}

fn slate_light(c: &mut ThemeColor) {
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
    c.list_active_border = c.border;
}

const WAVES: [[f32; 7]; 5] = [
    [0.55, 0.10, -0.45, -0.20, 0.35, 0.60, 0.15],
    [-0.20, 0.45, 0.55, 0.00, -0.55, -0.25, 0.30],
    [0.35, 0.55, 0.10, -0.55, -0.35, 0.25, 0.55],
    [-0.35, -0.10, 0.45, 0.60, 0.15, -0.35, -0.20],
    [0.25, -0.35, -0.55, -0.10, 0.45, 0.35, -0.10],
];

fn ordered_bands(stops: [Hsla; 5], dark: bool) -> [Hsla; 5] {
    let mut bands = stops;
    if (luminance(bands[0]) > luminance(bands[4])) == dark {
        bands.reverse();
    }
    bands
}

pub fn horizon(palette: &'static Palette, dark: bool) -> Canvas<()> {
    let bands = ordered_bands(palette.stops.map(hex), dark);
    let line = hsla(0., 0., 1., if dark { 0.22 } else { 0.5 });
    canvas(|_, _, _| {}, move |bounds, _, window, _| paint_horizon(bounds, &bands, line, window))
}

fn paint_horizon(bounds: Bounds<Pixels>, bands: &[Hsla; 5], line: Hsla, window: &mut Window) {
    let (left, top) = (f32::from(bounds.origin.x), f32::from(bounds.origin.y));
    let (width, height) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
    let step = height / 5.5;
    for (band, (color, wave)) in bands.iter().zip(WAVES).enumerate() {
        let base = top + step * (band as f32 + 0.5);
        let points: Vec<Point<Pixels>> = wave
            .iter()
            .enumerate()
            .map(|(i, dy)| point(px(left + width * i as f32 / 6.), px(base + step * dy)))
            .collect();
        let mut fill = PathBuilder::fill();
        trace_edge(&mut fill, &points);
        fill.line_to(point(px(left + width), px(top + height)));
        fill.line_to(point(px(left), px(top + height)));
        fill.close();
        if let Ok(path) = fill.build() {
            window.paint_path(path, *color);
        }
        let mut edge = PathBuilder::stroke(px(1.));
        trace_edge(&mut edge, &points);
        if let Ok(path) = edge.build() {
            window.paint_path(path, line);
        }
    }
}

fn trace_edge(builder: &mut PathBuilder, points: &[Point<Pixels>]) {
    builder.move_to(points[0]);
    for pair in points[1..].windows(2) {
        let mid = point((pair[0].x + pair[1].x) * 0.5, (pair[0].y + pair[1].y) * 0.5);
        builder.curve_to(mid, pair[0]);
    }
    builder.line_to(points[points.len() - 1]);
}

pub fn current(cx: &App) -> (&'static Palette, bool) {
    (palette_by_id(&state::settings(cx).palette), cx.theme().mode.is_dark())
}

pub fn above_horizon(content: impl IntoElement, cx: &App) -> Div {
    let (palette, dark) = current(cx);
    div()
        .flex()
        .flex_col()
        .size_full()
        .child(div().flex_1().min_h_0().child(content))
        .child(horizon(palette, dark).w_full().flex_none().h(relative(0.2)).max_h(px(150.)))
}

#[cfg(test)]
mod tests {
    use super::{PALETTES, contrast, palette_by_id};

    #[test]
    fn every_accent_is_legible() {
        for p in &PALETTES {
            for dark in [true, false] {
                let s = p.scheme(dark);
                assert!(contrast(s.accent, s.bg) >= 4.4 || p.is_black(), "{} dark={dark}", p.id);
            }
        }
    }

    #[test]
    fn unknown_ids_fall_back_to_black() {
        assert_eq!(palette_by_id("").id, "black");
        assert_eq!(palette_by_id("no-such-theme").id, "black");
    }
}
