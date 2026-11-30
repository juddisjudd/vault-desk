use gpui_kit::component::{ActiveTheme, h_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;

use crate::ui::{Ico, icon};

pub const HEIGHT: f32 = 36.;
const BUTTON_W: f32 = 46.;
// Room for the native traffic lights, which macOS always draws.
const MACOS_INSET: f32 = 76.;

pub fn window_options() -> TitlebarOptions {
    TitlebarOptions {
        title: Some("VaultDesk".into()),
        appears_transparent: true,
        traffic_light_position: Some(point(px(12.), px(11.))),
    }
}

#[derive(IntoElement)]
pub struct TitleBar;

#[derive(Clone, Copy, PartialEq)]
enum Control {
    Minimize,
    Maximize,
    Restore,
    Close,
}

impl Control {
    fn id(self) -> &'static str {
        match self {
            Control::Minimize => "win-min",
            Control::Maximize => "win-max",
            Control::Restore => "win-restore",
            Control::Close => "win-close",
        }
    }

    fn glyph(self) -> Ico {
        match self {
            Control::Minimize => Ico::Minus,
            Control::Maximize => Ico::Square,
            Control::Restore => Ico::Copy,
            Control::Close => Ico::X,
        }
    }

    fn area(self) -> WindowControlArea {
        match self {
            Control::Minimize => WindowControlArea::Min,
            Control::Maximize | Control::Restore => WindowControlArea::Max,
            Control::Close => WindowControlArea::Close,
        }
    }

    fn render(self, cx: &App) -> impl IntoElement {
        let theme = cx.theme();
        let tint = match self {
            Control::Minimize => theme.warning,
            Control::Maximize | Control::Restore => theme.success,
            Control::Close => theme.danger,
        };
        let size = if self == Control::Close { 15. } else { 12. };
        div()
            .id(self.id())
            .w(px(BUTTON_W))
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .text_color(theme.muted_foreground)
            .hover(|s| s.text_color(tint))
            .active(|s| s.text_color(tint.opacity(0.7)))
            .when(cfg!(target_os = "windows"), |el| el.window_control_area(self.area()))
            .when(!cfg!(target_os = "windows"), |el| {
                el.on_mouse_down(MouseButton::Left, |_, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                })
                .on_click(move |_, window, cx| {
                    cx.stop_propagation();
                    match self {
                        Control::Minimize => window.minimize_window(),
                        Control::Maximize | Control::Restore => window.zoom_window(),
                        Control::Close => window.remove_window(),
                    }
                })
            })
            .child(icon(self.glyph()).size(px(size)))
    }
}

impl RenderOnce for TitleBar {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let theme = cx.theme();
        let macos = cfg!(target_os = "macos");
        let windows = cfg!(target_os = "windows");
        let maximize = if window.is_maximized() { Control::Restore } else { Control::Maximize };

        h_flex()
            .id("title-bar")
            .w_full()
            .h(px(HEIGHT))
            .flex_none()
            .bg(theme.background)
            .child(
                h_flex()
                    .id("title-drag")
                    .flex_1()
                    .h_full()
                    .gap_2()
                    .pl(px(if macos { MACOS_INSET } else { 14. }))
                    .when(windows, |el| el.window_control_area(WindowControlArea::Drag))
                    .when(!windows, |el| {
                        el.on_mouse_down(MouseButton::Left, |event, window, _| {
                            if event.click_count == 1 {
                                window.start_window_move();
                            }
                        })
                        .on_click(|event, window, _| {
                            if event.click_count() == 2 {
                                if cfg!(target_os = "macos") {
                                    window.titlebar_double_click();
                                } else {
                                    window.zoom_window();
                                }
                            }
                        })
                    })
                    .child(icon(Ico::Vault).size(px(13.)).text_color(theme.primary))
                    .child(div().text_xs().text_color(theme.muted_foreground).child("VaultDesk")),
            )
            .when(!macos, |el| {
                el.child(Control::Minimize.render(cx)).child(maximize.render(cx)).child(Control::Close.render(cx))
            })
    }
}
