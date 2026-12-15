//! Neutral matte-graphite palette with vivid emerald brand accent (#10E07A)
//! on dark ink (#09110D). No gradients, no neon, no green borders or veins.

use iced::widget::{button, checkbox, container, pick_list, text, text_editor, text_input};
use iced::{Background, Border, Color, Shadow, Theme};

pub fn with_alpha(color: Color, alpha: f32) -> Color {
    Color {
        a: (color.a * alpha.clamp(0.0, 1.0)).clamp(0.0, 1.0),
        ..color
    }
}

fn lerp_color(a: Color, b: Color, t: f32) -> Color {
    Color {
        r: a.r + (b.r - a.r) * t,
        g: a.g + (b.g - a.g) * t,
        b: a.b + (b.b - a.b) * t,
        a: a.a + (b.a - a.a) * t,
    }
}

// ---------------------------------------------------------------------------
// Color tokens (neutral matte graphite + brand)
// ---------------------------------------------------------------------------

pub fn bg() -> Color {
    Color::from_rgb8(15, 16, 18) // #0F1012
}

pub fn titlebar_bg() -> Color {
    Color::from_rgb8(19, 20, 23) // #131417
}

pub fn sidebar_bg() -> Color {
    Color::from_rgb8(19, 20, 23) // #131417
}

pub fn surface() -> Color {
    Color::from_rgb8(24, 26, 29) // #181A1D
}

pub fn surface_elev() -> Color {
    Color::from_rgb8(33, 36, 40) // #212428
}

fn surface_hover() -> Color {
    Color::from_rgb8(40, 44, 49) // #282C31
}

pub fn input_bg() -> Color {
    Color::from_rgb8(16, 18, 20) // #101214
}

pub fn log_bg() -> Color {
    Color::from_rgb8(16, 18, 20) // #101214
}

pub fn border_subtle() -> Color {
    Color::from_rgba(1.0, 1.0, 1.0, 0.07)
}

pub fn border_strong() -> Color {
    Color::from_rgba(1.0, 1.0, 1.0, 0.14)
}

pub fn t1() -> Color {
    Color::from_rgb8(239, 239, 241) // #EFEFF1
}

pub fn t2() -> Color {
    Color::from_rgb8(158, 163, 173) // #9EA3AD
}

pub fn t3() -> Color {
    Color::from_rgb8(110, 115, 125) // #6E737D
}

pub fn brand() -> Color {
    Color::from_rgb8(16, 224, 122) // #10E07A
}

pub fn brand_hover() -> Color {
    Color::from_rgb8(40, 235, 139) // #28EB8B
}

pub fn brand_press() -> Color {
    Color::from_rgb8(11, 196, 105) // #0BC469
}

pub fn brand_ink() -> Color {
    Color::from_rgb8(9, 17, 13) // #09110D
}

pub fn brand_focus() -> Color {
    Color::from_rgba(0.063, 0.878, 0.478, 0.55)
}

fn selection_bg() -> Color {
    Color::from_rgba(0.063, 0.878, 0.478, 0.20)
}

// One shared highlight tone for every active/selected surface.
fn active_bg() -> Color {
    surface_elev()
}

fn active_border() -> Color {
    border_strong()
}

pub fn warn() -> Color {
    Color::from_rgb8(242, 181, 68) // #F2B544
}

pub fn err() -> Color {
    Color::from_rgb8(240, 93, 93) // #F05D5D
}

// ---------------------------------------------------------------------------
// Container style contracts
// ---------------------------------------------------------------------------

pub fn titlebar(_: &Theme) -> container::Style {
    container::Style {
        background: Some(titlebar_bg().into()),
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn window_shell(_: &Theme) -> container::Style {
    container::Style {
        background: Some(bg().into()),
        border: Border {
            color: border_strong(),
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn sidebar(_: &Theme) -> container::Style {
    container::Style {
        background: Some(sidebar_bg().into()),
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn panel(_: &Theme) -> container::Style {
    container::Style {
        background: Some(surface().into()),
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: 12.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn modal_panel(_: &Theme) -> container::Style {
    container::Style {
        background: Some(surface().into()),
        border: Border {
            color: border_strong(),
            width: 1.0,
            radius: 14.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.50),
            offset: iced::Vector::new(0.0, 8.0),
            blur_radius: 24.0,
        },
        snap: true,
        ..container::Style::default()
    }
}

pub fn menu_panel(_: &Theme) -> container::Style {
    container::Style {
        background: Some(surface().into()),
        border: Border {
            color: border_strong(),
            width: 1.0,
            radius: 10.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.45),
            offset: iced::Vector::new(0.0, 6.0),
            blur_radius: 18.0,
        },
        snap: true,
        ..container::Style::default()
    }
}

pub fn row_item(selected: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(
            if selected {
                active_bg()
            } else {
                Color::TRANSPARENT
            }
            .into(),
        ),
        border: Border {
            color: if selected {
                active_border()
            } else {
                Color::TRANSPARENT
            },
            width: if selected { 1.0 } else { 0.0 },
            radius: 8.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn segmented_wrap(_: &Theme) -> container::Style {
    container::Style {
        background: Some(input_bg().into()),
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: 10.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn log_box(_: &Theme) -> container::Style {
    container::Style {
        background: Some(log_bg().into()),
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn error_box(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Color::from_rgba(0.898, 0.325, 0.325, 0.09).into()),
        border: Border {
            color: Color::from_rgba(0.898, 0.325, 0.325, 0.32),
            width: 1.0,
            radius: 8.0.into(),
        },
        text_color: Some(Color::from_rgb8(245, 166, 166)),
        ..container::Style::default()
    }
}

pub fn toast_box(alpha: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| {
        let a = alpha.clamp(0.0, 1.0);
        container::Style {
            background: Some(with_alpha(surface_elev(), a).into()),
            border: Border {
                color: with_alpha(border_strong(), a),
                width: 1.0,
                radius: 10.0.into(),
            },
            text_color: Some(with_alpha(t1(), a)),
            shadow: Shadow {
                color: Color::from_rgba(0.0, 0.0, 0.0, 0.45 * a),
                offset: iced::Vector::new(0.0, 4.0),
                blur_radius: 14.0,
            },
            snap: true,
        }
    }
}

pub fn divider(_: &Theme) -> container::Style {
    container::Style {
        background: Some(border_subtle().into()),
        ..container::Style::default()
    }
}

pub fn muted(_: &Theme) -> text::Style {
    text::Style { color: Some(t2()) }
}

pub fn subtle(_: &Theme) -> text::Style {
    text::Style { color: Some(t3()) }
}

// ---------------------------------------------------------------------------
// Button style contracts
// ---------------------------------------------------------------------------

pub fn nav_btn(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match (active, status) {
            (true, _) => Some(active_bg().into()),
            (false, button::Status::Hovered | button::Status::Pressed) => {
                Some(Color::from_rgba(1.0, 1.0, 1.0, 0.04).into())
            }
            (false, _) => None,
        };
        let text_color =
            if active || matches!(status, button::Status::Hovered | button::Status::Pressed) {
                t1()
            } else {
                t2()
            };
        let border_width = if active { 1.0 } else { 0.0 };
        button::Style {
            background: bg,
            text_color,
            border: Border {
                color: if active {
                    active_border()
                } else {
                    Color::TRANSPARENT
                },
                width: border_width,
                radius: 8.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn primary_btn(_: &Theme, status: button::Status) -> button::Style {
    let (bg, text_color, border_width) = match status {
        button::Status::Active => (Some(brand().into()), brand_ink(), 0.0),
        button::Status::Hovered => (Some(brand_hover().into()), brand_ink(), 0.0),
        button::Status::Pressed => (Some(brand_press().into()), brand_ink(), 0.0),
        button::Status::Disabled => (Some(surface_elev().into()), t3(), 1.0),
    };
    button::Style {
        background: bg,
        text_color,
        border: Border {
            color: if border_width > 0.0 {
                border_subtle()
            } else {
                Color::TRANSPARENT
            },
            width: border_width,
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn secondary_btn(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => surface_hover(),
        button::Status::Pressed => surface(),
        _ => surface_elev(),
    };
    button::Style {
        background: Some(bg.into()),
        text_color: t1(),
        border: Border {
            color: border_strong(),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn quiet_btn(_: &Theme, status: button::Status) -> button::Style {
    let (bg, text_color) = match status {
        button::Status::Hovered => (surface_elev(), t1()),
        button::Status::Pressed => (surface(), t1()),
        _ => (Color::TRANSPARENT, t2()),
    };
    button::Style {
        background: Some(bg.into()),
        text_color,
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn danger_btn(_: &Theme, status: button::Status) -> button::Style {
    let (bg, border_color, text_color) = match status {
        button::Status::Hovered | button::Status::Pressed => (
            Some(Color::from_rgba(0.898, 0.325, 0.325, 0.16).into()),
            Color::from_rgba(0.898, 0.325, 0.325, 0.45),
            Color::from_rgb8(247, 189, 189),
        ),
        _ => (
            Some(surface_elev().into()),
            border_strong(),
            Color::from_rgb8(242, 162, 162),
        ),
    };
    button::Style {
        background: bg,
        text_color,
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn seg_btn(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match (active, status) {
            (true, _) => Some(active_bg().into()),
            (false, button::Status::Hovered) => Some(Color::from_rgba(1.0, 1.0, 1.0, 0.04).into()),
            (false, _) => None,
        };
        let text_color = if active || matches!(status, button::Status::Hovered) {
            t1()
        } else {
            t2()
        };
        button::Style {
            background: bg,
            text_color,
            border: Border {
                color: if active {
                    active_border()
                } else {
                    Color::TRANSPARENT
                },
                width: 1.0,
                radius: 6.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn menu_item(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            active_bg()
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            Color::from_rgba(1.0, 1.0, 1.0, 0.05)
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if active { t1() } else { t2() },
            border: Border {
                color: if active {
                    active_border()
                } else {
                    Color::TRANSPARENT
                },
                width: if active { 1.0 } else { 0.0 },
                radius: 6.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn chrome_btn(close: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bg, fg) = match (close, status) {
            (true, button::Status::Hovered | button::Status::Pressed) => {
                (Some(err().into()), Color::WHITE)
            }
            (false, button::Status::Hovered | button::Status::Pressed) => {
                (Some(Color::from_rgba(1.0, 1.0, 1.0, 0.07).into()), t1())
            }
            (_, _) => (None, t2()),
        };
        button::Style {
            background: bg,
            text_color: fg,
            border: Border::default(),
            ..button::Style::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Checkbox / input / editor / pick-list style contracts
// ---------------------------------------------------------------------------

pub fn brand_checkbox(_: &Theme, status: checkbox::Status) -> checkbox::Style {
    let checked = matches!(
        status,
        checkbox::Status::Active { is_checked: true }
            | checkbox::Status::Hovered { is_checked: true }
            | checkbox::Status::Disabled { is_checked: true }
    );
    checkbox::Style {
        background: if checked {
            brand().into()
        } else {
            input_bg().into()
        },
        icon_color: brand_ink(),
        border: Border {
            color: if checked { brand() } else { border_strong() },
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(t1()),
    }
}

pub fn dark_input(theme: &Theme, status: text_input::Status) -> text_input::Style {
    let base = text_input::default(theme, status);
    let focused = matches!(status, text_input::Status::Focused { .. });
    text_input::Style {
        background: input_bg().into(),
        border: Border {
            color: if focused {
                brand_focus()
            } else {
                border_subtle()
            },
            width: 1.0,
            radius: 8.0.into(),
        },
        placeholder: t3(),
        value: t1(),
        selection: selection_bg(),
        ..base
    }
}

pub fn dark_editor(_: &Theme, status: text_editor::Status) -> text_editor::Style {
    let focused = matches!(status, text_editor::Status::Focused { .. });
    text_editor::Style {
        background: input_bg().into(),
        border: Border {
            color: if focused {
                brand_focus()
            } else {
                border_subtle()
            },
            width: 1.0,
            radius: 8.0.into(),
        },
        placeholder: t3(),
        value: t1(),
        selection: selection_bg(),
    }
}

pub fn dark_menu(_: &Theme) -> iced::overlay::menu::Style {
    iced::overlay::menu::Style {
        background: Background::Color(surface()),
        border: Border {
            color: border_strong(),
            width: 1.0,
            radius: 8.0.into(),
        },
        text_color: t1(),
        selected_text_color: t1(),
        selected_background: Background::Color(active_bg()),
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.45),
            offset: iced::Vector::new(0.0, 6.0),
            blur_radius: 18.0,
        },
    }
}

pub fn dark_pick_list(_: &Theme, status: pick_list::Status) -> pick_list::Style {
    let active = matches!(
        status,
        pick_list::Status::Hovered | pick_list::Status::Opened { .. }
    );
    pick_list::Style {
        background: surface_elev().into(),
        border: Border {
            color: if active {
                active_border()
            } else {
                border_subtle()
            },
            width: 1.0,
            radius: 8.0.into(),
        },
        text_color: t1(),
        placeholder_color: t3(),
        handle_color: t2(),
    }
}

// ---------------------------------------------------------------------------
// Animated segment button / embedded editor styles
// ---------------------------------------------------------------------------

pub fn seg_btn_anim(active_t: f32) -> impl Fn(&Theme, button::Status) -> button::Style {
    let t = active_t.clamp(0.0, 1.0);
    move |_, status| {
        let (bg, text_color, border_width, border_color) =
            if t < 0.5 && matches!(status, button::Status::Hovered) {
                (
                    Some(Color::from_rgba(1.0, 1.0, 1.0, 0.04).into()),
                    t1(),
                    0.0,
                    Color::TRANSPARENT,
                )
            } else {
                let bg_color = lerp_color(Color::TRANSPARENT, surface_elev(), t);
                (
                    if t <= 0.01 {
                        None
                    } else {
                        Some(bg_color.into())
                    },
                    lerp_color(t2(), t1(), t),
                    if t > 0.02 { 1.0 } else { 0.0 },
                    Color::from_rgba(1.0, 1.0, 1.0, 0.14 * t),
                )
            };
        button::Style {
            background: bg,
            text_color,
            border: Border {
                color: border_color,
                width: border_width,
                radius: 6.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn editor_shell(_: &Theme) -> container::Style {
    container::Style {
        background: Some(input_bg().into()),
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn embedded_editor(_: &Theme, _status: text_editor::Status) -> text_editor::Style {
    text_editor::Style {
        background: input_bg().into(),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 0.0.into(),
        },
        placeholder: t3(),
        value: t1(),
        selection: selection_bg(),
    }
}
