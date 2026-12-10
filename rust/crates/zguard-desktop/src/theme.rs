//! Matte graphite palette with subtle solid emerald veins (no gradients, no neon).

use iced::widget::{button, checkbox, container, pick_list, text, text_editor, text_input};
use iced::{Border, Color, Shadow, Theme};

pub fn bg() -> Color {
    Color::from_rgb8(12, 13, 15)
}

pub fn titlebar_bg() -> Color {
    Color::from_rgb8(16, 17, 20)
}

pub fn sidebar_bg() -> Color {
    Color::from_rgb8(17, 19, 23)
}

pub fn surface() -> Color {
    Color::from_rgb8(21, 23, 28)
}

pub fn surface_elev() -> Color {
    Color::from_rgb8(27, 30, 36)
}

pub fn input_bg() -> Color {
    Color::from_rgb8(14, 15, 19)
}

pub fn log_bg() -> Color {
    Color::from_rgb8(9, 10, 13)
}

pub fn t1() -> Color {
    Color::from_rgb8(237, 238, 241)
}

pub fn t2() -> Color {
    Color::from_rgb8(158, 163, 174)
}

pub fn t3() -> Color {
    Color::from_rgb8(108, 114, 128)
}

pub fn green() -> Color {
    Color::from_rgb8(26, 173, 104)
}

pub fn green_dark() -> Color {
    Color::from_rgb8(21, 132, 80)
}

pub fn green_soft() -> Color {
    Color::from_rgba(0.102, 0.678, 0.408, 0.11)
}

pub fn green_border() -> Color {
    Color::from_rgba(0.102, 0.678, 0.408, 0.34)
}

pub fn warn() -> Color {
    Color::from_rgb8(217, 155, 38)
}

pub fn err() -> Color {
    Color::from_rgb8(224, 82, 87)
}

pub fn border_subtle() -> Color {
    Color::from_rgba(1.0, 1.0, 1.0, 0.08)
}

pub fn border_strong() -> Color {
    Color::from_rgba(1.0, 1.0, 1.0, 0.16)
}

pub fn titlebar(connected: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(titlebar_bg().into()),
        border: Border {
            color: if connected {
                green_border()
            } else {
                border_subtle()
            },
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

pub fn panel_active(_: &Theme) -> container::Style {
    container::Style {
        background: Some(surface().into()),
        border: Border {
            color: green_border(),
            width: 1.0,
            radius: 12.0.into(),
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

pub fn pill(active: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(if active { green_soft() } else { surface_elev() }.into()),
        border: Border {
            color: if active {
                green_border()
            } else {
                border_subtle()
            },
            width: 1.0,
            radius: 6.0.into(),
        },
        text_color: Some(if active { green() } else { t2() }),
        ..container::Style::default()
    }
}

pub fn green_vein(active: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(if active { green() } else { border_subtle() }.into()),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 2.0.into(),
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
        background: Some(Color::from_rgba(0.878, 0.322, 0.341, 0.09).into()),
        border: Border {
            color: Color::from_rgba(0.878, 0.322, 0.341, 0.32),
            width: 1.0,
            radius: 10.0.into(),
        },
        text_color: Some(Color::from_rgb8(252, 165, 165)),
        ..container::Style::default()
    }
}

pub fn toast_box(_: &Theme) -> container::Style {
    container::Style {
        background: Some(surface_elev().into()),
        border: Border {
            color: green_border(),
            width: 1.0,
            radius: 10.0.into(),
        },
        text_color: Some(t1()),
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.45),
            offset: iced::Vector::new(0.0, 4.0),
            blur_radius: 14.0,
        },
        snap: true,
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

pub fn nav_btn(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match (active, status) {
            (true, _) => Some(surface_elev().into()),
            (false, button::Status::Hovered | button::Status::Pressed) => {
                Some(Color::from_rgba(1.0, 1.0, 1.0, 0.04).into())
            }
            (false, _) => None,
        };
        let border_color = if active {
            green_border()
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: bg,
            text_color: if active { t1() } else { t2() },
            border: Border {
                color: border_color,
                width: if active { 1.0 } else { 0.0 },
                radius: 8.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn primary_btn(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => green(),
        button::Status::Pressed => green_dark(),
        button::Status::Disabled => surface_elev(),
        button::Status::Active => Color::from_rgb8(24, 146, 89),
    };
    button::Style {
        background: Some(bg.into()),
        text_color: if matches!(status, button::Status::Disabled) {
            t3()
        } else {
            Color::WHITE
        },
        border: Border {
            color: green_border(),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn secondary_btn(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => Color::from_rgb8(36, 40, 48),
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
    let bg = match status {
        button::Status::Hovered => surface_elev(),
        button::Status::Pressed => surface(),
        _ => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: match status {
            button::Status::Hovered | button::Status::Pressed => t1(),
            _ => t2(),
        },
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn danger_btn(_: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Hovered | button::Status::Pressed => (
            Color::from_rgba(0.878, 0.322, 0.341, 0.16),
            Color::from_rgba(0.878, 0.322, 0.341, 0.45),
        ),
        _ => (surface_elev(), border_strong()),
    };
    button::Style {
        background: Some(bg.into()),
        text_color: Color::from_rgb8(248, 175, 175),
        border: Border {
            color: border,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn seg_btn(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match (active, status) {
            (true, _) => Some(Color::from_rgb8(24, 34, 30).into()),
            (false, button::Status::Hovered) => Some(Color::from_rgba(1.0, 1.0, 1.0, 0.04).into()),
            (false, _) => None,
        };
        button::Style {
            background: bg,
            text_color: if active { t1() } else { t2() },
            border: Border {
                color: if active {
                    green_border()
                } else {
                    Color::TRANSPARENT
                },
                width: if active { 1.0 } else { 0.0 },
                radius: 7.0.into(),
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
                (Some(Color::from_rgba(1.0, 1.0, 1.0, 0.08).into()), t1())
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

pub fn green_checkbox(_: &Theme, status: checkbox::Status) -> checkbox::Style {
    let checked = matches!(
        status,
        checkbox::Status::Active { is_checked: true }
            | checkbox::Status::Hovered { is_checked: true }
            | checkbox::Status::Disabled { is_checked: true }
    );
    let hovered = matches!(status, checkbox::Status::Hovered { .. });
    checkbox::Style {
        background: if checked {
            Color::from_rgb8(24, 146, 89).into()
        } else {
            input_bg().into()
        },
        icon_color: Color::WHITE,
        border: Border {
            color: if checked || hovered {
                green_border()
            } else {
                border_strong()
            },
            width: 1.0,
            radius: 5.0.into(),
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
                green_border()
            } else {
                border_subtle()
            },
            width: 1.0,
            radius: 8.0.into(),
        },
        placeholder: t3(),
        value: t1(),
        selection: green_soft(),
        ..base
    }
}

pub fn dark_editor(_: &Theme, status: text_editor::Status) -> text_editor::Style {
    let focused = matches!(status, text_editor::Status::Focused { .. });
    text_editor::Style {
        background: input_bg().into(),
        border: Border {
            color: if focused {
                green_border()
            } else {
                border_subtle()
            },
            width: 1.0,
            radius: 8.0.into(),
        },
        placeholder: t3(),
        value: t1(),
        selection: green_soft(),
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
                green_border()
            } else {
                border_strong()
            },
            width: 1.0,
            radius: 8.0.into(),
        },
        text_color: t1(),
        placeholder_color: t3(),
        handle_color: t2(),
    }
}
