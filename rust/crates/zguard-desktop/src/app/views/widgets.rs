use iced::widget::{button, column, container, mouse_area, row, stack, text, Space};
use iced::window::Direction;
use iced::{Element, Fill, Theme};
use zguard_proto::Profile;

use crate::backend::EngineState;
use crate::icons::Icon;
use crate::prefs::UiPrefs;
use crate::theme;

use super::super::state::{LogSource, Message};

pub(in crate::app) fn add_resize_handles(content: Element<'_, Message>) -> Element<'_, Message> {
    let edge = 4.0;
    let corner = 8.0;

    let top = row![
        mouse_area(Space::new().width(corner).height(edge))
            .on_press(Message::ResizeWindow(Direction::NorthWest)),
        mouse_area(Space::new().width(Fill).height(edge))
            .on_press(Message::ResizeWindow(Direction::North)),
        mouse_area(Space::new().width(corner).height(edge))
            .on_press(Message::ResizeWindow(Direction::NorthEast)),
    ];
    let bottom = row![
        mouse_area(Space::new().width(corner).height(edge))
            .on_press(Message::ResizeWindow(Direction::SouthWest)),
        mouse_area(Space::new().width(Fill).height(edge))
            .on_press(Message::ResizeWindow(Direction::South)),
        mouse_area(Space::new().width(corner).height(edge))
            .on_press(Message::ResizeWindow(Direction::SouthEast)),
    ];
    let middle = row![
        mouse_area(Space::new().width(edge).height(Fill))
            .on_press(Message::ResizeWindow(Direction::West)),
        Space::new().width(Fill).height(Fill),
        mouse_area(Space::new().width(edge).height(Fill))
            .on_press(Message::ResizeWindow(Direction::East)),
    ];

    let handles = column![top, middle.height(Fill), bottom]
        .width(Fill)
        .height(Fill);

    stack![content, handles].into()
}

pub(super) fn log_tab_btn<'a>(
    label: &'a str,
    src: LogSource,
    weight: f32,
    p: &UiPrefs,
) -> Element<'a, Message> {
    button(text(label).font(p.ui_font()).size(p.font(12.0)))
        .padding([p.px(4.0), p.px(12.0)])
        .style(theme::seg_btn_anim(weight))
        .on_press(Message::LogSource(src))
        .into()
}

pub(super) fn kv<'a>(label: &'a str, value: String, p: &UiPrefs) -> Element<'a, Message> {
    let font = p.ui_font();
    column![
        text(label)
            .font(font)
            .size(p.font(12.0))
            .style(theme::subtle),
        text(value).font(iced::Font::MONOSPACE).size(p.font(16.0)),
    ]
    .spacing(p.px(4.0))
    .into()
}

pub(super) fn kv_row<'a>(label: &'a str, value: String, p: &UiPrefs) -> Element<'a, Message> {
    let font = p.ui_font();
    row![
        text(label)
            .font(font)
            .size(p.font(13.0))
            .style(theme::muted),
        Space::new().width(Fill),
        text(value).font(iced::Font::MONOSPACE).size(p.font(13.0)),
    ]
    .into()
}

pub(super) fn status_tray_icon(state: &EngineState) -> Icon {
    match state {
        EngineState::Connected => Icon::TrayOn,
        EngineState::Connecting => Icon::TrayWait,
        EngineState::Disconnected | EngineState::Error(_) => Icon::TrayOff,
    }
}

pub(super) fn status_dot(state: &EngineState, size: f32) -> Element<'static, Message> {
    let color = match state {
        EngineState::Connected => theme::brand(),
        EngineState::Connecting => theme::warn(),
        EngineState::Error(_) => theme::err(),
        EngineState::Disconnected => theme::t3(),
    };
    container(text(""))
        .width(size)
        .height(size)
        .style(move |_| container::Style {
            background: Some(color.into()),
            border: iced::Border::default().rounded(size * 0.5),
            ..container::Style::default()
        })
        .into()
}

pub(super) fn status_dot_value(up: bool, size: f32) -> Element<'static, Message> {
    let color = if up { theme::brand() } else { theme::t3() };
    container(text(""))
        .width(size)
        .height(size)
        .style(move |_| container::Style {
            background: Some(color.into()),
            border: iced::Border::default().rounded(size * 0.5),
            ..container::Style::default()
        })
        .into()
}

pub(in crate::app) fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

pub(in crate::app) fn status_label(state: &EngineState) -> &'static str {
    match state {
        EngineState::Disconnected => "Отключено",
        EngineState::Connecting => "Подключение…",
        EngineState::Connected => "Подключено",
        EngineState::Error(_) => "Ошибка",
    }
}

pub(super) fn profile_label(profile: Option<&Profile>) -> String {
    profile
        .map(|pr| pr.name.clone())
        .unwrap_or_else(|| "Нет профиля".into())
}

pub(super) fn ai_status_el(message: String, ok: bool, p: &UiPrefs) -> Element<'static, Message> {
    let font = p.ui_font();
    let size = p.font(12.0);
    if ok {
        text(message)
            .font(font)
            .size(size)
            .style(theme::muted)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    } else {
        text(message)
            .font(font)
            .size(size)
            .style(|_: &Theme| text::Style {
                color: Some(theme::err()),
            })
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }
}

pub(super) fn ai_changes_line(
    label: &str,
    items: &[String],
    p: &UiPrefs,
) -> Option<Element<'static, Message>> {
    if items.is_empty() {
        return None;
    }
    let font = p.ui_font();
    let size = p.font(12.0);
    Some(
        text(format!("{label}: {}", items.join(", ")))
            .font(font)
            .size(size)
            .style(theme::muted)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into(),
    )
}
