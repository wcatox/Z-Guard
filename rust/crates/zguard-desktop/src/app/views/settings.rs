use iced::widget::{button, checkbox, column, container, pick_list, row, scrollable, text, Space};
use iced::{Center, Element, Fill, Padding, Top};

use crate::icons::{self, Icon};
use crate::prefs::UiPrefs;
use crate::theme;

use super::super::state::Message;
use super::super::App;

impl App {
    pub(in crate::app) fn view_settings(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();

        let header = row![
            text("Настройки").font(font).size(p.font(22.0)),
            Space::new().width(Fill),
            button(
                row![
                    icons::render(Icon::Refresh, p.px(14.0), theme::t2()),
                    text("Сбросить UI").font(font).size(p.font(12.0)),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::quiet_btn)
            .on_press(Message::ResetUiPrefs),
        ]
        .align_y(Center);

        let scale_control = settings_dropdown(
            format!("{:.0}%", p.ui_scale * 100.0),
            vec![
                "90%".to_string(),
                "100%".to_string(),
                "115%".to_string(),
                "130%".to_string(),
            ],
            p,
            |value| match value.as_str() {
                "90%" => Message::SetScale(0.90),
                "100%" => Message::SetScale(1.00),
                "115%" => Message::SetScale(1.15),
                "130%" => Message::SetScale(1.30),
                _ => Message::SetScale(1.00),
            },
        );

        let font_control = settings_dropdown(
            font_offset_label(p.font_offset),
            [-2_i8, 0, 2, 4, 6]
                .into_iter()
                .map(font_offset_label)
                .collect(),
            p,
            |value| match value.as_str() {
                "-2 px" => Message::SetFontOffset(-2),
                "0 px" => Message::SetFontOffset(0),
                "+2 px" => Message::SetFontOffset(2),
                "+4 px" => Message::SetFontOffset(4),
                "+6 px" => Message::SetFontOffset(6),
                _ => Message::SetFontOffset(0),
            },
        );

        let family_control = settings_dropdown(
            if p.font_family == "mono" {
                "Моноширинный".to_string()
            } else {
                "Системный".to_string()
            },
            vec!["Системный".to_string(), "Моноширинный".to_string()],
            p,
            |value| match value.as_str() {
                "Моноширинный" => Message::SetFontFamily("mono"),
                _ => Message::SetFontFamily("sans"),
            },
        );

        let appearance_panel = container(
            column![
                text("Внешний вид").font(font).size(p.font(14.0)),
                setting_row(
                    "Масштаб интерфейса",
                    "Увеличивает отступы, кнопки и панели",
                    scale_control,
                    p
                ),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                setting_row(
                    "Размер шрифта",
                    "Дополнительное смещение размера текста",
                    font_control,
                    p
                ),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                setting_row(
                    "Шрифт интерфейса",
                    "Основная гарнитура текста",
                    family_control,
                    p
                ),
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let behavior_panel = container(
            column![
                text("Поведение и система").font(font).size(p.font(14.0)),
                checkbox(p.auto_connect)
                    .label("Автоматически подключаться при запуске")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetAutoConnect),
                checkbox(p.start_minimized)
                    .label("Запускать свёрнутым в системный трей")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetStartMinimized),
                checkbox(p.minimize_to_tray)
                    .label("Сворачивать в трей при нажатии на крестик")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetMinimizeToTray),
                checkbox(p.hide_profile_details)
                    .label("Скрывать адрес сервера и имя профиля на главном экране")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetHideProfileDetails),
                checkbox(!p.hide_doh_notice)
                    .label("Показывать подсказку про DoH в разделе «Маршрутизация»")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetShowDohNotice),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                row![
                    column![
                        text("Рабочая папка и списки").font(font).size(p.font(13.0)),
                        text(self.dir.display().to_string())
                            .font(iced::Font::MONOSPACE)
                            .size(p.font(12.0))
                            .style(theme::muted)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    ]
                    .width(Fill)
                    .spacing(p.px(4.0)),
                    button(text("Открыть папку").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::OpenConfigFolder),
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        scrollable(
            column![header, appearance_panel, behavior_panel]
                .spacing(p.px(16.0))
                .padding(Padding {
                    top: 0.0,
                    right: p.px(8.0),
                    bottom: 0.0,
                    left: 0.0,
                }),
        )
        .id("settings_tab_scroll")
        .height(Fill)
        .into()
    }
}

fn font_offset_label(value: i8) -> String {
    if value == 0 {
        "0 px".to_string()
    } else {
        format!("{value:+} px")
    }
}

fn settings_dropdown<'a>(
    selected: String,
    options: Vec<String>,
    p: &UiPrefs,
    on_select: impl Fn(String) -> Message + 'a,
) -> Element<'a, Message> {
    let font = p.ui_font();
    let max_len = options
        .iter()
        .map(|label| label.chars().count())
        .chain(std::iter::once(selected.chars().count()))
        .max()
        .unwrap_or(8);
    let width = (p.font(12.0) * 0.64 * max_len as f32 + p.px(52.0))
        .round()
        .max(p.px(104.0));

    pick_list(options, Some(selected), on_select)
        .font(font)
        .text_size(p.font(12.0))
        .padding([p.px(8.0), p.px(12.0)])
        .width(width)
        .style(theme::dark_pick_list)
        .menu_style(theme::dark_menu)
        .into()
}

fn setting_row<'a>(
    title: &'a str,
    subtitle: &'a str,
    control: impl Into<Element<'a, Message>>,
    p: &UiPrefs,
) -> Element<'a, Message> {
    let font = p.ui_font();
    row![
        column![
            text(title).font(font).size(p.font(13.0)),
            text(subtitle)
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .width(Fill)
        .spacing(p.px(4.0)),
        control.into(),
    ]
    .spacing(p.px(16.0))
    .align_y(Top)
    .into()
}
