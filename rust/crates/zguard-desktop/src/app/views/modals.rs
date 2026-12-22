use iced::widget::{
    button, checkbox, column, container, mouse_area, row, scrollable, stack, text, text_input,
    Space,
};
use iced::{Center, Color, Element, Fill, Left};

use crate::icons::{self, Icon};
use crate::prefs::UiPrefs;
use crate::theme;

use super::super::state::{Message, Tab};
use super::super::App;
use super::widgets::ease_out_cubic;

impl App {
    pub(in crate::app) fn view_process_picker(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let query = self.proc_search.trim().to_ascii_lowercase();

        let mut list_col = column![].spacing(p.px(4.0));
        let mut shown = 0usize;
        for proc in &self.proc_list {
            if !query.is_empty() && !proc.exe.to_ascii_lowercase().contains(&query) {
                continue;
            }
            shown += 1;
            let checked = self.proc_selected.contains(&proc.exe.to_ascii_lowercase());
            let name_for_toggle = proc.exe.clone();
            let count = proc.pids;
            let row_item = container(
                row![
                    checkbox(checked)
                        .label(proc.exe.clone())
                        .size(p.px(16.0))
                        .text_size(p.font(13.0))
                        .style(theme::brand_checkbox)
                        .on_toggle(move |v| Message::ProcessToggle(name_for_toggle.clone(), v))
                        .width(Fill),
                    text(format!("{count} PID"))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::subtle),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::row_item(checked));
            list_col = list_col.push(row_item);
        }

        if shown == 0 {
            list_col = list_col.push(
                text("Процессы не найдены")
                    .font(font)
                    .size(p.font(13.0))
                    .style(theme::muted),
            );
        }

        container(
            column![
                row![
                    text("Выбор процессов (Диспетчер задач)")
                        .font(font)
                        .size(p.font(16.0)),
                    Space::new().width(Fill),
                    text(format!("Выбрано: {}", self.proc_selected.len()))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::muted),
                    button(icons::render(Icon::Refresh, p.px(14.0), theme::t2()))
                        .padding(p.px(8.0))
                        .style(theme::quiet_btn)
                        .on_press(Message::RefreshProcessPicker),
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
                text_input(
                    "Поиск процесса (chrome.exe, discord.exe)",
                    &self.proc_search
                )
                .font(font)
                .size(p.font(13.0))
                .padding(p.px(8.0))
                .style(theme::dark_input)
                .on_input(Message::ProcessSearchChanged),
                scrollable(list_col).height(p.px(340.0)),
                row![
                    Space::new().width(Fill),
                    button(text("Отмена").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::CloseProcessPicker),
                    button(text("Применить").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::primary_btn)
                        .on_press(Message::ApplyProcessPicker),
                ]
                .spacing(p.px(8.0)),
            ]
            .spacing(p.px(12.0)),
        )
        .width(p.px(560.0))
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::modal_panel)
        .into()
    }

    pub(in crate::app) fn view_import(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        container(
            column![
                row![
                    icons::render(Icon::Brand, p.px(20.0), Color::WHITE),
                    text("Импорт профиля zguard://")
                        .font(font)
                        .size(p.font(16.0)),
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
                text("Вставьте ссылку из панели управления Z-Guard")
                    .font(font)
                    .size(p.font(13.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                text_input("zguard://...", &self.import_link)
                    .font(font)
                    .size(p.font(13.0))
                    .padding(p.px(12.0))
                    .secure(true)
                    .style(theme::dark_input)
                    .on_input(Message::ImportChanged)
                    .on_submit(Message::ImportSubmit),
                row![
                    Space::new().width(Fill),
                    button(text("Отмена").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::ImportCancel),
                    button(text("Импортировать").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::primary_btn)
                        .on_press(Message::ImportSubmit),
                ]
                .spacing(p.px(8.0)),
            ]
            .spacing(p.px(16.0)),
        )
        .width(p.px(544.0))
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::modal_panel)
        .into()
    }

    pub(in crate::app) fn view_app_menu_overlay(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let width = p.px(272.0);

        let menu_item = |label: &'static str, msg: Message| -> Element<'_, Message> {
            button(
                container(text(label).font(font).size(p.font(13.0)))
                    .width(Fill)
                    .align_x(Left),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::menu_item(false))
            .on_press(msg)
            .into()
        };

        let version_row = row![
            text("Версия")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted),
            Space::new().width(Fill),
            text(format!("v{} · Z-Guardian", env!("CARGO_PKG_VERSION")))
                .font(iced::Font::MONOSPACE)
                .size(p.font(12.0)),
        ]
        .align_y(Center)
        .padding([p.px(6.0), p.px(12.0)]);

        let panel = container(
            column![
                menu_item("Открыть папку конфигурации", Message::OpenConfigFolder),
                menu_item("Импортировать профиль", Message::ImportOpen),
                menu_item("Настройки интерфейса", Message::Tab(Tab::Settings)),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                menu_item("Проверить обновления", Message::CheckUpdates),
                version_row,
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                menu_item("Выход", Message::TrayQuit),
            ]
            .spacing(p.px(2.0)),
        )
        .width(width)
        .padding(p.px(6.0))
        .style(theme::menu_panel);

        stack![
            mouse_area(container(Space::new().width(Fill).height(Fill)))
                .on_press(Message::CloseAppMenu),
            container(column![
                Space::new().height(
                    p.px(44.0) - ((1.0 - ease_out_cubic(self.app_menu_anim)) * p.px(8.0)).round()
                ),
                row![Space::new().width(p.px(8.0)), panel],
            ],)
            .width(Fill)
            .height(Fill),
        ]
        .into()
    }

    pub(in crate::app) fn view_center_notice(&self) -> Element<'_, Message> {
        let Some(notice) = &self.center_notice else {
            return Space::new().height(0).into();
        };
        let p = &self.prefs;
        let font = p.ui_font();

        let mut actions = row![].spacing(p.px(8.0)).align_y(Center);
        if notice.url.is_some() {
            actions = actions.push(
                button(
                    text("Открыть страницу релиза")
                        .font(font)
                        .size(p.font(13.0)),
                )
                .padding([p.px(8.0), p.px(16.0)])
                .style(theme::primary_btn)
                .on_press(Message::OpenUpdatesPage),
            );
        }
        actions = actions.push(
            button(text("Закрыть").font(font).size(p.font(13.0)))
                .padding([p.px(8.0), p.px(16.0)])
                .style(theme::secondary_btn)
                .on_press(Message::CloseUpdateNotice),
        );

        container(
            column![
                text(notice.title.clone())
                    .font(font)
                    .size(p.font(16.0))
                    .wrapping(text::Wrapping::WordOrGlyph),
                text(notice.detail.clone())
                    .font(font)
                    .size(p.font(13.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                container(actions).width(Fill).align_x(iced::Right),
            ]
            .spacing(p.px(12.0)),
        )
        .width(p.px(400.0))
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::modal_panel)
        .into()
    }

    pub(in crate::app) fn view_toast<'a>(
        &'a self,
        message: &'a str,
        alpha: f32,
    ) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let a = alpha.clamp(0.0, 1.0);
        container(
            row![
                icons::render_with(Icon::Check, p.px(15.0), theme::brand(), a, 0.0),
                text(message)
                    .font(font)
                    .size(p.font(13.0))
                    .style(move |_| text::Style {
                        color: Some(theme::with_alpha(theme::t1(), a)),
                    }),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
        )
        .padding([p.px(8.0), p.px(16.0)])
        .style(theme::toast_box(a))
        .into()
    }
}

pub(in crate::app) fn modal<'a>(
    base: Element<'a, Message>,
    content: Element<'a, Message>,
    anim: f32,
    p: &UiPrefs,
    on_backdrop: Message,
) -> Element<'a, Message> {
    let eased = ease_out_cubic(anim);
    let lift = ((1.0 - eased) * p.px(10.0)).round();
    let backdrop = mouse_area(
        container(Space::new().width(Fill).height(Fill))
            .width(Fill)
            .height(Fill)
            .style(move |_| container::Style {
                background: Some(Color::from_rgba(0.0, 0.0, 0.0, 0.68 * eased).into()),
                ..container::Style::default()
            }),
    )
    .on_press(on_backdrop);
    let dialog = iced::widget::center(
        column![
            Space::new().height(lift),
            mouse_area(content).on_press(Message::Noop),
        ]
        .spacing(0),
    );
    stack![base, backdrop, dialog].into()
}
