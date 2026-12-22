//! Выделенная вкладка «ИИ-агент» боковой панели (iced 0.14).

use iced::widget::{
    button, checkbox, column, container, row, scrollable, text, text_editor, text_input, Space,
};
use iced::{Alignment::Center, Element, Fill, Padding, Theme};
use zguard_proto::AiProvider;

use crate::app::Message;
use crate::prefs::UiPrefs;
use crate::theme;

pub const AI_PROMPT_TABS: [&str; 4] = ["Хвосты", "DPI", "Маршруты", "Доктор"];

pub struct AiViewData<'a> {
    pub prefs: &'a UiPrefs,
    pub models: &'a [String],
    pub models_error: Option<&'a str>,
    pub models_loading: bool,
    pub test_result: Option<&'a (String, bool)>,
    pub test_running: bool,
    pub prompt_tab: usize,
    pub prompt_editors: &'a [text_editor::Content; 4],
}

pub fn view_ai<'a>(data: AiViewData<'a>) -> Element<'a, Message> {
    let p = data.prefs;
    let font = p.ui_font();
    let ai = &p.ai_config;

    let mode_line: Element<'a, Message> = if p.use_vps_ai_sync {
        text("Синхронизация с VPS (/sub) — ручное изменение любого поля переключит в локальный режим")
            .font(font)
            .size(p.font(12.0))
            .style(theme::muted)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    } else {
        text("Локальный режим — правки сохраняются только здесь")
            .font(font)
            .size(p.font(12.0))
            .style(theme::subtle)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    };

    let selected_provider = ai.provider;
    let mut provider_rows = column![].spacing(p.px(4.0));
    for chunk in AiProvider::all().chunks(4) {
        let mut provider_row = row![].spacing(p.px(4.0));
        for provider in chunk {
            let selected = *provider == selected_provider;
            provider_row = provider_row.push(
                button(text(provider.display_name()).font(font).size(p.font(12.0)))
                    .padding([p.px(4.0), p.px(10.0)])
                    .style(theme::seg_btn(selected))
                    .on_press(Message::AiProviderPicked(
                        provider.display_name().to_string(),
                    )),
            );
        }
        provider_rows = provider_rows.push(provider_row);
    }
    let provider_control: Element<'a, Message> = container(provider_rows)
        .padding(p.px(4.0))
        .style(theme::segmented_wrap)
        .into();

    let mut fetch_models_btn = button(
        text(if data.models_loading {
            "Загрузка…"
        } else {
            "Список моделей"
        })
        .font(font)
        .size(p.font(12.0)),
    )
    .padding([p.px(6.0), p.px(12.0)])
    .style(theme::secondary_btn);
    if !data.models_loading {
        fetch_models_btn = fetch_models_btn.on_press(Message::AiFetchModels);
    }
    let model_row = row![
        text_input("Модель", &ai.model)
            .font(font)
            .size(p.font(13.0))
            .padding(p.px(8.0))
            .style(theme::dark_input)
            .on_input(Message::AiModelChanged)
            .width(Fill),
        fetch_models_btn,
    ]
    .spacing(p.px(8.0))
    .align_y(Center);

    let model_slot: Element<'a, Message> = if data.models.is_empty() {
        match data.models_error {
            Some(error) => ai_status_el(error.to_string(), false, p),
            None => text("Модели не загружены — нажмите «Список моделей»")
                .font(font)
                .size(p.font(12.0))
                .style(theme::subtle)
                .wrapping(text::Wrapping::WordOrGlyph)
                .into(),
        }
    } else {
        let mut model_rows = column![].spacing(p.px(2.0));
        for m in data.models {
            let is_selected = m.as_str() == ai.model.as_str();
            model_rows = model_rows.push(
                button(
                    text(m.as_str())
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0)),
                )
                .width(Fill)
                .padding([p.px(4.0), p.px(8.0)])
                .style(theme::seg_btn(is_selected))
                .on_press(Message::AiModelPicked(m.clone())),
            );
        }
        container(
            scrollable(model_rows)
                .id("ai_models_list_scroll")
                .height(p.px(120.0)),
        )
        .style(theme::log_box)
        .padding(p.px(4.0))
        .into()
    };

    let test_status: Element<'a, Message> = match data.test_result {
        Some((message, ok)) => ai_status_el(message.clone(), *ok, p),
        None => ai_status_el("Проверка соединения и API-ключа".to_string(), true, p),
    };

    let prompt_tab = data
        .prompt_tab
        .min(data.prompt_editors.len().saturating_sub(1));
    let mut prompt_tabs = row![].spacing(p.px(4.0));
    for (index, label) in AI_PROMPT_TABS.iter().enumerate() {
        prompt_tabs = prompt_tabs.push(
            button(text(*label).font(font).size(p.font(12.0)))
                .padding([p.px(4.0), p.px(10.0)])
                .style(theme::seg_btn(index == prompt_tab))
                .on_press(Message::AiPromptTab(index)),
        );
    }
    let prompt_tabs_wrap = container(prompt_tabs)
        .padding(p.px(4.0))
        .style(theme::segmented_wrap);

    let prompt_editor = text_editor::TextEditor::new(&data.prompt_editors[prompt_tab])
        .height(p.px(240.0))
        .size(p.font(12.5))
        .line_height(text::LineHeight::Relative(1.45))
        .padding(p.px(12.0))
        .wrapping(text::Wrapping::WordOrGlyph)
        .font(iced::Font::MONOSPACE)
        .style(theme::dark_editor)
        .on_action(move |action| Message::AiPromptEditor(prompt_tab, action));

    let ai_panel = container(
        column![
            text("ИИ-агент").font(font).size(p.font(14.0)),
            mode_line,
            checkbox(ai.enabled)
                .label("Включить ИИ")
                .size(p.px(16.0))
                .text_size(p.font(13.0))
                .style(theme::brand_checkbox)
                .on_toggle(Message::AiEnabled),
            checkbox(p.use_vps_ai_sync)
                .label("Брать настройки и ключ с VPS (/sub)")
                .size(p.px(16.0))
                .text_size(p.font(13.0))
                .style(theme::brand_checkbox)
                .on_toggle(Message::AiUseVpsSync),
            checkbox(ai.auto_resolve_tails)
                .label("Автоматически искать хвосты при пополнении автосписка")
                .size(p.px(16.0))
                .text_size(p.font(13.0))
                .style(theme::brand_checkbox)
                .on_toggle(Message::AiAutoResolveTails),
            divider(),
            setting_row(
                "Провайдер",
                "OpenAI-совместимый API или встроенный провайдер",
                provider_control,
                p,
            ),
            column![
                text("API-ключ")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted),
                text_input("sk-...", &ai.api_key)
                    .secure(true)
                    .font(font)
                    .size(p.font(13.0))
                    .padding(p.px(8.0))
                    .style(theme::dark_input)
                    .on_input(Message::AiApiKeyChanged),
            ]
            .spacing(p.px(4.0)),
            column![
                text("Base URL")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted),
                text_input("https://...", &ai.base_url)
                    .font(font)
                    .size(p.font(13.0))
                    .padding(p.px(8.0))
                    .style(theme::dark_input)
                    .on_input(Message::AiBaseUrlChanged),
            ]
            .spacing(p.px(4.0)),
            column![
                text("Модель")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted),
                model_row,
                model_slot,
            ]
            .spacing(p.px(4.0)),
            row![
                {
                    let mut test_btn = button(
                        text(if data.test_running {
                            "Проверка…"
                        } else {
                            "Проверить ИИ"
                        })
                        .font(font)
                        .size(p.font(12.0)),
                    )
                    .padding([p.px(6.0), p.px(12.0)])
                    .style(theme::secondary_btn);
                    if !data.test_running {
                        test_btn = test_btn.on_press(Message::AiTest);
                    }
                    test_btn
                },
                test_status,
            ]
            .spacing(p.px(12.0))
            .align_y(Center),
            divider(),
            row![
                text("Системные промпты ИИ").font(font).size(p.font(13.0)),
                Space::new().width(Fill),
                button(text("Сбросить по умолчанию").font(font).size(p.font(12.0)))
                    .padding([p.px(4.0), p.px(8.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::AiResetPrompts),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
            prompt_tabs_wrap,
            prompt_editor,
        ]
        .spacing(p.px(10.0)),
    )
    .width(Fill)
    .padding(p.px(20.0))
    .style(theme::panel);

    scrollable(column![ai_panel].spacing(p.px(16.0)).padding(Padding {
        top: p.px(24.0),
        right: p.px(8.0),
        bottom: 0.0,
        left: 0.0,
    }))
    .id("ai_tab_scroll")
    .height(Fill)
    .into()
}

fn divider() -> Element<'static, Message> {
    container(Space::new().width(Fill).height(1.0))
        .style(theme::divider)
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
    .align_y(iced::Alignment::Start)
    .into()
}

fn ai_status_el(message: String, ok: bool, p: &UiPrefs) -> Element<'static, Message> {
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
