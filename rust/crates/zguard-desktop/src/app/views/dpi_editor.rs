use iced::widget::{button, column, container, row, text, text_editor as editor, Space};
use iced::{Center, Element, Fill};

use crate::icons::{self, Icon};
use crate::prefs::UiPrefs;
use crate::theme;

use super::super::state::{EditorKind, Message, DPI_PRESETS};
use super::super::App;
use super::widgets::{ai_status_el, ease_out_cubic};

impl App {
    pub(in crate::app) fn view_dpi_editor(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let parsed = &self.dpi_parse_cache;

        let active_preset = self.dpi_preset.min(DPI_PRESETS.len() - 1);
        let active_label = DPI_PRESETS[active_preset].0;
        let eased_presets = if self.dpi_presets_open {
            ease_out_cubic(self.dpi_presets_anim)
        } else {
            1.0 - ease_out_cubic(1.0 - self.dpi_presets_anim)
        };
        let arrow_rotation = std::f32::consts::PI * eased_presets;

        let preset_trigger = button(
            row![
                text(active_label).font(font).size(p.font(12.0)),
                icons::render_with(
                    Icon::ChevronLeft,
                    p.px(14.0),
                    theme::t2(),
                    1.0,
                    arrow_rotation,
                ),
            ]
            .spacing(p.px(6.0))
            .align_y(Center),
        )
        .padding([p.px(8.0), p.px(12.0)])
        .style(theme::secondary_btn)
        .on_press(Message::ToggleDpiPresets);

        let mut variants = row![].spacing(p.px(6.0));
        let mut variants_full_w = 0.0_f32;
        for (index, (label, _)) in DPI_PRESETS.iter().enumerate() {
            if index == active_preset {
                continue;
            }
            let width = preset_chip_width(label, p);
            variants_full_w += width + p.px(6.0);
            variants = variants.push(dpi_preset_chip(label, index, width, p));
        }
        let variants_w = variants_full_w * eased_presets;
        let variants_view: Element<'_, Message> = if eased_presets > 0.001 {
            container(variants.width(variants_full_w))
                .width(variants_w)
                .align_y(Center)
                .clip(true)
                .into()
        } else {
            Space::new().width(0).into()
        };

        let presets = row![
            preset_trigger,
            variants_view,
            Space::new().width(Fill),
            icon_action_btn(Icon::Paste, Message::PasteDpiConfig, p),
            icon_action_btn(Icon::Copy, Message::CopyDpiConfig, p),
        ]
        .spacing(p.px(6.0))
        .align_y(Center);

        let status_bar: Element<'_, Message> = match parsed {
            Ok(summary) => container(
                row![
                    icons::render(Icon::Check, p.px(14.0), theme::brand()),
                    text(summary.as_str())
                        .font(font)
                        .size(p.font(12.0))
                        .style(theme::muted),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::panel)
            .into(),
            Err(err) => container(text(err.clone()).font(font).size(p.font(12.0)))
                .width(Fill)
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::error_box)
                .into(),
        };

        let mut trainer_btn = button(
            text(if self.ai_dpi_running {
                "Подбор стратегий…"
            } else {
                "ИИ-тренер стратегий (автотест + откат)"
            })
            .font(font)
            .size(p.font(12.0)),
        )
        .padding([p.px(6.0), p.px(12.0)])
        .style(theme::secondary_btn);
        if !self.ai_dpi_running {
            trainer_btn = trainer_btn.on_press(Message::AiTrainDpi);
        }
        let trainer_status: Element<'_, Message> = match &self.ai_dpi_status {
            Some((message, ok)) => ai_status_el(message.clone(), *ok, p),
            None => Space::new().height(0).into(),
        };
        let ai_trainer_row = row![trainer_btn, container(trainer_status).width(Fill)]
            .spacing(p.px(12.0))
            .align_y(Center);

        let mut apply_btn = button(text("Сохранить и применить").font(font).size(p.font(13.0)))
            .padding([p.px(8.0), p.px(16.0)])
            .style(theme::primary_btn);
        if parsed.is_ok() && !self.ai_dpi_running {
            apply_btn = apply_btn.on_press(Message::SaveDpiConfig);
        }

        let editor_box = container(
            column![
                container(presets).padding([p.px(8.0), p.px(10.0)]),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                editor(&self.dpi_editor)
                    .height(Fill)
                    .size(p.font(13.0))
                    .font(iced::Font::MONOSPACE)
                    .style(theme::embedded_editor)
                    .on_action(|action| Message::Editor(EditorKind::Dpi, action)),
            ]
            .spacing(0),
        )
        .width(Fill)
        .height(Fill)
        .clip(true)
        .style(theme::editor_shell);

        container(
            column![
                row![
                    column![
                        text("Редактор конфигурации DPI (dpi-config.lua)").font(font).size(p.font(14.0)),
                        text("Поддерживает Lua-таблицы Z-Guard и прямые аргументы zapret2 / winws2 из сообщества. Применяется горячо без разрыва WG.")
                            .font(font)
                            .size(p.font(12.0))
                            .style(theme::muted)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    ]
                    .width(Fill)
                    .spacing(p.px(4.0)),
                    apply_btn,
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
                status_bar,
                ai_trainer_row,
                editor_box,
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .height(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel)
        .into()
    }
}

fn preset_chip_width(label: &str, p: &UiPrefs) -> f32 {
    // Rough advance width of the UI font at the chip size; enough to keep
    // the label on a single line while the tile expands.
    let text_w = p.font(12.0) * 0.62 * label.chars().count() as f32;
    (text_w + p.px(28.0)).round()
}

fn dpi_preset_chip<'a>(
    label: &'a str,
    index: usize,
    width: f32,
    p: &UiPrefs,
) -> Element<'a, Message> {
    button(
        container(
            text(label)
                .font(p.ui_font())
                .size(p.font(12.0))
                .wrapping(text::Wrapping::None),
        )
        .width(Fill)
        .align_x(Center),
    )
    .width(width)
    .padding([p.px(8.0), p.px(0.0)])
    .style(theme::quiet_btn)
    .on_press(Message::DpiPreset(index))
    .into()
}

fn icon_action_btn<'a>(icon: Icon, msg: Message, p: &UiPrefs) -> Element<'a, Message> {
    let side = p.px(30.0);
    button(
        container(icons::render(icon, p.px(15.0), theme::t2()))
            .width(Fill)
            .height(Fill)
            .align_x(Center)
            .align_y(Center),
    )
    .width(side)
    .height(side)
    .padding(0)
    .style(theme::secondary_btn)
    .on_press(msg)
    .into()
}
