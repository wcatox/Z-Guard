use iced::widget::{button, column, container, row, scrollable, text, Space};
use iced::{Center, Element, Fill, Padding, Theme};

use crate::icons::{self, Icon};
use crate::theme;

use super::super::state::{ConfigSubTab, LogSource, Message};
use super::super::App;
use super::widgets::{ease_out_cubic, kv_row, log_tab_btn};

impl App {
    pub(in crate::app) fn view_config(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();

        let sub_tabs = container(
            row![
                button(text("Профиль и журнал").font(font).size(p.font(13.0)))
                    .padding([p.px(8.0), p.px(12.0)])
                    .style(theme::seg_btn_anim(1.0 - self.config_seg_anim))
                    .on_press(Message::ConfigSubTab(ConfigSubTab::ProfileAndLogs)),
                button(
                    text("Конфиг DPI (zapret2 / Lua)")
                        .font(font)
                        .size(p.font(13.0))
                )
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::seg_btn_anim(self.config_seg_anim))
                .on_press(Message::ConfigSubTab(ConfigSubTab::DpiConfig)),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(4.0))
        .style(theme::segmented_wrap);

        let header = row![
            text("Конфигурация").font(font).size(p.font(22.0)),
            Space::new().width(Fill),
            sub_tabs,
            button(text("Импорт zguard://").font(font).size(p.font(13.0)))
                .padding([p.px(8.0), p.px(16.0)])
                .style(theme::primary_btn)
                .on_press(Message::ImportOpen),
        ]
        .spacing(p.px(12.0))
        .align_y(Center);

        let x_shift = ((1.0 - ease_out_cubic(self.subtab_anim)) * p.px(28.0)).round();
        let swipe_pad = if self.subtab_dir >= 0.0 {
            Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: x_shift,
            }
        } else {
            Padding {
                top: 0.0,
                right: x_shift,
                bottom: 0.0,
                left: 0.0,
            }
        };

        if self.config_sub == ConfigSubTab::DpiConfig {
            let content = container(self.view_dpi_editor())
                .width(Fill)
                .height(Fill)
                .padding(swipe_pad)
                .clip(true);
            return column![header, content]
                .spacing(p.px(16.0))
                .height(Fill)
                .into();
        }

        let profile = self.profile.as_ref();
        let profile_panel = container(
            column![
                text("Профиль подключения").font(font).size(p.font(14.0)),
                kv_row(
                    "Название",
                    if p.hide_profile_details {
                        "Скрыто".into()
                    } else {
                        profile.map(|pr| pr.name.clone()).unwrap_or_else(|| "Не загружен".into())
                    },
                    p,
                ),
                kv_row(
                    "Сервер",
                    if p.hide_profile_details {
                        "Скрыто".into()
                    } else {
                        profile
                            .map(|pr| format!("{}:{}", pr.endpoint, pr.port))
                            .unwrap_or_else(|| "—".into())
                    },
                    p,
                ),
                kv_row(
                    "WireGuard адрес",
                    if p.hide_profile_details {
                        "Скрыто".into()
                    } else {
                        profile
                            .map(|pr| format!("{} → {}", pr.wg.address, pr.wg.server_ip))
                            .unwrap_or_else(|| "—".into())
                    },
                    p,
                ),
                kv_row(
                    "MTU / Keepalive",
                    profile
                        .map(|pr| format!("{} / {} с", pr.wg.mtu, pr.wg.keepalive))
                        .unwrap_or_else(|| "—".into()),
                    p,
                ),
                text("Ключи, эндпоинт, MTU и Keepalive выдаются сервером в zguard:// и жёстко связаны с wg0.conf / обфускатором — ручное изменение не требуется.")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::subtle)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(p.px(8.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let log_tabs = container(
            row![
                log_tab_btn(
                    "Служба",
                    LogSource::Service,
                    (1.0 - self.log_seg_anim).clamp(0.0, 1.0),
                    p,
                ),
                log_tab_btn(
                    "Поток А",
                    LogSource::StreamA,
                    (1.0 - (self.log_seg_anim - 1.0).abs()).clamp(0.0, 1.0),
                    p,
                ),
                log_tab_btn(
                    "Поток Б",
                    LogSource::StreamB,
                    (1.0 - (self.log_seg_anim - 2.0).abs()).clamp(0.0, 1.0),
                    p,
                ),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(4.0))
        .style(theme::segmented_wrap);

        let log_shift = ((1.0 - ease_out_cubic(self.log_anim)) * p.px(18.0)).round();
        let log_pad = if self.log_dir >= 0.0 {
            Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: log_shift,
            }
        } else {
            Padding {
                top: 0.0,
                right: log_shift,
                bottom: 0.0,
                left: 0.0,
            }
        };

        let mut doctor_btn = button(text("ИИ-доктор сети").font(font).size(p.font(12.0)))
            .padding([p.px(4.0), p.px(12.0)])
            .style(theme::secondary_btn);
        if !self.ai_diag_running {
            doctor_btn = doctor_btn.on_press(Message::AiDiagnose);
        }
        let doctor_hint = if self.ai_diag_running {
            "Сбор диагностики сети…".to_string()
        } else {
            "Анализ адаптеров, DNS 127.0.0.1:53, ping 10.66.66.1 и журналов".to_string()
        };
        let doctor_row = row![
            doctor_btn,
            text(doctor_hint)
                .font(font)
                .size(p.font(12.0))
                .style(theme::subtle)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .spacing(p.px(12.0))
        .align_y(Center);

        let diag_card: Element<'_, Message> = match &self.ai_diag_result {
            Some(Ok(diag)) => {
                let (severity_label, severity_color) = match diag.severity.as_str() {
                    "ok" => ("OK", theme::t2()),
                    "warn" => ("Внимание", theme::warn()),
                    "error" => ("Ошибка", theme::err()),
                    other => (other, theme::t2()),
                };
                let mut diag_col = column![
                    row![
                        text("ИИ-доктор сети").font(font).size(p.font(13.0)),
                        text(severity_label)
                            .font(iced::Font::MONOSPACE)
                            .size(p.font(12.0))
                            .style(move |_: &Theme| text::Style {
                                color: Some(severity_color),
                            }),
                    ]
                    .spacing(p.px(8.0))
                    .align_y(Center),
                    text(diag.summary.clone())
                        .font(font)
                        .size(p.font(12.0))
                        .style(theme::muted)
                        .wrapping(text::Wrapping::WordOrGlyph),
                ]
                .spacing(p.px(6.0));
                if let Some(root) = &diag.root_cause {
                    diag_col = diag_col.push(
                        text(format!("Причина: {root}"))
                            .font(font)
                            .size(p.font(12.0))
                            .style(theme::muted)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    );
                }
                if !diag.actions.is_empty() {
                    diag_col = diag_col.push(
                        text("Рекомендации:")
                            .font(font)
                            .size(p.font(12.0))
                            .style(theme::muted),
                    );
                    for action in &diag.actions {
                        diag_col = diag_col.push(
                            text(format!("• {action}"))
                                .font(font)
                                .size(p.font(12.0))
                                .style(theme::muted)
                                .wrapping(text::Wrapping::WordOrGlyph),
                        );
                    }
                }
                container(diag_col)
                    .width(Fill)
                    .padding(p.px(12.0))
                    .style(theme::log_box)
                    .into()
            }
            Some(Err(error)) => container(
                text(error.clone())
                    .font(font)
                    .size(p.font(12.0))
                    .wrapping(text::Wrapping::WordOrGlyph),
            )
            .width(Fill)
            .padding(p.px(12.0))
            .style(theme::error_box)
            .into(),
            None => Space::new().height(0).into(),
        };

        let logs_panel = container(
            column![
                row![
                    text("Журнал событий").font(font).size(p.font(14.0)),
                    Space::new().width(Fill),
                    log_tabs,
                    button(
                        row![
                            icons::render(Icon::Copy, p.px(14.0), theme::t2()),
                            text("Копировать").font(font).size(p.font(12.0)),
                        ]
                        .spacing(p.px(4.0))
                        .align_y(Center),
                    )
                    .padding([p.px(4.0), p.px(12.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::CopyLogs),
                    button(icons::render(Icon::Trash, p.px(14.0), theme::t2()))
                        .padding([p.px(4.0), p.px(8.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::ClearLogs),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                doctor_row,
                diag_card,
                container(
                    scrollable(
                        container(
                            text(&self.logs_cache_text)
                                .font(iced::Font::MONOSPACE)
                                .size(p.font(12.0))
                                .wrapping(text::Wrapping::WordOrGlyph),
                        )
                        .width(Fill)
                        .padding(p.px(12.0))
                        .style(theme::log_box)
                    )
                    .height(Fill),
                )
                .width(Fill)
                .height(Fill)
                .padding(log_pad)
                .clip(true),
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .height(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let content = container(
            column![profile_panel, logs_panel]
                .spacing(p.px(16.0))
                .height(Fill),
        )
        .width(Fill)
        .height(Fill)
        .padding(swipe_pad)
        .clip(true);

        column![header, content]
            .spacing(p.px(16.0))
            .height(Fill)
            .into()
    }
}
