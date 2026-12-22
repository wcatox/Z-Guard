use iced::widget::{
    button, checkbox, column, container, pick_list, row, scrollable, text, text_editor,
    text_editor as editor, text_input, Space,
};
use iced::{Center, Element, Fill, Padding, Top};

use crate::icons::{self, Icon};
use crate::theme;

use super::super::state::{EditorKind, Message};
use super::super::App;
use super::widgets::{ai_changes_line, ai_status_el};

impl App {
    pub(in crate::app) fn view_routing(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let stack_columns = p.ui_scale >= 1.15 || self.window_size.width < 1040.0;

        let header = row![
            text("Маршрутизация").font(font).size(p.font(22.0)),
            Space::new().width(Fill),
            checkbox(self.config.cloud_sync)
                .label("Синхронизация с сервером")
                .size(p.px(16.0))
                .text_size(p.font(13.0))
                .style(theme::brand_checkbox)
                .on_toggle(Message::CloudSync),
            button(text("Сохранить").font(font).size(p.font(13.0)))
                .padding([p.px(8.0), p.px(16.0)])
                .style(theme::primary_btn)
                .on_press(Message::SaveRules),
        ]
        .align_y(Center)
        .spacing(p.px(12.0));

        let smart_presets = column![
            row![
                self.preset_btn("Выкл", ""),
                self.preset_btn("dns.malw.link", "dns.malw.link"),
            ]
            .spacing(p.px(8.0)),
            row![
                self.preset_btn("dns.comss.one", "dns.comss.one"),
                self.preset_btn("xbox-dns.ru", "xbox-dns.ru"),
            ]
            .spacing(p.px(8.0)),
        ]
        .spacing(p.px(8.0))
        .width(Fill);

        let smart_left = container(
            column![
                row![
                    text_input("dns.example | https://... | 1.2.3.4", &self.smart_dns)
                        .font(font)
                        .size(p.font(13.0))
                        .padding(p.px(8.0))
                        .style(theme::dark_input)
                        .on_input(Message::SmartDnsChanged)
                        .width(Fill),
                    button(text("Проверить").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(12.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::CheckSmartDns),
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
                pick_list(
                    ["Только для Smart-списка", "Весь трафик"],
                    Some(if self.config.smart_dns_mode == "all" {
                        "Весь трафик"
                    } else {
                        "Только для Smart-списка"
                    }),
                    Message::SmartModeChanged,
                )
                .font(font)
                .text_size(p.font(13.0))
                .padding(p.px(8.0))
                .style(theme::dark_pick_list)
                .menu_style(theme::dark_menu)
                .width(Fill),
                smart_presets,
            ]
            .spacing(p.px(16.0)),
        )
        .width(Fill)
        .clip(true);

        let smart_right = container(
            column![
                row![
                    text("Домены через Smart DNS")
                        .font(font)
                        .size(p.font(13.0))
                        .width(Fill)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    text("smart-dns-domains.txt")
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::subtle),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                text("Приоритет выше VPN и исключений .ru")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::subtle),
                editor(&self.smart)
                    .height(p.px(160.0))
                    .size(p.font(13.0))
                    .font(iced::Font::MONOSPACE)
                    .style(theme::dark_editor)
                    .on_action(|action| Message::Editor(EditorKind::Smart, action)),
            ]
            .spacing(p.px(8.0)),
        )
        .width(Fill)
        .clip(true);

        let smart_body: Element<'_, Message> = if stack_columns {
            column![smart_left, smart_right].spacing(p.px(16.0)).into()
        } else {
            row![smart_left, smart_right].spacing(p.px(16.0)).into()
        };

        let smart_panel = container(
            column![
                text("Персональный / Smart DNS").font(font).size(p.font(14.0)),
                text("DoT, DoH или IP — подменяет адрес для выбранных сервисов (AI Studio, Gemini) на SNI-прокси в обход блокировки IP сервера")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                smart_body,
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let vpn_panel = self.editor_panel(
            "Домены через туннель",
            "vpn-domains.txt",
            EditorKind::Vpn,
            &self.vpn,
            None,
        );
        let direct_panel = self.editor_panel(
            "Прямой DPI-обход",
            "direct-dpi.txt",
            EditorKind::Direct,
            &self.direct,
            None,
        );

        let auto_count = self.auto_count_cache;
        let auto_extra: Element<'_, Message> = row![
            text(format!("{auto_count} записей"))
                .font(iced::Font::MONOSPACE)
                .size(p.font(12.0))
                .style(theme::subtle),
            button(text("Очистить").font(font).size(p.font(12.0)),)
                .padding([p.px(4.0), p.px(8.0)])
                .style(theme::danger_btn)
                .on_press(Message::ClearAutoList),
        ]
        .spacing(p.px(8.0))
        .align_y(Center)
        .into();

        let auto_panel = self.editor_panel(
            "Autohostlist (авто-WireGuard)",
            "autohostlist.txt",
            EditorKind::Auto,
            &self.auto,
            Some(auto_extra),
        );
        let subnet_panel = self.editor_panel(
            "Подсети (CIDR)",
            "по одной на строку",
            EditorKind::Subnets,
            &self.subnets,
            None,
        );

        let apps_extra: Element<'_, Message> =
            button(text("Выбрать процессы").font(font).size(p.font(12.0)))
                .padding([p.px(4.0), p.px(12.0)])
                .style(theme::secondary_btn)
                .on_press(Message::OpenProcessPicker)
                .into();
        let apps_panel = self.editor_panel(
            "Приложения (.exe) через WireGuard",
            "имена процессов",
            EditorKind::Apps,
            &self.apps,
            Some(apps_extra),
        );

        let doh_notice = container(
            row![
                icons::render(Icon::Alert, p.px(18.0), theme::warn()),
                column![
                    row![
                        text("Отключите «Безопасный DNS (DoH)» в браузере")
                            .font(font)
                            .size(p.font(13.0)),
                        Space::new().width(Fill),
                        button(icons::render(Icon::WinClose, p.px(12.0), theme::t2()))
                            .padding(p.px(4.0))
                            .style(theme::chrome_btn(false))
                            .on_press(Message::HideDohNotice),
                    ]
                    .spacing(p.px(8.0))
                    .align_y(Center),
                    text("При включённом DoH браузер обходит системный DNS 127.0.0.1:53, и доменная split-маршрутизация работает неточно. Заблокированные IP и не-браузерные приложения (например Telegram.exe) при сбоях добавляются в WireGuard автоматически.").font(font).size(p.font(12.0)).style(theme::muted).wrapping(text::Wrapping::WordOrGlyph),
                ]
                .width(Fill)
                .spacing(p.px(4.0)),
            ]
            .spacing(p.px(12.0))
            .align_y(Top),
        )
        .width(Fill)
        .padding(p.px(16.0))
        .clip(true)
        .style(theme::panel);

        let routing_status: Element<'_, Message> = match &self.ai_routing_status {
            Some((message, ok)) => ai_status_el(message.clone(), *ok, p),
            None => Space::new().height(0).into(),
        };
        let routing_preview: Element<'_, Message> =
            if let Some(suggestion) = &self.ai_routing_preview {
                let mut preview_col = column![text(suggestion.explanation.clone())
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph)]
                .spacing(p.px(6.0));
                for block in [
                    ai_changes_line("VPN", &suggestion.vpn_add, p),
                    ai_changes_line("Direct DPI", &suggestion.direct_add, p),
                    ai_changes_line("Smart DNS", &suggestion.smart_add, p),
                    ai_changes_line("Apps +", &suggestion.apps_add, p),
                    ai_changes_line("Apps −", &suggestion.apps_remove, p),
                ]
                .into_iter()
                .flatten()
                {
                    preview_col = preview_col.push(block);
                }
                preview_col = preview_col.push(
                    row![
                        button(text("Применить").font(font).size(p.font(12.0)))
                            .padding([p.px(6.0), p.px(12.0)])
                            .style(theme::primary_btn)
                            .on_press(Message::AiApplyRoutingPreview),
                        button(text("Скрыть").font(font).size(p.font(12.0)))
                            .padding([p.px(6.0), p.px(12.0)])
                            .style(theme::quiet_btn)
                            .on_press(Message::AiDismissRoutingPreview),
                    ]
                    .spacing(p.px(8.0))
                    .align_y(Center),
                );
                container(preview_col)
                    .width(Fill)
                    .padding(p.px(12.0))
                    .style(theme::log_box)
                    .into()
            } else {
                Space::new().height(0).into()
            };

        let mut routing_input = text_input(
            "Например: YouTube через VPN, Discord напрямую…",
            &self.ai_routing_input,
        )
        .font(font)
        .size(p.font(13.0))
        .padding(p.px(8.0))
        .style(theme::dark_input)
        .on_input(Message::AiRoutingInputChanged)
        .width(Fill);
        let mut routing_suggest_btn = button(
            text(if self.ai_routing_pending {
                "Подбор…"
            } else {
                "Подобрать"
            })
            .font(font)
            .size(p.font(12.0)),
        )
        .padding([p.px(8.0), p.px(12.0)])
        .style(theme::secondary_btn);
        let mut routing_repair_btn = button(text("Починить сервис").font(font).size(p.font(12.0)))
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::secondary_btn);
        if !self.ai_routing_pending {
            routing_input = routing_input.on_submit(Message::AiRoutingSuggest);
            routing_suggest_btn = routing_suggest_btn.on_press(Message::AiRoutingSuggest);
            routing_repair_btn = routing_repair_btn.on_press(Message::AiRepairService);
        }

        let ai_routing_panel = container(
            column![
                text("Умный ИИ-помощник").font(font).size(p.font(14.0)),
                text("Опишите задачу обычными словами: «YouTube через VPN», «Discord напрямую», «Добавь Telegram в туннель» — ИИ предложит изменения маршрутизации и приложений.")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                row![routing_input, routing_suggest_btn, routing_repair_btn]
                .spacing(p.px(8.0))
                .align_y(Center),
                routing_status,
                routing_preview,
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let tail_status: Element<'_, Message> = match &self.ai_tail_status {
            Some((message, ok)) => ai_status_el(message.clone(), *ok, p),
            None => Space::new().height(0).into(),
        };
        let tail_preview: Element<'_, Message> = if let Some(tail) = &self.ai_tail_preview {
            let dependencies = if tail.dependencies.is_empty() {
                "—".to_string()
            } else {
                tail.dependencies.join(", ")
            };
            let safe = if tail.safe_dependencies.is_empty() {
                "—".to_string()
            } else {
                tail.safe_dependencies.join(", ")
            };
            let blocked = if tail.blocked_root_cdns.is_empty() {
                "—".to_string()
            } else {
                tail.blocked_root_cdns.join(", ")
            };
            let verdict_lower = tail.verdict.trim().to_ascii_lowercase();
            let can_apply = !tail.safe_dependencies.is_empty()
                && matches!(verdict_lower.as_str(), "vpn" | "dpi");
            let mut apply_tail = button(text("Применить").font(font).size(p.font(12.0)))
                .padding([p.px(6.0), p.px(12.0)])
                .style(theme::primary_btn);
            if can_apply {
                apply_tail = apply_tail.on_press(Message::AiApplyTailPreview);
            }
            container(
                column![
                    text(format!(
                        "Сервис: {} · вердикт: {}",
                        tail.service, tail.verdict
                    ))
                    .font(font)
                    .size(p.font(13.0)),
                    text(format!("Причина: {}", tail.reason))
                        .font(font)
                        .size(p.font(12.0))
                        .style(theme::muted)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    text(format!("Зависимости: {dependencies}"))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::muted)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    text(format!("Безопасные: {safe}"))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::muted)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    text(format!("Заблокированные root CDN: {blocked}"))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::subtle)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    row![
                        apply_tail,
                        button(text("Скрыть").font(font).size(p.font(12.0)))
                            .padding([p.px(6.0), p.px(12.0)])
                            .style(theme::quiet_btn)
                            .on_press(Message::AiDismissTailPreview),
                    ]
                    .spacing(p.px(8.0))
                    .align_y(Center),
                ]
                .spacing(p.px(6.0)),
            )
            .width(Fill)
            .padding(p.px(12.0))
            .style(theme::log_box)
            .into()
        } else {
            Space::new().height(0).into()
        };

        let mut tail_input = text_input(
            "rutracker.org, discord.com или запрос «как открыть сервис…»",
            &self.ai_tail_input,
        )
        .font(font)
        .size(p.font(13.0))
        .padding(p.px(8.0))
        .style(theme::dark_input)
        .on_input(Message::AiTailInputChanged)
        .width(Fill);
        let mut tail_resolve_btn = button(
            text(if self.ai_tail_pending {
                "Поиск…"
            } else {
                "Найти хвост"
            })
            .font(font)
            .size(p.font(12.0)),
        )
        .padding([p.px(8.0), p.px(12.0)])
        .style(theme::secondary_btn);
        if !self.ai_tail_pending {
            tail_input = tail_input.on_submit(Message::AiTailResolve);
            tail_resolve_btn = tail_resolve_btn.on_press(Message::AiTailResolve);
        }

        let ai_tail_panel = container(
            column![
                text("Хвосты сервисов (Tail Resolver)").font(font).size(p.font(14.0)),
                text("ИИ найдёт зависимые домены сервиса, отфильтрует корневые CDN и предложит добавить безопасные домены в VPN или прямой DPI-обход.")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                row![tail_input, tail_resolve_btn]
                .spacing(p.px(8.0))
                .align_y(Center),
                tail_status,
                tail_preview,
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let mut list_blocks = if p.hide_doh_notice {
            column![ai_routing_panel, ai_tail_panel, smart_panel]
        } else {
            column![ai_routing_panel, ai_tail_panel, doh_notice, smart_panel]
        }
        .spacing(p.px(16.0));
        if stack_columns {
            list_blocks = list_blocks
                .push(vpn_panel)
                .push(direct_panel)
                .push(auto_panel)
                .push(subnet_panel)
                .push(apps_panel);
        } else {
            list_blocks = list_blocks
                .push(row![vpn_panel, direct_panel].spacing(p.px(16.0)))
                .push(row![auto_panel, subnet_panel].spacing(p.px(16.0)))
                .push(apps_panel);
        }

        let scroll_content = container(list_blocks).padding(Padding {
            top: 0.0,
            right: p.px(8.0),
            bottom: 0.0,
            left: 0.0,
        });

        column![
            header,
            scrollable(scroll_content)
                .id("routing_tab_scroll")
                .height(Fill)
        ]
        .spacing(p.px(16.0))
        .height(Fill)
        .into()
    }

    fn preset_btn<'a>(&'a self, label: &'a str, target: &'a str) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let active = self.smart_dns.trim() == target;
        button(
            container(text(label).font(font).size(p.font(12.0)))
                .width(Fill)
                .align_x(Center),
        )
        .width(Fill)
        .padding([p.px(8.0), p.px(8.0)])
        .style(theme::seg_btn(active))
        .on_press(Message::SmartPreset(target.to_string()))
        .into()
    }

    fn editor_panel<'a>(
        &'a self,
        title: &'a str,
        badge: &'a str,
        kind: EditorKind,
        content: &'a text_editor::Content,
        extra: Option<Element<'a, Message>>,
    ) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let mut head = row![
            text(title)
                .font(font)
                .size(p.font(14.0))
                .width(Fill)
                .wrapping(text::Wrapping::WordOrGlyph),
            text(badge)
                .font(iced::Font::MONOSPACE)
                .size(p.font(12.0))
                .style(theme::subtle),
        ]
        .spacing(p.px(8.0))
        .align_y(Center);
        if let Some(el) = extra {
            head = head.push(el);
        }

        container(
            column![
                head,
                editor(content)
                    .height(p.px(140.0))
                    .size(p.font(13.0))
                    .font(iced::Font::MONOSPACE)
                    .style(theme::dark_editor)
                    .on_action(move |action| Message::Editor(kind, action)),
            ]
            .spacing(p.px(8.0)),
        )
        .padding(p.px(16.0))
        .width(Fill)
        .clip(true)
        .style(theme::panel)
        .into()
    }
}
