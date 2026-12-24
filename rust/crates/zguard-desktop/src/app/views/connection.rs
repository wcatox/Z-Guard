use iced::widget::{button, column, container, row, scrollable, text, Space};
use iced::{Center, Color, Element, Fill, Shrink};

use crate::backend::EngineState;
use crate::icons;
use crate::theme;

use super::super::state::{Message, Tab};
use super::super::App;
use super::widgets::{kv, status_dot_value, status_label, status_tray_icon};

impl App {
    pub(in crate::app) fn view_connection(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let state = &self.status.state;
        let engine_connected = matches!(state, EngineState::Connected);
        let engine_connecting = matches!(state, EngineState::Connecting);
        let easy_running = self.warp_active && (engine_connected || engine_connecting);
        let connected = !self.warp_active && engine_connected;
        let connecting = !self.warp_active && engine_connecting;
        let profile = self.profile.as_ref();

        let name = profile.map(|pr| pr.name.as_str()).unwrap_or("Нет профиля");
        let endpoint = if !self.warp_active && !self.status.endpoint.is_empty() {
            self.status.endpoint.clone()
        } else {
            profile
                .map(|pr| format!("{}:{}", pr.endpoint, pr.port))
                .unwrap_or_else(|| "Импортируйте zguard://".into())
        };
        let wg_addr = if !self.warp_active && !self.status.tun_ip.is_empty() {
            self.status.tun_ip.clone()
        } else {
            profile
                .map(|pr| pr.wg.address.clone())
                .unwrap_or_else(|| "—".into())
        };
        let transport_short = if connected && self.status.endpoint.contains("(ICMP)") {
            "ICMP + wgobfs"
        } else if connected && !self.status.endpoint.is_empty() {
            "UDP + wgobfs"
        } else {
            profile
                .map(|pr| match pr.transport_kind() {
                    zguard_proto::Transport::IcmpCgnat => "ICMP + wgobfs",
                    zguard_proto::Transport::UdpWgobfs => "UDP + wgobfs",
                })
                .unwrap_or("—")
        };

        let split = self.config.routing_mode != "full";
        let mode_toggle = container(
            row![
                button(
                    text("Раздельная маршрутизация")
                        .font(font)
                        .size(p.font(13.0))
                )
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::seg_btn_anim(1.0 - self.routing_seg_anim))
                .on_press(Message::ModeChanged("Раздельная")),
                button(text("Весь трафик").font(font).size(p.font(13.0)))
                    .padding([p.px(8.0), p.px(12.0)])
                    .style(theme::seg_btn_anim(self.routing_seg_anim))
                    .on_press(Message::ModeChanged("Полная")),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(4.0))
        .style(theme::segmented_wrap);

        let top_bar = row![
            text("Подключение").font(font).size(p.font(22.0)),
            Space::new().width(Fill),
            mode_toggle,
        ]
        .align_y(Center)
        .spacing(p.px(12.0));

        let hero_left = column![
            row![
                icons::render(
                    if easy_running {
                        icons::Icon::BrandSimple
                    } else {
                        status_tray_icon(state)
                    },
                    p.px(22.0),
                    Color::WHITE
                ),
                text(if easy_running {
                    "Активен режим Z-Guard Easy (WARP)"
                } else {
                    status_label(state)
                })
                .font(font)
                .size(p.font(22.0)),
            ]
            .spacing(p.px(12.0))
            .align_y(Center),
            text(if easy_running {
                "При подключении обычного профиля VPS режим Easy отключится автоматически"
                    .to_string()
            } else if p.hide_profile_details {
                "Данные профиля скрыты в настройках".to_string()
            } else {
                format!("{name}  ·  {endpoint}  ·  {wg_addr}")
            })
            .font(iced::Font::MONOSPACE)
            .size(p.font(12.0))
            .style(theme::muted)
            .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .width(Fill)
        .spacing(p.px(8.0));

        let action_btn = button(
            text(if connected {
                "Отключить"
            } else if connecting {
                "Подключение…"
            } else if easy_running {
                "Подключить VPS"
            } else {
                "Подключить"
            })
            .font(font)
            .size(p.font(13.0)),
        )
        .padding([p.px(12.0), p.px(20.0)])
        .style(if connected {
            theme::danger_btn
        } else {
            theme::primary_btn
        })
        .on_press(if connected || connecting {
            Message::Disconnect
        } else {
            Message::Connect
        });

        let mut hero_right = row![
            kv(
                "Задержка",
                if easy_running {
                    "—".into()
                } else {
                    self.status
                        .ping_ms
                        .map(|v| format!("{v} мс"))
                        .unwrap_or_else(|| "—".into())
                },
                p,
            ),
            kv(
                "Маршруты",
                if easy_running {
                    "—".into()
                } else {
                    self.status.routes.to_string()
                },
                p,
            ),
            container(Space::new().width(1.0).height(p.px(32.0))).style(theme::divider),
            action_btn,
        ]
        .width(Shrink)
        .spacing(p.px(20.0))
        .align_y(Center);

        if easy_running {
            hero_right = hero_right.push(
                button(text("Отключить Easy").font(font).size(p.font(13.0)))
                    .padding([p.px(12.0), p.px(16.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::Disconnect),
            );
        }

        let hero = container(
            row![hero_left, hero_right]
                .spacing(p.px(20.0))
                .align_y(Center),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let smart_label = if self.smart_dns.trim().is_empty() {
            "Smart DNS: выкл".to_string()
        } else {
            format!("Smart: {}", self.smart_dns.trim())
        };

        let lane_b_left = column![
            row![
                status_dot_value(!easy_running && self.status.stream_b, p.px(8.0)),
                text("Туннель WireGuard").font(font).size(p.font(14.0)),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
            text("Домены с геоограничениями, выбранные процессы и пользовательские подсети")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
            row![text(format!(
                "{transport_short}  ·  DNS 127.0.0.1  ·  {smart_label}"
            ))
            .font(iced::Font::MONOSPACE)
            .size(p.font(12.0))
            .style(theme::subtle),]
            .spacing(p.px(4.0))
            .align_y(Center),
        ]
        .width(Fill)
        .spacing(p.px(4.0));

        let yt_text = if split {
            "YouTube: через туннель"
        } else {
            "YouTube: проверить"
        };
        let lane_b = container(
            row![
                lane_b_left,
                button(text(yt_text).font(font).size(p.font(13.0)))
                    .padding([p.px(8.0), p.px(12.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::CheckYoutube),
            ]
            .spacing(p.px(16.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(16.0), p.px(20.0)])
        .clip(true);

        let lane_a_left = column![
            row![
                status_dot_value(!easy_running && self.status.stream_a, p.px(8.0)),
                text("Прямой канал с DPI-обходом")
                    .font(font)
                    .size(p.font(14.0)),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
            text("Игры, российские сервисы и прямой обход DPI без туннелирования")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
            row![text(format!(
                "zapret2  ·  Автосписок: {}",
                self.status.auto_count
            ))
            .font(iced::Font::MONOSPACE)
            .size(p.font(12.0))
            .style(theme::subtle),]
            .spacing(p.px(4.0))
            .align_y(Center),
        ]
        .width(Fill)
        .spacing(p.px(4.0));

        let lane_a = container(
            row![
                lane_a_left,
                button(text("Правила").font(font).size(p.font(13.0)))
                    .padding([p.px(8.0), p.px(12.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::Tab(Tab::Routing)),
            ]
            .spacing(p.px(16.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(16.0), p.px(20.0)])
        .clip(true);

        let lanes_card = container(
            column![
                lane_b,
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                lane_a,
            ]
            .spacing(0),
        )
        .width(Fill)
        .clip(true)
        .style(theme::panel);

        let mut content = column![
            top_bar,
            hero,
            text("Активные каналы трафика")
                .font(font)
                .size(p.font(13.0))
                .style(theme::muted),
            lanes_card,
        ]
        .spacing(p.px(16.0));

        if let EngineState::Error(error) = state {
            content = content.push(
                container(
                    text(error.clone())
                        .font(font)
                        .size(p.font(12.0))
                        .wrapping(text::Wrapping::WordOrGlyph),
                )
                .width(Fill)
                .padding(p.px(12.0))
                .style(theme::error_box),
            );
        }

        scrollable(content)
            .id("connection_tab_scroll")
            .height(Fill)
            .into()
    }
}
