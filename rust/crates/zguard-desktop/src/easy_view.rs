//! Z-Guard Easy view — one-click Cloudflare WARP client without a custom VPS.

use iced::widget::{button, checkbox, column, container, row, scrollable, text, text_input, Space};
use iced::{Center, Element, Fill, Shrink, Theme};
use zguard_core::warp::{WarpProfile, WarpScanResult, WarpTraceInfo};

use crate::app::Message;
use crate::backend::{EngineState, Status};
use crate::icons::{self, Icon};
use crate::prefs::UiPrefs;
use crate::theme;

const ENDPOINT_PRESETS: [(&str, &str); 5] = [
    ("Авто", ""),
    ("162.159.192.1:2408", "162.159.192.1:2408"),
    ("162.159.193.1:500", "162.159.193.1:500"),
    ("188.114.96.1:2408", "188.114.96.1:2408"),
    ("engage:2408", "engage.cloudflareclient.com:2408"),
];

const SMART_DNS_PRESETS: [(&str, &str); 2] = [
    ("dns.comss.one", "dns.comss.one"),
    ("xbox-dns.ru", "xbox-dns.ru"),
];

const MTU_PRESETS: [u16; 3] = [1280, 1360, 1420];

pub struct EasyViewData<'a> {
    pub prefs: &'a UiPrefs,
    pub status: &'a Status,
    pub warp_active: bool,
    pub warp_profile: Option<&'a WarpProfile>,
    pub warp_busy: bool,
    pub warp_error: Option<&'a str>,
    pub advanced_open: bool,
    pub endpoint_override: &'a str,
    pub routing_mode: &'a str,
    pub dns_input: &'a str,
    pub smart_dns_enabled: bool,
    pub smart_dns_input: &'a str,
    pub mtu: u16,
    pub use_reserved: bool,
    pub routing_seg_anim: f32,
    pub scanning: bool,
    pub scan_results: &'a [WarpScanResult],
    pub trace_info: Option<&'a WarpTraceInfo>,
    pub trace_loading: bool,
    pub speed_mbps: Option<(f64, u64)>,
    pub speed_loading: bool,
}

pub fn view_easy<'a>(data: EasyViewData<'a>) -> Element<'a, Message> {
    let p = data.prefs;
    let font = p.ui_font();

    let engine_connected = matches!(data.status.state, EngineState::Connected);
    let engine_connecting = matches!(data.status.state, EngineState::Connecting);
    let engine_err = matches!(data.status.state, EngineState::Error(_));

    let warp_connected = data.warp_active && engine_connected;
    let warp_connecting = data.warp_busy || (data.warp_active && engine_connecting);
    let other_vps_connected = !data.warp_active && engine_connected;

    let status_label = if warp_connected {
        "Подключено (WARP)"
    } else if data.warp_busy && data.warp_profile.is_none() {
        "Регистрация WARP…"
    } else if warp_connecting {
        "Подключение…"
    } else if other_vps_connected {
        "Активен обычный профиль VPS"
    } else if data.warp_active && engine_err {
        "Ошибка подключения"
    } else {
        "Готово к подключению"
    };

    let led_color = if warp_connected {
        theme::brand()
    } else if warp_connecting {
        theme::warn()
    } else if data.warp_active && engine_err {
        theme::err()
    } else {
        theme::t3()
    };

    let mode_toggle = container(
        row![
            button(text("Весь трафик").font(font).size(p.font(13.0)))
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::seg_btn_anim(data.routing_seg_anim))
                .on_press(Message::WarpRoutingMode("full")),
            button(text("Раздельная").font(font).size(p.font(13.0)))
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::seg_btn_anim(1.0 - data.routing_seg_anim))
                .on_press(Message::WarpRoutingMode("electrovelik")),
        ]
        .spacing(p.px(4.0)),
    )
    .padding(p.px(4.0))
    .style(theme::segmented_wrap);

    let header = row![
        column![
            text("Z-Guard Easy").font(font).size(p.font(22.0)),
            text("Cloudflare WARP в один клик — без собственного VPS")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted),
        ]
        .spacing(p.px(4.0)),
        Space::new().width(Fill),
        mode_toggle,
    ]
    .align_y(Center)
    .spacing(p.px(12.0));

    let subtitle = if p.hide_profile_details {
        "Данные профиля скрыты в настройках".to_string()
    } else {
        let ep = if warp_connected && !data.status.endpoint.is_empty() {
            data.status.endpoint.clone()
        } else if !data.endpoint_override.trim().is_empty() {
            data.endpoint_override.trim().to_string()
        } else {
            "Автоподбор IP Cloudflare".to_string()
        };
        let mode_label = if data.routing_mode == "full" {
            "Весь трафик"
        } else {
            "Раздельная"
        };
        let ip = data
            .warp_profile
            .map(|pr| pr.address_v4.as_str())
            .unwrap_or("создаётся при первом включении");
        let mut s = format!("{ep}  ·  {ip}  ·  {mode_label}");
        if warp_connected {
            if let Some(ti) = data.trace_info {
                s.push_str(&format!(
                    "  Выход: {} ({} · {} · warp={})",
                    ti.ip, ti.loc, ti.colo, ti.warp_status
                ));
            }
        }
        s
    };

    let mut hero_left = column![
        row![
            container(Space::new().width(p.px(10.0)).height(p.px(10.0)))
                .width(p.px(10.0))
                .height(p.px(10.0))
                .style(move |_| container::Style {
                    background: Some(led_color.into()),
                    border: iced::Border::default().rounded(p.px(5.0)),
                    ..container::Style::default()
                }),
            text(status_label).font(font).size(p.font(22.0)),
        ]
        .spacing(p.px(12.0))
        .align_y(Center),
        text(subtitle)
            .font(iced::Font::MONOSPACE)
            .size(p.font(12.0))
            .style(theme::muted)
            .wrapping(text::Wrapping::WordOrGlyph),
    ]
    .width(Fill)
    .spacing(p.px(8.0));

    if other_vps_connected {
        hero_left = hero_left.push(
            text("Включение Easy автоматически отключит VPS")
                .font(font)
                .size(p.font(12.0))
                .style(theme::subtle),
        );
    }

    if let Some(err) = data.warp_error {
        hero_left = hero_left.push(
            text(err)
                .font(font)
                .size(p.font(12.0))
                .style(|_: &Theme| text::Style {
                    color: Some(theme::err()),
                })
                .wrapping(text::Wrapping::WordOrGlyph),
        );
    }

    let ping_text = if warp_connected {
        data.status
            .ping_ms
            .map(|v| format!("{v} мс"))
            .unwrap_or_else(|| "—".into())
    } else {
        "—".into()
    };

    let (btn_label, btn_is_danger) = if data.warp_busy {
        ("Ожидайте…", false)
    } else if warp_connected || (data.warp_active && engine_connecting) {
        ("Выключить", true)
    } else {
        ("Включить Easy", false)
    };

    let mut action_btn = button(text(btn_label).font(font).size(p.font(14.0)))
        .padding([p.px(12.0), p.px(24.0)])
        .style(if btn_is_danger {
            theme::danger_btn
        } else {
            theme::primary_btn
        });
    if !data.warp_busy {
        action_btn = action_btn.on_press(Message::WarpToggle);
    }

    let disconnect_btn = button(text("Отключить VPS").font(font).size(p.font(13.0)))
        .padding([p.px(8.0), p.px(16.0)])
        .style(theme::secondary_btn)
        .on_press(Message::Disconnect);

    let mut hero_right = row![kv("Задержка", ping_text, p)];
    if let Some((mbps, _ttfb)) = data.speed_mbps {
        hero_right = hero_right.push(kv("Скорость", format!("{mbps:.1} Мбит/с"), p));
    }
    hero_right = hero_right
        .push(container(Space::new().width(1.0).height(p.px(32.0))).style(theme::divider))
        .push(action_btn);
    if other_vps_connected {
        hero_right = hero_right.push(disconnect_btn);
    }
    let hero_right = hero_right.width(Shrink).spacing(p.px(20.0)).align_y(Center);

    let hero = container(
        row![hero_left, hero_right]
            .spacing(p.px(20.0))
            .align_y(Center),
    )
    .width(Fill)
    .padding(p.px(24.0))
    .clip(true)
    .style(theme::panel);

    // Compact Action Toolbar Card — clean single row.
    let scan_btn_label = if data.scanning {
        "Проверка…"
    } else {
        "Проверка WARP"
    };
    let mut scan_btn = button(text(scan_btn_label).font(font).size(p.font(13.0)))
        .padding([p.px(8.0), p.px(14.0)])
        .style(theme::primary_btn);
    if !(data.scanning || data.warp_busy) {
        scan_btn = scan_btn.on_press(Message::WarpScanStart);
    }

    let trace_btn_label = if data.trace_loading {
        "Проверка…"
    } else {
        "Проверить выход"
    };
    let trace_enabled = warp_connected && !data.trace_loading;
    let mut trace_btn = button(text(trace_btn_label).font(font).size(p.font(13.0)))
        .padding([p.px(8.0), p.px(14.0)])
        .style(theme::primary_btn);
    if trace_enabled {
        trace_btn = trace_btn.on_press(Message::WarpProbeTrace);
    }

    let speed_btn_label = if data.speed_loading {
        "Тест…"
    } else {
        "Тест скорости"
    };
    let speed_enabled = warp_connected && !data.speed_loading;
    let mut speed_btn = button(text(speed_btn_label).font(font).size(p.font(13.0)))
        .padding([p.px(8.0), p.px(14.0)])
        .style(theme::primary_btn);
    if speed_enabled {
        speed_btn = speed_btn.on_press(Message::WarpProbeSpeed);
    }

    let summary: Option<String> = if let Some(ti) = data.trace_info {
        Some(format!("{} · {}", ti.colo, ti.loc))
    } else if let Some((mbps, ttfb)) = data.speed_mbps {
        Some(format!("{mbps:.1} Мбит/с · TTFB {ttfb} мс"))
    } else if !data.scan_results.is_empty() {
        Some(format!("{} эндпоинта", data.scan_results.len()))
    } else {
        None
    };

    let mut toolbar_row = row![scan_btn, trace_btn, speed_btn, Space::new().width(Fill)];
    if let Some(s) = summary {
        toolbar_row = toolbar_row.push(text(s).font(font).size(p.font(12.0)).style(theme::muted));
    }
    let toolbar = container(toolbar_row.spacing(p.px(10.0)).align_y(Center))
        .width(Fill)
        .padding([p.px(12.0), p.px(16.0)])
        .style(theme::panel);

    // Ranked Endpoint Scan Results.
    let mut content = column![header, hero, toolbar].spacing(p.px(16.0));

    if !data.scan_results.is_empty() {
        let mut chip_row = row![].spacing(p.px(8.0));
        let override_ep = data.endpoint_override.trim();
        for (idx, r) in data.scan_results.iter().enumerate() {
            let ep = &r.endpoint;
            let active = override_ep == ep.as_str() || (override_ep.is_empty() && idx == 0);
            chip_row = chip_row.push(
                button(
                    text(format!("{ep} · {} мс", r.rtt_ms))
                        .font(font)
                        .size(p.font(12.0)),
                )
                .padding([p.px(6.0), p.px(10.0)])
                .style(theme::seg_btn(active))
                .on_press(Message::WarpEndpointPreset(ep.clone())),
            );
        }
        let chip_row = chip_row.wrap();
        let scan_panel = container(
            column![
                text("Лучшие эндпоинты (нажмите для выбора)")
                    .font(font)
                    .size(p.font(13.0))
                    .style(theme::muted),
                chip_row,
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .padding(p.px(16.0))
        .style(theme::panel);
        content = content.push(scan_panel);
    }

    // Collapsible Accordion Card — "Дополнительные настройки".
    let chevron_rot = if data.advanced_open {
        std::f32::consts::PI
    } else {
        0.0
    };
    let advanced_toggle = button(
        row![
            text("Дополнительные настройки")
                .font(font)
                .size(p.font(13.0)),
            Space::new().width(Fill),
            icons::render_with(Icon::ChevronDown, p.px(16.0), theme::t2(), 1.0, chevron_rot),
        ]
        .align_y(Center),
    )
    .width(Fill)
    .padding([p.px(12.0), p.px(16.0)])
    .style(theme::quiet_btn)
    .on_press(Message::WarpToggleAdvanced);

    let mut preset_row = row![].spacing(p.px(8.0));
    for (label, value) in ENDPOINT_PRESETS {
        let active = data.endpoint_override.trim() == value;
        preset_row = preset_row.push(
            button(text(label).font(font).size(p.font(12.0)))
                .padding([p.px(6.0), p.px(10.0)])
                .style(theme::seg_btn(active))
                .on_press(Message::WarpEndpointPreset(value.to_string())),
        );
    }
    let preset_row = preset_row.wrap();

    let endpoint_block = column![
        text("Endpoint (IP:порт)")
            .font(font)
            .size(p.font(13.0))
            .style(theme::muted),
        text_input("Авто (рекомендуется)", data.endpoint_override)
            .font(iced::Font::MONOSPACE)
            .size(p.font(13.0))
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::dark_input)
            .on_input(Message::WarpEndpointChanged),
        preset_row,
    ]
    .spacing(p.px(8.0));

    let mut smart_chip_row = row![].spacing(p.px(8.0));
    for (label, value) in SMART_DNS_PRESETS {
        let active = data.smart_dns_input.trim() == value;
        smart_chip_row = smart_chip_row.push(
            button(text(label).font(font).size(p.font(12.0)))
                .padding([p.px(6.0), p.px(10.0)])
                .style(theme::seg_btn(active))
                .on_press(Message::WarpSmartDnsPreset(value.to_string())),
        );
    }
    let smart_chip_row = smart_chip_row.wrap();

    let smart_dns_block = column![
        row![
            checkbox(data.smart_dns_enabled)
                .label("Включить Smart DNS в WARP")
                .size(p.px(16.0))
                .text_size(p.font(13.0))
                .font(font)
                .style(theme::brand_checkbox)
                .on_toggle(Message::WarpSmartDnsToggle),
            Space::new().width(Fill),
        ]
        .align_y(Center),
        text_input("dns.comss.one", data.smart_dns_input)
            .font(iced::Font::MONOSPACE)
            .size(p.font(13.0))
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::dark_input)
            .on_input(Message::WarpSmartDnsChanged),
        smart_chip_row,
    ]
    .spacing(p.px(8.0));

    let mut mtu_row = row![].spacing(p.px(8.0));
    for mtu in MTU_PRESETS {
        let active = data.mtu == mtu;
        mtu_row = mtu_row.push(
            button(text(mtu.to_string()).font(font).size(p.font(12.0)))
                .padding([p.px(6.0), p.px(12.0)])
                .style(theme::seg_btn(active))
                .on_press(Message::WarpMtuPicked(mtu)),
        );
    }
    let mtu_row = mtu_row.wrap();

    let vpn_dns_mtu_row = row![
        column![
            text("VPN DNS")
                .font(font)
                .size(p.font(13.0))
                .style(theme::muted),
            text_input("1.1.1.1", data.dns_input)
                .font(iced::Font::MONOSPACE)
                .size(p.font(13.0))
                .padding([p.px(8.0), p.px(12.0)])
                .width(p.px(160.0))
                .style(theme::dark_input)
                .on_input(Message::WarpDnsChanged),
        ]
        .spacing(p.px(8.0)),
        Space::new().width(p.px(16.0)),
        column![
            text("MTU")
                .font(font)
                .size(p.font(13.0))
                .style(theme::muted),
            mtu_row,
        ]
        .spacing(p.px(8.0)),
        Space::new().width(p.px(16.0)),
        checkbox(data.use_reserved)
            .label("Передавать reserved (client_id)")
            .size(p.px(16.0))
            .text_size(p.font(13.0))
            .font(font)
            .style(theme::brand_checkbox)
            .on_toggle(Message::WarpUseReserved),
    ]
    .align_y(Center)
    .spacing(p.px(16.0));

    let mut adv_col = column![endpoint_block, smart_dns_block, vpn_dns_mtu_row].spacing(p.px(16.0));

    if let Some(pr) = data.warp_profile {
        if !p.hide_profile_details {
            let short_id: String = pr.device_id.chars().take(8).collect();
            let id_display = if pr.device_id.chars().count() > 8 {
                format!("{short_id}…")
            } else if short_id.is_empty() {
                "—".to_string()
            } else {
                short_id
            };
            adv_col = adv_col.push(
                text(format!(
                    "Device ID: {id_display}  ·  Reserved: [{}, {}, {}]  ·  Адрес: {}",
                    pr.reserved[0], pr.reserved[1], pr.reserved[2], pr.address_v4
                ))
                .font(iced::Font::MONOSPACE)
                .size(p.font(12.0))
                .style(theme::subtle),
            );
        }
    }

    let mut regen_btn = button(text("Пересоздать WARP").font(font).size(p.font(13.0)))
        .padding([p.px(8.0), p.px(16.0)])
        .style(theme::quiet_btn);
    if !data.warp_busy {
        regen_btn = regen_btn.on_press(Message::WarpRegenerate);
    }

    let mut delete_btn = button(text("Удалить профиль").font(font).size(p.font(13.0)))
        .padding([p.px(8.0), p.px(16.0)])
        .style(theme::danger_btn);
    if data.warp_profile.is_some() && !data.warp_busy {
        delete_btn = delete_btn.on_press(Message::WarpDeleteProfile);
    }

    let action_row = row![
        button(text("Сохранить").font(font).size(p.font(13.0)))
            .padding([p.px(8.0), p.px(16.0)])
            .style(theme::primary_btn)
            .on_press(Message::WarpSaveSettings),
        regen_btn,
        Space::new().width(Fill),
        delete_btn,
    ]
    .spacing(p.px(12.0))
    .align_y(Center);

    adv_col = adv_col.push(divider()).push(action_row);

    let advanced_panel = container(adv_col)
        .width(Fill)
        .padding(p.px(20.0))
        .style(theme::panel);

    content = content.push(advanced_toggle);
    if data.advanced_open {
        content = content.push(advanced_panel);
    }

    scrollable(content).width(Fill).height(Fill).into()
}

fn divider() -> Element<'static, Message> {
    container(Space::new().width(Fill).height(1.0))
        .style(theme::divider)
        .into()
}

fn kv<'a>(label: &'a str, value: String, p: &UiPrefs) -> Element<'a, Message> {
    let font = p.ui_font();
    column![
        text(label)
            .font(font)
            .size(p.font(12.0))
            .style(theme::subtle),
        text(value).font(iced::Font::MONOSPACE).size(p.font(14.0)),
    ]
    .spacing(p.px(4.0))
    .into()
}
