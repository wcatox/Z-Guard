use iced::widget::{button, column, container, row, text, Space};
use iced::{Center, Element, Fill, Padding};

use crate::icons::{self, Icon};
use crate::theme;

use super::super::state::{Message, Tab};
use super::super::App;
use super::widgets::{profile_label, status_dot, status_label};

impl App {
    pub(in crate::app) fn view_sidebar(&self, width: f32) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();

        let nav = column![
            container(
                text("Управление")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::subtle)
            )
            .padding(Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: p.px(12.0)
            }),
            Space::new().height(p.px(4.0)),
            self.nav_item("Подключение", Icon::Power, Tab::Connection),
            self.nav_item("Z-Guard Easy", Icon::BrandSimple, Tab::Easy),
            self.nav_item("Маршрутизация", Icon::Route, Tab::Routing),
            self.nav_item("Конфигурация", Icon::Terminal, Tab::Config),
            self.nav_item("Настройки", Icon::Settings, Tab::Settings),
            self.nav_item("ИИ-агент", Icon::Spark, Tab::Ai),
        ]
        .spacing(p.px(4.0));

        let footer = column![
            container(
                row![
                    status_dot(&self.status.state, p.px(8.0)),
                    column![
                        text(if self.warp_active {
                            "Z-Guard Easy (WARP)".to_string()
                        } else if p.hide_profile_details {
                            "Профиль скрыт".to_string()
                        } else {
                            profile_label(self.profile.as_ref())
                        })
                        .font(font)
                        .size(p.font(13.0)),
                        text(status_label(&self.status.state))
                            .font(font)
                            .size(p.font(12.0))
                            .style(theme::subtle),
                    ]
                    .spacing(p.px(2.0))
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)]),
            Space::new().height(p.px(4.0)),
            container(Space::new().width(Fill).height(1.0)).style(theme::divider),
            Space::new().height(p.px(4.0)),
            self.sidebar_action("Панель сервера", Icon::Server, Message::OpenPanel),
            self.sidebar_action("Импорт профиля", Icon::Link, Message::ImportOpen),
        ]
        .spacing(p.px(4.0));

        container(
            column![nav, Space::new().height(Fill), footer]
                .width(Fill)
                .height(Fill),
        )
        .width(width)
        .height(Fill)
        .padding([p.px(16.0), p.px(12.0)])
        .into()
    }

    fn nav_item<'a>(&'a self, label: &'a str, icon: Icon, tab: Tab) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let active = self.tab == tab;
        let fg = if active { theme::t1() } else { theme::t2() };

        button(
            row![
                icons::render(icon, p.px(16.0), fg),
                text(label).font(font).size(p.font(13.0)),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(8.0), p.px(12.0)])
        .style(theme::nav_btn(active))
        .on_press(Message::Tab(tab))
        .into()
    }

    fn sidebar_action<'a>(
        &'a self,
        label: &'a str,
        icon: Icon,
        msg: Message,
    ) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        button(
            row![
                icons::render(icon, p.px(16.0), theme::t2()),
                text(label).font(font).size(p.font(13.0)),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(8.0), p.px(12.0)])
        .style(theme::nav_btn(false))
        .on_press(msg)
        .into()
    }
}
