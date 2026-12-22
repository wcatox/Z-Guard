use iced::widget::{button, container, mouse_area, row, Space};
use iced::{Center, Element, Fill, Padding};

use crate::icons::{self, Icon};
use crate::prefs::UiPrefs;
use crate::theme;

use super::super::state::Message;
use super::super::App;

impl App {
    pub(in crate::app) fn view_titlebar(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let can_back = self.tab_history_idx > 0;
        let can_forward = self.tab_history_idx + 1 < self.tab_history.len();

        let nav_back = titlebar_icon_button(Icon::ArrowLeft, can_back, Message::NavBack, p);
        let nav_forward =
            titlebar_icon_button(Icon::ArrowRight, can_forward, Message::NavForward, p);

        let sidebar_btn = button(
            container(icons::render(
                Icon::Sidebar,
                p.px(16.0),
                if p.sidebar_open {
                    theme::t1()
                } else {
                    theme::t2()
                },
            ))
            .width(Fill)
            .height(Fill)
            .align_x(Center)
            .align_y(Center),
        )
        .width(p.px(28.0))
        .height(p.px(40.0))
        .padding(0)
        .style(theme::chrome_btn(false))
        .on_press(Message::ToggleSidebar);

        let app_btn = button(
            container(
                row![
                    icons::render(Icon::BrandSimple, p.px(18.0), theme::t1()),
                    icons::render(Icon::ChevronDown, p.px(14.0), theme::t2()),
                ]
                .spacing(p.px(2.0))
                .align_y(Center),
            )
            .width(Fill)
            .height(Fill)
            .align_x(Center)
            .align_y(Center),
        )
        .width(p.px(38.0))
        .height(p.px(40.0))
        .padding(0)
        .style(theme::chrome_btn(false))
        .on_press(Message::ToggleAppMenu);

        let drag_zone = mouse_area(
            row![Space::new().width(Fill)]
                .width(Fill)
                .height(Fill)
                .align_y(Center),
        )
        .on_press(Message::DragWindow);

        let max_icon = if self.is_maximized {
            Icon::WinRestore
        } else {
            Icon::WinMax
        };

        let win_controls = row![
            button(
                container(icons::render(Icon::WinMin, p.px(12.0), theme::t2()))
                    .width(Fill)
                    .height(Fill)
                    .align_x(Center)
                    .align_y(Center)
            )
            .width(p.px(44.0))
            .height(p.px(40.0))
            .padding(0)
            .style(theme::chrome_btn(false))
            .on_press(Message::MinimizeWindow),
            button(
                container(icons::render(max_icon, p.px(12.0), theme::t2()))
                    .width(Fill)
                    .height(Fill)
                    .align_x(Center)
                    .align_y(Center)
            )
            .width(p.px(44.0))
            .height(p.px(40.0))
            .padding(0)
            .style(theme::chrome_btn(false))
            .on_press(Message::ToggleMaximize),
            button(
                container(icons::render(Icon::WinClose, p.px(12.0), theme::t2()))
                    .width(Fill)
                    .height(Fill)
                    .align_x(Center)
                    .align_y(Center)
            )
            .width(p.px(44.0))
            .height(p.px(40.0))
            .padding(0)
            .style(theme::chrome_btn(true))
            .on_press(Message::CloseWindow),
        ]
        .spacing(0)
        .align_y(Center);

        container(
            row![
                app_btn,
                sidebar_btn,
                nav_back,
                nav_forward,
                drag_zone,
                win_controls
            ]
            .spacing(p.px(2.0))
            .padding(Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: p.px(6.0),
            })
            .height(Fill)
            .align_y(Center),
        )
        .width(Fill)
        .height(p.px(40.0))
        .style(theme::titlebar)
        .into()
    }
}

fn titlebar_icon_button<'a>(
    icon: Icon,
    enabled: bool,
    msg: Message,
    p: &UiPrefs,
) -> Element<'a, Message> {
    let color = if enabled { theme::t2() } else { theme::t3() };
    let btn = button(
        container(icons::render(icon, p.px(16.0), color))
            .width(Fill)
            .height(Fill)
            .align_x(Center)
            .align_y(Center),
    )
    .width(p.px(28.0))
    .height(p.px(40.0))
    .padding(0)
    .style(theme::chrome_btn(false));
    if enabled { btn.on_press(msg) } else { btn }.into()
}
