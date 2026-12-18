//! Vector UI icons and high-DPI rasterized window/tray icons.
//! UI icons (viewBox 0 0 24 24) use stroke-width="1.75";
//! window control icons (viewBox 0 0 16 16) use stroke-width="1.5".

use iced::widget::svg;
use iced::{Color, Element, Radians};

use crate::backend::EngineState;
use crate::brand_svg::{
    LOGO_SIMPLE_SVG, LOGO_ZGUARD_SVG, TRAY_OFF_SVG, TRAY_ON_SVG, TRAY_WAIT_SVG,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Brand,
    BrandSimple,
    TrayOn,
    TrayOff,
    TrayWait,
    Alert,
    Power,
    Spark,
    Route,
    Terminal,
    Settings,
    Server,
    Link,
    Sidebar,
    Refresh,
    Copy,
    Paste,
    Trash,
    Check,
    ChevronDown,
    ChevronLeft,
    ArrowLeft,
    ArrowRight,
    WinMin,
    WinMax,
    WinRestore,
    WinClose,
}

pub fn render<'a, M: 'a>(kind: Icon, size: f32, color: Color) -> Element<'a, M> {
    render_with(kind, size, color, 1.0, 0.0)
}

pub fn render_with<'a, M: 'a>(
    kind: Icon,
    size: f32,
    color: Color,
    opacity: f32,
    rotation: f32,
) -> Element<'a, M> {
    let bytes: &'static [u8] = match kind {
        Icon::Brand => LOGO_ZGUARD_SVG.as_bytes(),
        Icon::BrandSimple => LOGO_SIMPLE_SVG.as_bytes(),
        Icon::TrayOn => TRAY_ON_SVG.as_bytes(),
        Icon::TrayOff => TRAY_OFF_SVG.as_bytes(),
        Icon::TrayWait => TRAY_WAIT_SVG.as_bytes(),
        Icon::Alert => ALERT_SVG.as_bytes(),
        Icon::Power => POWER_SVG.as_bytes(),
        Icon::Spark => SPARK_SVG.as_bytes(),
        Icon::Route => ROUTE_SVG.as_bytes(),
        Icon::Terminal => TERMINAL_SVG.as_bytes(),
        Icon::Settings => SETTINGS_SVG.as_bytes(),
        Icon::Server => SERVER_SVG.as_bytes(),
        Icon::Link => LINK_SVG.as_bytes(),
        Icon::Sidebar => SIDEBAR_SVG.as_bytes(),
        Icon::Refresh => REFRESH_SVG.as_bytes(),
        Icon::Copy => COPY_SVG.as_bytes(),
        Icon::Paste => PASTE_SVG.as_bytes(),
        Icon::Trash => TRASH_SVG.as_bytes(),
        Icon::Check => CHECK_SVG.as_bytes(),
        Icon::ChevronDown => CHEVRON_DOWN_SVG.as_bytes(),
        Icon::ChevronLeft => CHEVRON_LEFT_SVG.as_bytes(),
        Icon::ArrowLeft => ARROW_LEFT_SVG.as_bytes(),
        Icon::ArrowRight => ARROW_RIGHT_SVG.as_bytes(),
        Icon::WinMin => WIN_MIN_SVG.as_bytes(),
        Icon::WinMax => WIN_MAX_SVG.as_bytes(),
        Icon::WinRestore => WIN_RESTORE_SVG.as_bytes(),
        Icon::WinClose => WIN_CLOSE_SVG.as_bytes(),
    };

    let tint = if matches!(
        kind,
        Icon::Brand | Icon::TrayOn | Icon::TrayOff | Icon::TrayWait
    ) {
        None
    } else {
        Some(color)
    };

    svg(svg::Handle::from_memory(bytes))
        .width(size)
        .height(size)
        .opacity(opacity)
        .rotation(Radians(rotation))
        .style(move |_, _| svg::Style { color: tint })
        .into()
}

pub fn window_icon() -> Option<iced::window::Icon> {
    let (rgba, w, h) = render_svg_rgba(LOGO_ZGUARD_SVG, 128)?;
    iced::window::icon::from_rgba(rgba, w, h).ok()
}

pub fn tray_icon_for(state: &EngineState) -> tray_icon::Icon {
    let svg = match state {
        EngineState::Connected => TRAY_ON_SVG,
        EngineState::Connecting => TRAY_WAIT_SVG,
        EngineState::Disconnected | EngineState::Error(_) => TRAY_OFF_SVG,
    };
    if let Some(icon) = render_svg_rgba(svg, 32)
        .and_then(|(rgba, w, h)| tray_icon::Icon::from_rgba(rgba, w, h).ok())
    {
        return icon;
    }
    fallback_tray_icon()
}

fn render_svg_rgba(svg_str: &str, size: u32) -> Option<(Vec<u8>, u32, u32)> {
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(svg_str.as_bytes(), &opt).ok()?;
    let mut pixmap = resvg::tiny_skia::Pixmap::new(size, size)?;
    let sx = size as f32 / tree.size().width();
    let sy = size as f32 / tree.size().height();
    let transform = resvg::tiny_skia::Transform::from_scale(sx, sy);
    resvg::render(&tree, transform, &mut pixmap.as_mut());

    let data = pixmap.data();
    let mut rgba = Vec::with_capacity(data.len());
    for px in data.as_chunks::<4>().0 {
        let a = px[3];
        if a == 0 {
            rgba.extend_from_slice(&[0, 0, 0, 0]);
        } else if a == 255 {
            rgba.extend_from_slice(px);
        } else {
            let af = f32::from(a) / 255.0;
            let un = |c: u8| ((f32::from(c) / af).round().clamp(0.0, 255.0)) as u8;
            rgba.extend_from_slice(&[un(px[0]), un(px[1]), un(px[2]), a]);
        }
    }
    Some((rgba, size, size))
}

fn fallback_tray_icon() -> tray_icon::Icon {
    let rgba = [16, 224, 122, 255].repeat(32 * 32);
    tray_icon::Icon::from_rgba(rgba, 32, 32).expect("fallback tray icon")
}

// UI icons: viewBox="0 0 24 24", stroke-width="1.75"

const ALERT_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>"##;

const POWER_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v8"/><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/></svg>"##;

const SPARK_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4l1.8 6.2L19 12l-6.2 1.8L11 20l-1.8-6.2L3 12l6.2-1.8L11 4Z"/><path d="M19 2l.8 2.2L22 5l-2.2.8L19 8l-.8-2.2L16 5l2.2-.8L19 2Z"/></svg>"##;

const ROUTE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="19" r="3"/><path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"/><circle cx="18" cy="5" r="3"/></svg>"##;

const TERMINAL_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>"##;

const SETTINGS_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3.2"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>"##;

const SERVER_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><line x1="7" y1="6.5" x2="7.01" y2="6.5"/><line x1="7" y1="17.5" x2="7.01" y2="17.5"/></svg>"##;

const LINK_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>"##;

const SIDEBAR_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2.5"/><line x1="9" y1="4" x2="9" y2="20"/></svg>"##;

const REFRESH_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>"##;

const COPY_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>"##;

const PASTE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/></svg>"##;

const CHEVRON_DOWN_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>"##;

const CHEVRON_LEFT_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 6 9 12 15 18"/></svg>"##;

const ARROW_LEFT_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>"##;

const ARROW_RIGHT_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>"##;

const TRASH_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>"##;

const CHECK_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>"##;

// Window control icons: viewBox="0 0 16 16", stroke-width="1.5"

const WIN_MIN_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><line x1="3" y1="8.5" x2="13" y2="8.5"/></svg>"##;

const WIN_MAX_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"><rect x="3.2" y="3.2" width="9.6" height="9.6" rx="1.4"/></svg>"##;

const WIN_RESTORE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"><rect x="2.8" y="4.8" width="8.4" height="8.4" rx="1.2"/><path d="M5.2 4.8V3.2a1 1 0 0 1 1-1h6.6a1 1 0 0 1 1 1v6.6a1 1 0 0 1-1 1h-1.6"/></svg>"##;

const WIN_CLOSE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><line x1="3.5" y1="3.5" x2="12.5" y2="12.5"/><line x1="12.5" y1="3.5" x2="3.5" y2="12.5"/></svg>"##;
