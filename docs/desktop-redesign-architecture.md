# Архитектура редизайна `Z-Guard.exe` (`zguard-desktop`, `iced 0.14`)

> **Статус:** утверждённая архитектурная спецификация (реализация в `.rs` вынесена в следующий шаг).
> **Активированные скиллы:** `caveman`, `caveman-explore`, `caveman-compress`, `cavecrew`, `caveman-help`, `unslop`, `rust-router`, `coding-guidelines`, `m15-anti-pattern`.
> **Исходные требования:** [`AGENTS.md`](https://github.com/wcatox/Z-Guard/blob/main/AGENTS.md), план `implementation_plan.md`.

---

## 1. Границы изменений и инварианты

| Зона | Файлы | Статус |
| :--- | :--- | :--- |
| **Изменяемый UI-слой** | `rust/crates/zguard-desktop/src/theme.rs`, `icons.rs`, `app.rs` | **Единственные цели правок** |
| **Замороженные модули UI** | `rust/crates/zguard-desktop/src/brand_svg.rs`, `backend.rs`, `prefs.rs`, `main.rs` | **Не трогать** |
| **Движок и крейты** | `zguard-core`, `zguard-dpi`, `zguard-windows`, `zguard-proto` | **Не трогать** |
| **Git** | `git push` | **Запрещён без явной команды** |

### Rust / `iced 0.14` инженерные инварианты (`rust-router` + `coding-guidelines` + `m15-anti-pattern`)
- **Layer 3 (Domain):** Windows GUI-клиент, разделение потоков Stream B (`WireGuard`) / Stream A (`DPI-обход`), масштабирование `UiPrefs` (`90%` / `100%` / `115%` / `130%`, `font_offset -2..+6`), минимальный размер окна `780 × 540`.
- **Layer 2 (Design):** однонаправленный MVU (`App::update` → `App::view`); `theme.rs` — чистые stateless-функции стилей; `Message`, `Command`, `BackendEvent`, `UiPrefs` и бизнес-логика не меняются.
- **Layer 1 (Mechanics):**
  - Без `unwrap()` в UI-коде; без аллокаций и тяжёлых вычислений в style-замыканиях; цвета — `Copy` (`Color::from_rgb8` / `Color::from_rgba`).
  - Полное удаление мёртвого кода (`green`, `green_dark`, `green_soft`, `green_border`, `panel_active`, `pill`, `green_vein`, `pill_text`) — никаких `#[allow(dead_code)]`, чистый `clippy -p zguard-desktop --all-targets -- -D warnings`.
  - Убрать неиспользуемый флаг `connected: bool` из `theme::titlebar` → `pub fn titlebar(_: &Theme) -> container::Style` (запрет зелёной рамки на уровне сигнатуры).
  - Уменьшить лишние `.clone()` в горячем `view()` (`m15-anti-pattern`): `view_toast(&self, message: &str)` вместо владения `String`; `kv_row` принимает `impl Into<String>` или `Cow<'_, str>`.

---

## 2. Направление `unslop` и бюджет акцента (~5%)

### Direction (5 строк)
- **Product:** нативный Windows-клиент Z-Guard — управление WireGuard-туннелем (с обфускацией) и локальным DPI-обходом в одном спокойном окне.
- **Character:** точный, аппаратный, сдержанный (*crisp, hardware-grade, restrained*).
- **World:** матовая графитовая стойка сетевого оборудования с чистым изумрудно-зелёным статус-диодом.
- **Moments:** Hero-панель статуса (`10 px` LED-точка, моноширинные метрики задержки/маршрутов, контрастная кнопка `#10E07A` с текстом `#09110D`) + два выровненных канала (`WireGuard` и `DPI-обход`).
- **Signature:** хирургический бренд-зелёный `#10E07A` / `#00E676` строго в 5 смысловых точках.

### Архитектура зависимостей модулей и дерево виджетов

```mermaid
flowchart LR
    subgraph Frozen["Замороженный слой"]
        B["backend.rs (EngineState, Status)"]
        P["prefs.rs (UiPrefs: px, font, ui_font)"]
        SVG["brand_svg.rs (#00E676 логотип / трей)"]
    end

    subgraph Redesign["Редизайн-слой (только 3 файла)"]
        T["theme.rs (графит + brand + стили)"]
        I["icons.rs (24x24: 1.75 / 16x16: 1.5)"]
        A["app.rs (4px сетка, 12/13/14/16/22)"]
    end

    B --> A
    P --> A
    SVG --> I
    T --> A
    I --> A
```

```mermaid
flowchart TD
    ROOT["App::view() — window_shell + resize_handles"] --> SHELL["shell_col"]
    ROOT --> TOAST["overlay: view_toast (toast_box + Check brand)"]
    ROOT --> MODAL["modal backdrop (0,0,0,0.68)"]

    SHELL --> TB["view_titlebar (40px, neutral hairline)"]
    SHELL --> BODY["row: sidebar + main_area (pad 24)"]

    BODY --> SB["view_sidebar (232px)"]
    SB --> NAV["Управление (12px) + 4x nav_item (2px brand bar)"]
    SB --> FOOT["Плоская строка профиля (LED 8px) + divider + 2x sidebar_action"]

    BODY --> MAIN["main_area (4 вкладки)"]
    MAIN --> T1["Tab::Connection — top_bar + Hero (panel) + lanes_card (mono meta)"]
    MAIN --> T2["Tab::Routing — header + doh_notice (warn_bar) + smart_panel + 5x editor_panel"]
    MAIN --> T3["Tab::Config — ProfileAndLogs (mono kv_row + log_box) | DpiConfig (neutral status_bar)"]
    MAIN --> T4["Tab::Settings — appearance_panel + behavior_panel"]

    MODAL --> M1["view_import (modal_panel 544px)"]
    MODAL --> M2["view_process_picker (modal_panel 560px + row_item)"]
```

### Строгий контракт бренд-цвета `#10E07A` / `#00E676`

```mermaid
flowchart TD
    ACC["Бренд-акцент #10E07A (~5% площади)"] --> YES["Разрешено"]
    ACC --> NO["Запрещено (удалить)"]

    YES --> Y1["Логотип LOGO_ZGUARD_SVG и трей TRAY_ON_SVG (brand_svg.rs)"]
    YES --> Y2["primary_btn + тёмный текст #09110D (~11.8:1 AAA)"]
    YES --> Y3["LED-точки статуса (8 px в сайдбаре/каналах, 10 px в Hero)"]
    YES --> Y4["brand_checkbox (#10E07A + #09110D) + фокус dark_input / dark_editor"]
    YES --> Y5["2 px вертикальная метка активной вкладки в сайдбаре + Check в toast/DPI"]

    NO --> N1["green_border на карточках, Hero, titlebar, модалках, строках процессов"]
    NO --> N2["Болотный фон seg_btn rgb(24,34,30) и green_soft на пилюлях"]
    NO --> N3["Glow, цветные тени, градиенты, вторые яркие цвета"]
    NO --> N4["КАПС УПРАВЛЕНИЕ, дублирующая status_card, все pill_text"]
```

---

## 3. Аудит текущего слопа (`path:line`)

| Файл:строки | Символ | Текущий дефект | Целевое состояние |
| :--- | :--- | :--- | :--- |
| `theme.rs:6-76` | `bg..border_strong` | Синий тинт в графите (`17,19,23` / `21,23,28`), мутно-зелёный `green(26,173,104)`, `green_soft`, `green_border` | Нейтральный графит `#0F1012`..`#212428` + `brand(#10E07A)` + `brand_ink(#09110D)` |
| `theme.rs:78-92` | `titlebar(connected)` | Зелёная рамка окна при подключении | Нейтральный `border_subtle()` всегда, убрать параметр `connected` |
| `theme.rs:130-140` | `panel_active` | Зелёная обводка Hero, модалок, DPI-статуса, строк процессов | Удалить; заменить на `panel`, `modal_panel`, `row_item(bool)` |
| `theme.rs:154-169` | `pill(active)` | Цветные рамки-пилюли | Удалить вместе с `pill_text` |
| `theme.rs:208-224` | `toast_box` | Зелёная рамка `green_border()` | `surface_elev()` + `border_strong()` + мягкая чёрная тень |
| `theme.rs:241-266` | `nav_btn(active)` | Зелёная рамка вокруг активной вкладки | `surface_elev()` + `border_subtle()`; акцент только в `2 px` метке слева |
| `theme.rs:268-289` | `primary_btn` | Белый текст на мутном `rgb(24,146,89)` + `green_border` | `#10E07A` / `#28EB8B` / `#0BC469` + тёмный текст `#09110D`, `border.width = 0.0` |
| `theme.rs:350-372` | `seg_btn(active)` | Болотный фон `rgb(24,34,30)` + `green_border` | Нейтральный `surface_elev()` + `border_strong()` + `t1()`, радиус `6.0` |
| `theme.rs:394-420` | `green_checkbox` | Белая галочка на `rgb(24,146,89)`, радиус `5.0` | Переим. в `brand_checkbox`: фон `brand()`, галочка `brand_ink()`, радиус `4.0` |
| `theme.rs:422-482` | `dark_input`, `dark_editor`, `dark_pick_list` | `green_border()` на hover/focus | `brand_focus()` только на focus `input`/`editor`; `border_strong()` на `pick_list` |
| `icons.rs:114-142` | `*_SVG` | Разнобой штрихов: `2.2` / `2.4` (UI) и `1.6`–`1.9` (окно) | Единый `stroke-width="1.75"` (11 UI-иконок 24x24) и `1.5` (4 иконки 16x16) |
| `app.rs:1104-1163` | `view_titlebar` | Пилюля `v1.2.0` (`10 px`), высота `38 px`, padding `10/13/14` | Тихий `Font::MONOSPACE` `12 px` `subtle`, высота `40 px`, кнопки `44 × 40` |
| `app.rs:1173-1276` | `view_sidebar`, `nav_item` | КАПС `"УПРАВЛЕНИЕ"` (`10 px`), дублирующая `status_card` с `panel_active`, зелёная иконка и `3 px` полоска | `"Управление"` (`12 px`), бесрамочная строка статуса в футере, `2 px` метка `brand()`, иконка `t1()`/`t2()` |
| `app.rs:1393-1501` | `view_connection` | `panel_active` на Hero + 5 пилюль `pill_text` в `lanes_card` | `theme::panel` + моноширинные мета-строки `t3()` и метрики `16 px` `MONOSPACE` |
| `app.rs:1606-1747` | `view_routing`, `editor_panel` | Пилюли имён файлов, `DoT · DoH · IP`, счётчик, зелёная пилюля `"Важно"` | Тихий `Font::MONOSPACE` `12 px` справа; `doh_notice` с `2 px` полосой `warn()` |
| `app.rs:1838-1996` | `view_config`, `view_dpi_editor` | Пропорциональный шрифт в `kv_row`, `panel_active` и зелёный текст в `status_bar` | `Font::MONOSPACE` в `kv_row`; нейтральный `panel` + `Icon::Check(brand())` + `t2()` |
| `app.rs:2239-2384` | `view_process_picker`, `view_import` | `panel_active` вокруг обеих модалок и каждой строки процесса + `pill_text("{count} PID")` | `modal_panel`, `row_item(checked)`, тихий `Font::MONOSPACE` `{count} PID` |

---

## 4. Спецификация `theme.rs`

### 4.1. Таблица цветовых токенов

| Функция | Hex / RGBA | Конструктор `iced::Color` | Назначение |
| :--- | :--- | :--- | :--- |
| `bg()` | `#0F1012` | `from_rgb8(15, 16, 18)` | Фон окна (нейтральный графит) |
| `titlebar_bg()` | `#131417` | `from_rgb8(19, 20, 23)` | Верхняя полоса окна |
| `sidebar_bg()` | `#131417` | `from_rgb8(19, 20, 23)` | Левая навигационная панель |
| `surface()` | `#181A1D` | `from_rgb8(24, 26, 29)` | Карточки, секции, модалки |
| `surface_elev()` | `#212428` | `from_rgb8(33, 36, 40)` | Активный пункт меню, сегмент, secondary button, выбранная строка |
| `surface_hover()` *(приватная)* | `#282C31` | `from_rgb8(40, 44, 49)` | Hover для `secondary_btn` |
| `input_bg()` | `#101214` | `from_rgb8(16, 18, 20)` | Поля ввода, редакторы списков |
| `log_bg()` | `#101214` | `from_rgb8(16, 18, 20)` | Область журнала событий |
| `border_subtle()` | `rgba(255,255,255,0.07)` | `from_rgba(1.0, 1.0, 1.0, 0.07)` | 1 px hairlines карточек, панелей, titlebar, разделителей |
| `border_strong()` | `rgba(255,255,255,0.14)` | `from_rgba(1.0, 1.0, 1.0, 0.14)` | Внешняя рамка окна, модалки, secondary/seg_btn, toast |
| `t1()` | `#EFEFF1` | `from_rgb8(239, 239, 241)` | Основной текст и заголовки |
| `t2()` | `#9EA3AD` | `from_rgb8(158, 163, 173)` | Вторичный текст, описания, неактивные элементы |
| `t3()` | `#6E737D` | `from_rgb8(110, 115, 125)` | Приглушённый текст, имена файлов, плейсхолдеры, неактивный LED |
| `brand()` | `#10E07A` | `from_rgb8(16, 224, 122)` | Главный бренд-акцент |
| `brand_hover()` | `#28EB8B` | `from_rgb8(40, 235, 139)` | Hover `primary_btn` |
| `brand_press()` | `#0BC469` | `from_rgb8(11, 196, 105)` | Press `primary_btn` |
| `brand_ink()` | `#09110D` | `from_rgb8(9, 17, 13)` | Текст и галочка поверх `brand()` (контраст ~11.8:1) |
| `brand_focus()` | `rgba(16,224,122,0.55)` | `from_rgba(0.063, 0.878, 0.478, 0.55)` | Рамка фокуса `dark_input` и `dark_editor` |
| `selection_bg()` *(приватная)* | `rgba(16,224,122,0.20)` | `from_rgba(0.063, 0.878, 0.478, 0.20)` | Выделение текста в полях ввода и редакторах |
| `warn()` | `#E5A93C` | `from_rgb8(229, 169, 60)` | Статус «Подключение…» и `2 px` маркер `doh_notice` |
| `err()` | `#E55353` | `from_rgb8(229, 83, 83)` | Ошибки, hover кнопки закрытия, `danger_btn`, `error_box` |

### 4.2. Контракты функций стилей

| Функция | Сигнатура | Фон / Текст | Рамка / Радиус / Тень |
| :--- | :--- | :--- | :--- |
| `titlebar` | `(_: &Theme) -> container::Style` | `titlebar_bg()` | `border_subtle()`, `width: 1.0`, `radius: 0.0` |
| `window_shell` | `(_: &Theme) -> container::Style` | `bg()` | `border_strong()`, `width: 1.0`, `radius: 0.0` |
| `sidebar` | `(_: &Theme) -> container::Style` | `sidebar_bg()` | `border_subtle()`, `width: 1.0`, `radius: 0.0` |
| `panel` | `(_: &Theme) -> container::Style` | `surface()` | `border_subtle()`, `width: 1.0`, `radius: 12.0` |
| `modal_panel` *(new)* | `(_: &Theme) -> container::Style` | `surface()` | `border_strong()`, `width: 1.0`, `radius: 14.0`, чёрная тень `rgba(0,0,0,0.50)` `(0,8)` blur `24` |
| `row_item` *(new)* | `(selected: bool) -> impl Fn(&Theme) -> container::Style` | Selected: `surface_elev()`; Idle: `Color::TRANSPARENT` | Selected: `border_subtle()` `1.0`; Idle: `Transparent` `0.0`; `radius: 8.0` |
| `segmented_wrap` | `(_: &Theme) -> container::Style` | `input_bg()` | `border_subtle()`, `width: 1.0`, `radius: 10.0` |
| `nav_indicator` *(new)* | `(active: bool) -> impl Fn(&Theme) -> container::Style` | Active: `brand()`; Idle: `Color::TRANSPARENT` | `width: 0.0`, `radius: 1.0` |
| `warn_bar` *(new)* | `(_: &Theme) -> container::Style` | `warn()` | `width: 0.0`, `radius: 1.0` |
| `log_box` | `(_: &Theme) -> container::Style` | `log_bg()` | `border_subtle()`, `width: 1.0`, `radius: 8.0` |
| `error_box` | `(_: &Theme) -> container::Style` | `rgba(229,83,83,0.09)` / `#F5A6A6` | `rgba(229,83,83,0.32)`, `width: 1.0`, `radius: 8.0` |
| `toast_box` | `(_: &Theme) -> container::Style` | `surface_elev()` / `t1()` | `border_strong()`, `width: 1.0`, `radius: 10.0`, чёрная тень `rgba(0,0,0,0.45)` `(0,4)` blur `14` |
| `divider` | `(_: &Theme) -> container::Style` | `border_subtle()` | `Border::default()` |
| `muted` / `subtle` | `(_: &Theme) -> text::Style` | `t2()` / `t3()` | — |
| `nav_btn` | `(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style` | Active: `surface_elev()` / `t1()`; Hover: `rgba(255,255,255,0.04)` / `t1()`; Idle: `None` / `t2()` | Active: `border_subtle()` `1.0`; Idle: `0.0`; `radius: 8.0` |
| `primary_btn` | `(_: &Theme, status: button::Status) -> button::Style` | Active: `brand()` / `brand_ink()`; Hover: `brand_hover()` / `brand_ink()`; Press: `brand_press()` / `brand_ink()`; Disabled: `surface_elev()` / `t3()` | Enabled: `width: 0.0`; Disabled: `border_subtle()` `width: 1.0`; `radius: 8.0` |
| `secondary_btn` | `(_: &Theme, status: button::Status) -> button::Style` | Idle: `surface_elev()`; Hover: `surface_hover()`; Press: `surface()`; Text: `t1()` | `border_strong()`, `width: 1.0`, `radius: 8.0` |
| `quiet_btn` | `(_: &Theme, status: button::Status) -> button::Style` | Idle: `Transparent` / `t2()`; Hover: `surface_elev()` / `t1()`; Press: `surface()` / `t1()` | `border_subtle()`, `width: 1.0`, `radius: 8.0` |
| `danger_btn` | `(_: &Theme, status: button::Status) -> button::Style` | Idle: `surface_elev()` / `#F2A2A2`; Hover/Press: `rgba(229,83,83,0.16)` / `#F7BDBD` | Idle: `border_strong()`; Hover/Press: `rgba(229,83,83,0.45)`; `width: 1.0`, `radius: 8.0` |
| `seg_btn` | `(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style` | Active: `surface_elev()` / `t1()`; Hover: `rgba(255,255,255,0.04)` / `t1()`; Idle: `None` / `t2()` | Active: `border_strong()` `1.0`; Idle: `0.0`; `radius: 6.0` |
| `chrome_btn` | `(close: bool) -> impl Fn(&Theme, button::Status) -> button::Style` | Close hover/press: `err()` / `Color::WHITE`; Other hover/press: `rgba(255,255,255,0.07)` / `t1()`; Idle: `None` / `t2()` | `Border::default()` |
| `brand_checkbox` | `(_: &Theme, status: checkbox::Status) -> checkbox::Style` | Checked: `brand()`, `icon_color: brand_ink()`; Unchecked: `input_bg()`, `icon_color: brand_ink()`; `text_color: Some(t1())` | Checked: `brand()`; Unchecked: `border_strong()`; `width: 1.0`, `radius: 4.0` |
| `dark_input` | `(theme: &Theme, status: text_input::Status) -> text_input::Style` | `input_bg()`, `value: t1()`, `placeholder: t3()`, `selection: selection_bg()` | Focused: `brand_focus()`; Else: `border_subtle()`; `width: 1.0`, `radius: 8.0` |
| `dark_editor` | `(_: &Theme, status: text_editor::Status) -> text_editor::Style` | `input_bg()`, `value: t1()`, `placeholder: t3()`, `selection: selection_bg()` | Focused: `brand_focus()`; Else: `border_subtle()`; `width: 1.0`, `radius: 8.0` |
| `dark_pick_list` | `(_: &Theme, status: pick_list::Status) -> pick_list::Style` | `surface_elev()`, `text_color: t1()`, `placeholder_color: t3()`, `handle_color: t2()` | Hovered/Opened: `border_strong()`; Idle: `border_subtle()`; `width: 1.0`, `radius: 8.0` |

---

## 5. Спецификация `icons.rs`

1. **`brand_svg.rs` не трогать** (`LOGO_ZGUARD_SVG`, `TRAY_ON_SVG`, `TRAY_OFF_SVG`, `TRAY_WAIT_SVG`).
2. **11 UI-иконок (`viewBox="0 0 24 24"`):** `POWER_SVG`, `ROUTE_SVG`, `TERMINAL_SVG`, `SETTINGS_SVG`, `SERVER_SVG`, `LINK_SVG`, `SIDEBAR_SVG`, `REFRESH_SVG`, `COPY_SVG`, `TRASH_SVG`, `CHECK_SVG` → строго `stroke-width="1.75"`.
3. **4 иконки окна (`viewBox="0 0 16 16"`):** `WIN_MIN_SVG`, `WIN_MAX_SVG`, `WIN_RESTORE_SVG`, `WIN_CLOSE_SVG` → строго `stroke-width="1.5"`.
4. **`fallback_tray_icon()`:** `[22, 196, 109, 255]` → `[16, 224, 122, 255]` (`#10E07A`).
5. Сигнатуры `Icon`, `render`, `window_icon`, `tray_icon_for` остаются без изменений.

---

## 6. Спецификация `app.rs`

### 6.1. Сетка отступов (`4 px`), радиусы и шкала шрифтов

- **Сетка (`p.px(...)`):** `4, 8, 12, 16, 20, 24` (плюс `2 px` для акцентных вертикальных полос `nav_indicator` / `warn_bar` и `1 px` для `divider`). Все вне-сеточные значения (`1.5, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15, 18, 22`) удалить.
- **Опорные габариты:** titlebar `40 px`, sidebar `232 px`, `main_area` padding `24 px`, карточки `padding 20 px` (`editor_panel`: `16 px`), модалки `width 544 px` / `560 px` и `padding 20 px`, toast offset `right/bottom 20 px`.
- **Вложенные радиусы:** окно `0`, модалки `14`, карточки `12`, `segmented_wrap` `10` (padding `4`) → `seg_btn` `6`, кнопки/инпуты/редакторы/`row_item`/`log_box`/`error_box` `8`, `toast_box` `10`, `brand_checkbox` `4`, LED `size * 0.5`.
- **Шкала шрифтов (`p.font(...)` — ровно 5 ступеней):**
  - `12.0` — метаданные, имена файлов, версии, счётчики, подписи, `"Управление"`, мета-строки каналов, журнал (`Font::MONOSPACE` для данных, `ui_font` для описаний).
  - `13.0` — основной UI: пункты сайдбара, кнопки, поля ввода, редакторы, чекбоксы, `kv_row`, сегменты, строки процессов, toast.
  - `14.0` — заголовки карточек, секций и каналов.
  - `16.0` — значения метрик Hero (`Font::MONOSPACE`) и заголовки модалок (`ui_font`).
  - `22.0` — заголовки экранов (4 вкладки) и главное состояние подключения в Hero.

### 6.2. Спецификация экранов и ловушки `iced 0.14`

1. **`App::theme()` (`app.rs:282-294`):** `primary: theme::brand()`, `success: theme::brand()`.
2. **`view_titlebar` (`app.rs:1083-1165`):**
   - `height(p.px(40.0))`, `style(theme::titlebar)` (без `connected`).
   - Бренд: `Icon::Brand (20 px)` + `"Z-Guard" (13 px)` + `vX.Y.Z` (`12 px`, `Font::MONOSPACE`, `theme::subtle`, без пилюли), `spacing(8)`.
   - Кнопки окна: `.width(p.px(44.0)).height(p.px(40.0))`, внутри `container(icons::render(..., p.px(12.0), theme::t2())).width(Fill).height(Fill).align_x(Center).align_y(Center)` — проверенный синтаксис `iced 0.14`, точный хитбокс в стиле Windows.
3. **`view_sidebar` / `nav_item` / `sidebar_action` (`app.rs:1167-1276`):**
   - Ширина `232 px`, padding `[16, 12]`.
   - Заголовок `"Управление"` (`12 px`, `theme::subtle`, `Padding { left: 12, .. }`), ниже `8 px`, список с `spacing(4)`.
   - `nav_item`: `[2px × 16px nav_indicator(active), 16px icon (t1 active / t2 idle), 13px label]`, `spacing(8)`, `padding([8, 12])`, `style(theme::nav_btn(active))`.
   - Футер: удалить `status_card` с рамкой. Заменить на плоскую строку (`padding([8, 12])`): `row![status_dot(&self.status.state, p.px(8.0)), column![profile_label (13px t1), status_label (12px subtle)].spacing(2)].spacing(8).align_y(Center)`. Ниже `divider` + `sidebar_action` (`Space::new().width(p.px(2.0))` + `16 px` иконка `t2()` + `13 px` текст, чтобы колонка иконок строго совпадала с `nav_item`).
4. **`view_connection` (`app.rs:1278-1529`):**
   - `top_bar`: `"Подключение" (22 px)` + нейтральный `mode_toggle` (`segmented_wrap` pad `4`, `seg_btn` pad `[8, 12]`, `13 px`).
   - `hero` (`theme::panel`, `padding(20)` — убрать `panel_active`):
     - Слева: `status_dot(state, 10.0)` + `status_label (22 px)` (`spacing(12)`); строка `{name}  ·  {endpoint}  ·  {wg_addr}` (`12 px`, `Font::MONOSPACE`, `theme::muted`).
     - Справа (`spacing(20)`): `kv("Задержка", ...)` + `kv("Маршруты", ...)` (`12 px subtle` + `16 px Font::MONOSPACE`) + `1 px × 32 px` divider + `action_btn` (`13 px`, `padding([12, 20])`, `primary_btn` / `danger_btn`).
   - `lanes_card` (`theme::panel`, `padding([16, 20])` на канал): убрать все 5 `pill_text`.
     - Поток Б: `status_dot_value(stream_b, 8.0)` + `"Туннель WireGuard" (14 px)` → описание (`12 px muted`) → `format!("{transport_short}  ·  DNS 127.0.0.1  ·  {smart_label}")` (`12 px Font::MONOSPACE subtle`).
     - Поток А: `status_dot_value(stream_a, 8.0)` + `"Прямой канал с DPI-обходом" (14 px)` → описание (`12 px muted`) → `format!("zapret2  ·  Автосписок: {}", self.status.auto_count)` (`12 px Font::MONOSPACE subtle`).
5. **`view_routing` / `editor_panel` / `preset_btn` (`app.rs:1531-1790`, `2196-2237`):**
   - `doh_notice`: `theme::panel`, `padding(16)`. Внутри `row![container(Space::new().width(p.px(2.0)).height(p.px(36.0))).style(theme::warn_bar), column![title (13px t1), body (12px muted)].spacing(4)].spacing(12).align_y(Center)` — фиксированная высота полоски `36 px` предотвращает схлопывание `Fill` внутри `scrollable` в `iced 0.14`.
   - `smart_panel`: убрать `pill_text("DoT · DoH · IP")` → объединить в короткий подзаголовок `12 px muted`; справа `smart-dns-domains.txt` как `12 px Font::MONOSPACE subtle`; `editor` `height(160.0)`.
   - `editor_panel`: `title (14 px)` + `badge (12 px Font::MONOSPACE subtle)` + `extra`; `editor` `height(140.0)`.
   - `auto_extra`: `format!("{auto_count} записей")` (`12 px Font::MONOSPACE subtle`) + `"Очистить"` (`danger_btn`, `padding([4, 8])`, `12 px`).
6. **`view_config` / `view_dpi_editor` (`app.rs:1792-2039`):**
   - `kv_row`: ключ `13 px ui_font muted`, значение `13 px Font::MONOSPACE t1`.
   - `view_dpi_editor` `status_bar`: `Ok(strat)` → `theme::panel` (нейтральная рамка), `padding([8, 12])`, `Icon::Check (14 px, theme::brand())` + `strat.summary()` (`12 px muted`); `Err(err)` → `theme::error_box`.
7. **`view_settings` (`app.rs:2041-2194`):** привести все отступы к `4 px` сетке (`20/16/12/8/4`), шрифты к `22 / 14 / 13 / 12`, чекбоксы на `theme::brand_checkbox`.
8. **`view_process_picker` & `view_import` (`app.rs:2239-2384`):**
   - Внешние контейнеры: `theme::modal_panel` (`width 560` / `544`, `padding 20`).
   - Строки процессов: `theme::row_item(checked)`, `padding([8, 12])`, `brand_checkbox` + справа `format!("{count} PID")` (`12 px Font::MONOSPACE subtle`); счётчик `"Выбрано: N"` (`12 px Font::MONOSPACE muted`).
   - Плейсхолдер поиска: `"Поиск процесса (chrome.exe, discord.exe)"`; подзаголовок импорта без точки в конце.
9. **`view_toast` (`app.rs:2386-2404`):** принимать `message: &str`, `theme::toast_box`, `padding([8, 16])`, `Icon::Check (14 px, theme::brand())`, текст `13 px`.
10. **Удаление/обновление хелперов:** удалить `pill_text`; в `status_dot` и `status_dot_value` заменить `theme::green()` → `theme::brand()`.

---

## 7. Порядок реализации (`unslop` 9 проходов + `cavecrew`)

1. **Spacing:** `4 px` сетка, `titlebar 40`, `sidebar 232`, `main_pad 24`, карточки `20`/`16`.
2. **Color:** нейтральный графит + `#10E07A` / `#09110D` в `theme.rs`, удаление всех зелёных рамок и болотных заливок.
3. **Icons:** единые `stroke-width` (`1.75` / `1.5`) в `icons.rs`, нейтральный цвет UI-иконок в `app.rs`.
4. **Copy:** `"Управление"` (sentence case), уборка точек у коротких заголовков и `"Важно"`-пилюли.
5. **Type:** 5-ступенчатая шкала `12 / 13 / 14 / 16 / 22` + `Font::MONOSPACE` для всех цифр, версий, IP, портов, MTU, имён файлов.
6. **Layout:** плоский футер сайдбара вместо `status_card`, единая ось иконок, выравнивание метаданных каналов.
7. **Details:** вложенные радиусы (`14/12/10/8/6/4`), `modal_panel`, `row_item(checked)`, удаление `pill_text`.
8. **Visuals:** `brand_svg.rs` нетронут, ~5% площади под `#10E07A`.
9. **Motion:** сохранить существующие `ease_out_cubic` анимации (`sidebar_anim`, `toast_anim`, `tab_anim`), без петель и пружин.

> **Стратегия `cavecrew`:** редизайн затрагивает 3 взаимосвязанных файла — правки выполнять в основном потоке; после правок прогнать ревью диффа (`caveman-review` / `m15-anti-pattern`) и гейты сборки.

---

## 8. Верификация (после реализации кода)

### 8.1. Статический grep-чек перед компиляцией (PowerShell)
После правок следующие проверки в `C:\z-guard\rust\crates\zguard-desktop\src` должны вернуть **0 совпадений**:
```powershell
# 1. Никаких удалённых токенов/стилей и капса
Select-String -Path C:\z-guard\rust\crates\zguard-desktop\src\*.rs -Pattern 'theme::(green|green_dark|green_soft|green_border|green_vein|green_checkbox|panel_active|pill)\b|pill_text|УПРАВЛЕНИЕ'

# 2. Никаких вне-шкальных размеров шрифта (допустимы только 12.0, 13.0, 14.0, 16.0, 22.0)
Select-String -Path C:\z-guard\rust\crates\zguard-desktop\src\app.rs -Pattern 'p\.font\((?!12\.0\)|13\.0\)|14\.0\)|16\.0\)|22\.0\))[0-9.]+\)'
```

### 8.2. Автоматические гейты (`C:\z-guard\rust`)
```powershell
cd C:\z-guard\rust
cargo fmt --check
cargo clippy -p zguard-desktop --all-targets -- -D warnings
cargo +stable-x86_64-pc-windows-msvc test --workspace
cargo +stable-x86_64-pc-windows-msvc build --release -p zguard-desktop
```

- Собранный бинарник: `C:\z-guard\rust\target\release\Z-Guard.exe`.
- Ручная проверка на масштабах `100%` и `115%`, на минимальной ширине `780 × 540`, по всем 4 вкладкам, DPI-редактору и 2 модалькам.

---

## 9. Handoff-карта для исполнения в OpenCode (Nemotron 120B)

### 9.1. Ограничения синтаксиса `iced 0.14` (не нарушать)
- Стили виджетов — чистые функции/замыкания, возвращающие `container::Style`, `button::Style`, `text::Style`, `checkbox::Style`, `text_input::Style`, `text_editor::Style`, `pick_list::Style`. **Не использовать** `iced 0.12` (`Appearance`, `theme::Container::Custom`, `Space::with_width`).
- Проверенные конструкторы в этом проекте: `Space::new().width(...).height(...)`, `.align_x(Center)`, `.align_y(Center)`, `iced::widget::center(...)`, `Border { color, width, radius: 8.0.into() }`, `Shadow { color, offset: iced::Vector::new(0.0, 4.0), blur_radius: 14.0 }`, `iced::Font::MONOSPACE`.
- **Никогда** не перезаписывать целиком `app.rs` (2686 строк) одним write — редактировать только точечными патчами по функциям. Строки `1..281` и `295..980` (вся логика `Message`, `update`, `backend`, `tray`, `save_*`) не менять.

### 9.2. Полная карта call-sites в `app.rs` (35 точек замены)

| Строка `app.rs` | Было | Стало |
| :--- | :--- | :--- |
| `288–289` | `primary/success: theme::green()` | `theme::brand()` |
| `1111` | `container(text("v...")).style(theme::pill(false))` | `text(concat!("v", env!("CARGO_PKG_VERSION"))).font(iced::Font::MONOSPACE).size(p.font(12.0)).style(theme::subtle)` |
| `1163` | `.style(theme::titlebar(connected))` | `.style(theme::titlebar)` (убрать переменную `connected` в `view_titlebar`) |
| `1205` | `status_card` с `theme::panel_active` / `theme::panel` | Плоская строка профиля без рамки (`8 px` LED + имя `13 px` + статус `12 px subtle`); убрать `connected` в `view_sidebar` |
| `1237` | `width(3.0)` + `.style(theme::green_vein(active))` | `width(p.px(2.0)).height(p.px(16.0))` + `.style(theme::nav_indicator(active))` |
| `1242` | `if active { theme::green() } else { fg }` | `fg` (`t1()` при active, `t2()` при idle), размер `p.px(16.0)` |
| `1402` | `hero` `.style(if connected { theme::panel_active } else { theme::panel })` | `.style(theme::panel)` |
| `1417, 1427, 1428` | 3x `pill_text(...)` в `lane_b` | `text(format!("{transport_short}  ·  DNS 127.0.0.1  ·  {smart_label}")).font(iced::Font::MONOSPACE).size(p.font(12.0)).style(theme::subtle)` |
| `1462, 1463` | 2x `pill_text(...)` в `lane_a` | `text(format!("zapret2  ·  Автосписок: {}", self.status.auto_count)).font(iced::Font::MONOSPACE).size(p.font(12.0)).style(theme::subtle)` |
| `1543, 2141, 2147, 2153, 2260` | `.style(theme::green_checkbox)` (5 шт.) | `.style(theme::brand_checkbox)` |
| `1614` | `pill_text("smart-dns-domains.txt", false, p)` | `text("smart-dns-domains.txt").font(iced::Font::MONOSPACE).size(p.font(12.0)).style(theme::subtle)` |
| `1644` | `pill_text("DoT · DoH · IP", false, p)` | Удалить пилюлю, вынести `DoT, DoH или IP` в подзаголовок ниже |
| `1679` | `pill_text(format!("{auto_count} записей"), ...)` | `text(format!("{auto_count} записей")).font(iced::Font::MONOSPACE).size(p.font(12.0)).style(theme::subtle)` |
| `1728` | `pill_text("Важно", true, p)` | Удалить пилюлю; обернуть `doh_notice` в `row![warn_bar (2×36), column![title, body]]` |
| `1976, 1981, 1989` | `Icon::Check(green)`, зелёный текст, `panel_active` | `Icon::Check(p.px(14.0), theme::brand())`, текст `.style(theme::muted)`, контейнер `.style(theme::panel)` |
| `2212` | `pill_text(badge, false, p)` | `text(badge).font(iced::Font::MONOSPACE).size(p.font(12.0)).style(theme::subtle)` |
| `2263, 2271` | `pill_text("{count} PID")` + `panel_active`/`panel` | `text(format!("{count} PID")).font(iced::Font::MONOSPACE).size(p.font(12.0)).style(theme::subtle)` + `.style(theme::row_item(checked))` |
| `2298` | `color: Some(theme::green())` на `"Выбрано: N"` | `.font(iced::Font::MONOSPACE).size(p.font(12.0)).style(theme::muted)` |
| `2335, 2382` | `.style(theme::panel_active)` на обеих модалках | `.style(theme::modal_panel)` |
| `2393` | `Icon::Check(14.0, theme::green())` | `Icon::Check(p.px(14.0), theme::brand())` + `view_toast(&self, message: &str)` |
| `2407–2417` | `fn pill_text(...)` | Удалить функцию целиком |
| `2566, 2583` | `theme::green()` в `status_dot` / `status_dot_value` | `theme::brand()` |

### 9.3. Порядок шагов в OpenCode (с `cargo check` между шагами)
1. **Шаг 1 (`theme.rs` + `icons.rs`):** обновить токены и стили в `theme.rs`, выровнять `stroke-width` (`1.75` / `1.5`) и `fallback_tray_icon` в `icons.rs`.
2. **Шаг 2 (`app.rs` — часть A: `theme`, `view`, `view_titlebar`, `view_sidebar`, `nav_item`, `sidebar_action`):** линии `282–294`, `981–1276`.
3. **Шаг 3 (`app.rs` — часть B: `view_connection`, `view_routing`, `preset_btn`):** линии `1278–1790`.
4. **Шаг 4 (`app.rs` — часть C: `view_config`, `view_dpi_editor`, `view_settings`):** линии `1792–2194`.
5. **Шаг 5 (`app.rs` — часть D: `editor_panel`, `view_process_picker`, `view_import`, `view_toast`, хелперы внизу):** линии `2196–2593`.
6. **Шаг 6 (проверка):** выполнить grep-чеки из раздела 8.1 → `cargo fmt` → `cargo fmt --check` → `cargo clippy -p zguard-desktop --all-targets -- -D warnings` → `cargo +stable-x86_64-pc-windows-msvc test --workspace` → `cargo +stable-x86_64-pc-windows-msvc build --release -p zguard-desktop`.

### 9.4. Готовый стартовый промпт для OpenCode (Nemotron 120B)
```text
Выполни редизайн Z-Guard.exe строго по спецификации C:\z-guard\docs\desktop-redesign-architecture.md.

Правила:
1. Прочитай C:\z-guard\AGENTS.md и C:\z-guard\docs\desktop-redesign-architecture.md целиком перед первой правкой.
2. Изменяй ТОЛЬКО 3 файла:
   - C:\z-guard\rust\crates\zguard-desktop\src\theme.rs
   - C:\z-guard\rust\crates\zguard-desktop\src\icons.rs
   - C:\z-guard\rust\crates\zguard-desktop\src\app.rs
3. Не трогай backend.rs, brand_svg.rs, prefs.rs, main.rs и другие крейты. Ничего не пушь в git.
4. Не перезаписывай app.rs целиком — вноси правки по шагам раздела 9.3, строго соблюдая синтаксис iced 0.14 (раздел 9.1) и карту call-sites (раздел 9.2).
5. После правок прогони grep-проверки из раздела 8.1 и все 4 команды cargo из раздела 8.2 в C:\z-guard\rust. Добейся 0 предупреждений clippy и зелёных тестов.
6. В отчёте пройдись по 9 проходам unslop и укажи путь к собранному C:\z-guard\rust\target\release\Z-Guard.exe.
```
