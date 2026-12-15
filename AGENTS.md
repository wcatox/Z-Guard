# AGENTS.md — Инструкции для AI-агентов Z-Guard

Этот документ задаёт правила разработки, карту модулей, список используемых скиллов и визуальные ограничения для всех AI-агентов (Antigravity, Claude Code, Codex, Cursor, OpenCode), работающих в репозитории **Z-Guard**.

---

## 1. Структура проекта

- `rust/crates/zguard-proto/` — протокол, ссылки `zguard://`, `wgobfs`, `udp2icmp` (`cgnat`).
- `rust/crates/zguard-core/` — общие списки маршрутизации (`AutoLearnFilter`), Smart DNS (DoT/DoH/plain), DNS-прокси, `CloudSync`.
- `rust/crates/zguard-dpi/` — WinDivert DPI-движок и парсер `zapret2`/`winws2`/`dpi-config.lua`.
- `rust/crates/zguard-windows/` — Wintun-адаптер, маршруты (`iphlpapi`), перебор процессов Windows.
- `rust/crates/zguard-desktop/` — нативное GUI-приложение для Windows (`Z-Guard.exe` на `iced 0.14` + `tray-icon`).
- `rust/crates/zguard-linux/` — Linux/OpenWrt клиент `zguard-client` (`gotatun`, опционально `kmod-wireguard` через Netlink, `fq_codel`, `nftables`/`iptables`, `NFQUEUE`).
- `rust/crates/zguard-cli/` — консольный клиент и диагностика.
- `rust/crates/zguard-server/` — сервер `zguard-server` (`gotatun`, `wgobfs`/`udp2icmp`, встроенный DNS `10.66.66.1:53`, веб-панель `axum`, Ed25519/SHA-256 updater).
- `android/` — Android / Android TV клиент (`Kotlin` + `VpnService` + `ZGuardTileService` + JNI `android/rust-jni` с `smoltcp` probe).
- `openwrt/` — пакеты `.ipk`/`.apk`, `procd` init/hotplug, LuCI UI и скрипт Entware/Keenetic.

---

## 2. Глобальные скиллы Rust (обязательно использовать)

Перед работой с кодом на Rust активируйте релевантные скиллы из глобального каталога (`~/.agents/skills/` и `~/.gemini/config/skills/`):

### Входная точка и стандарты кода
- **`rust-router`** — **обязательный маршрутизатор** для любых вопросов, ошибок компилятора (`E0xxx`), проектирования и написания Rust-кода (3-уровневый разбор: Domain -> Design -> Mechanics).
- **`coding-guidelines`** — стиль, именование, `rustfmt`, `clippy`-правила и идиоматичный Rust.
- **`rust-learner`** — проверка актуальных возможностей Rust, версий крейтов и зависимостей в `Cargo.toml`.

### Уровень 1 — Механика языка (`m01`–`m07`)
- **`m01-ownership`** — владение, заимствование и времена жизни (`'a`, `'static`).
- **`m02-resource`** — умные указатели и управление ресурсами (`Box`, `Rc`, `Arc`, `Weak`, RAII).
- **`m03-mutability`** — внутреннее изменение состояния (`&mut`, `Cell`, `RefCell`, `Mutex`, `RwLock`).
- **`m04-zero-cost`** — дженерики, трейты, статическая/динамическая диспетчеризация.
- **`m05-type-driven`** — типобезопасные состояния, newtype, builder-паттерны.
- **`m06-error-handling`** — `Result`, `Option`, `?`, `anyhow` / `thiserror` (без `unwrap()` в продакшне).
- **`m07-concurrency`** — `tokio`, каналы `mpsc`, `Send`/`Sync`, профилактика гонок и дедлоков.

### Уровень 2 — Архитектура, производительность, FFI и `unsafe`
- **`unsafe-checker`** — **обязателен** при любых правках `unsafe`, сырых указателей и FFI:
  - WinDivert / Wintun / Win32 API (`zguard-dpi`, `zguard-windows`);
  - Generic Netlink `kmod-wireguard` (`zguard-linux/src/kernel_wg.rs`);
  - JNI и `protect(fd)` (`android/rust-jni`).
- **`m09-domain`** — доменное моделирование маршрутизации, профилей и списков.
- **`m10-performance`** — оптимизация пропускной способности и задержек (буферы сокетов/TUN, минимизация аллокаций на роутерах).
- **`m11-ecosystem`** — подбор крейтов, фичи и workspace-зависимости.
- **`m12-lifecycle`** — RAII и детерминированный `Drop` (освобождение TUN, правил `nftables`/`WinDivert`, восстановление sysctl).
- **`m13-domain-error`** — классификация ошибок, fallback-логика (например, `kernel` -> `userspace` WG, `vpn_dns` -> `tun_dns`).
- **`m14-mental-model`** — объяснение сложных механизмов владения и асинхронности простым языком.
- **`m15-anti-pattern`** — ревью диффа на анти-паттерны (`clone()` везде, `unwrap()`, блокирующий I/O в async).

### Уровень 3 — Доменные скиллы
- **`domain-cli`** — для `zguard-cli` и консольной диагностики.
- **`domain-web`** — для `zguard-server` (HTTP-панель на `axum`, куки, rate-limit, CloudSync API).
- **`domain-cloud-native`** — для серверной наблюдаемости и Docker-контейнеров (`docker/`).
- *(Дополнительно установленные доменные скиллы: `domain-embedded`, `domain-iot`, `domain-fintech`, `domain-ml` — применяются при наличии соответствующих задач).*

### LSP-навигация, анализ и инженерная дисциплина
- **LSP-анализ и рефакторинг**: `rust-code-navigator`, `rust-call-graph`, `rust-symbol-analyzer`, `rust-trait-explorer`, `rust-deps-visualizer`, `rust-refactor-helper`, `rust-skill-creator`, `rust-daily`.
- **Служебные подскиллы**: `core-actionbook`, `core-agent-browser`, `core-dynamic-skills`, `core-fix-skill-docs`, `meta-cognition-parallel`.
- **Процессные скиллы**: `investigate-first` (сначала диагностика причин), `surgical-patch` (минимальный точечный фикс), `safe-refactor`, `lean-build`, `verify-and-stop`.

---

## 3. Скиллы UI/дизайна и рекомендованный внешний стек

### Локально установленные
- **`unslop`** (Damir Sokolovsky, CC BY 4.0) — **обязателен** при любых изменениях интерфейса (`zguard-desktop`, `ui.html`, LuCI, Android UI). Проводит 9-проходный редизайн: отступы по сетке 4 px, цвет, иконки, тексты, типографика, компоновка, детали, визуал, движение.

### Внешние рекомендованные скиллы для проекта (из каталога GitHub Skills)
- **[`nextlevelbuilder/ui-ux-pro-max-skill`](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill)** — палитры, типографские пары и плотность десктопных утилит.
- **[`pbakaus/impeccable`](https://github.com/pbakaus/impeccable)** — словарь дизайн-ревью (`polish`, `critique`, `audit`) и ранняя зачистка AI-слопа.
- **[`Dammyjay93/interface-design`](https://github.com/Dammyjay93/interface-design)** — строгие дизайн-токены и системная компоновка приложений.
- **[`oil-oil/oil-ui`](https://github.com/oil-oil/oil-ui)** — сравнение визуальных направлений и доводка по реальным скриншотам.
- **[`morganlinton/BeautifulRust`](https://github.com/morganlinton/BeautifulRust)** — дополнительный чек-лист идиоматичного Rust и строгого `clippy`.

---

## 4. Жёсткое правило по дизайну `Z-Guard.exe` (Фирменный ярко-зелёный без токсичной палитры)

**Фирменный ярко-зелёный (`#10E07A` / `#00E676`) — главный бренд-цвет Z-Guard**, вокруг которого строится дизайн. При этом в интерфейсе **строго запрещён любой намёк на «токсичную палитру» и AI-слоп**:

1. **Хирургическое использование ярко-зелёного (~5% площади экрана):**
   - Ярко-зелёный (`#10E07A`, hover `#28EB8B`, press `#0BC469`, логотип `#00E676`) используется **только в смысловых точках**: фирменный логотип/трей, главная кнопка действия (`Подключить`, `Сохранить`, `Применить`), живой LED-индикатор статуса (`8–10 px`), активный чекбокс, фокус поля ввода (`rgba(16,224,122,0.55)`) и тонкая `2 px` метка активной вкладки в сайдбаре.
   - Поверх ярко-зелёного используется **тёмный текст и иконки `#09110D`** (контраст ~11.8:1, AAA WCAG) вместо блёклого белого на мутно-зелёном.
2. **Чистый нейтральный матовый графит и НОЛЬ токсичных эффектов:**
   - Все фоны, сайдбар, titlebar, карточки и модалки — строго нейтральный матовый графит без зелёного или синего тинта (`#0F1012` / `#131417` / `#181A1D` / `#212428`), три роли текста (`#EFEFF1`, `#9EA3AD`, `#6E737D`) и тонкие нейтральные hairlines (`rgba(255,255,255,0.07)` / `0.14`).
   - **Запрещены:** свечения (`glow`), цветные тени, градиенты на фоне/кнопках/тексте, вторые кислотные цвета (фиолетовый/циан/неон), зелёные рамки вокруг карточек, titlebar, модалок и строк списков (`green_border`), а также болотно-зелёные заливки сегментов.
3. **Никакого визуального шума:**
   - Убирать россыпь пилюль (`pill`) с версиями, именами файлов, счётчиками и тегами — использовать тихий моноширинный текст (`Font::MONOSPACE`) и табличное выравнивание.
   - Без КАПСА с растянутым трекингом в заголовках секций, без эмодзи в UI-контролах, с единой толщиной штриха иконок (`1.75` для 24x24, `1.5` для 16x16) и шагом отступов кратным `4 px`.

---

## 5. Архитектурные инварианты (не ломать без явного запроса)

- Не менять базовую архитектуру `gotatun`, `wgobfs`, `udp2icmp:cgnat`, встроенный DNS `10.66.66.1:53` и проверенный Windows DPI-профиль по умолчанию.
- Не добавлять приватные ключи, `.jks`, `keystore.properties`, `profile.json` или реальные IP в репозиторий.
- Перед каждым коммитом проверять:
  ```powershell
  cd rust
  cargo fmt --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```
