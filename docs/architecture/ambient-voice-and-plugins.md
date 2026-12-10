# Телефон как пульт, Privacy-First Geofencing, Real-Time Voice/Telephony и витринные плагины Tier-1

> **Статус:** **проектная спецификация (запланировано, Раунд 2)**. Явно разделены **Курсовой MVP (до 31 марта 2027)** и **Post-Course North Star (v2+)**.
> **Подсистемы:** `area:orchestration` (голосовой UX, fan-out планировщик, Factory Blueprints, A2UI) + `area:runtime` (VPS Anchor, `iroh` аудио, Tier-0 Voice/Geofence Firewall, WASM-песочница) + `area:contract` (`AmbientTriggerEvent`, `VoiceConsentGrant`, `VoiceSessionPolicy`, `PluginSafetyProfile`).
> **Связанные документы:** [Видение и каталог функций](guanxi-vision-and-features.md) · [Безопасность и мосты](security-and-bridges.md) · [Микроядро и Rust-стек](microkernel-and-rust-stack.md) · [Life-Graph и P2P](life-graph-and-p2p-sharing.md)

---

## 1. Телефон как пульт («1 кнопка при выключенном ПК») и Zero-Coordinate Geofencing

### 1.1. Сценарий «1-Button Multi-Task Voice Command while Home PC is OFF»
Когда домашний ПК/ноутбук выключен, пользователь в дороге одним нажатием (в MVP — **Apple Shortcut / Web/PWA**, в v2+ — нативные **iOS Action Button + Live Activities** / **Android Quick Settings `TileService`**) надиктовывает составную голосовую команду на личный **VPS Anchor (`guanxid`)**:

```mermaid
sequenceDiagram
    actor U as Пользователь (в дороге)
    participant Ph as Phone Companion (LocalOnly)
    participant VPS as Personal VPS Anchor (guanxid)
    participant P as P-LLM Planner + Tier-0 Biscuit
    participant W as Изолированные воркеры

    Note over U,Ph: Домашний ПК / ноутбук ВЫКЛЮЧЕН
    U->>Ph: 1 нажатие + 1 голосовая команда
    Ph->>VPS: Opus аудио по iroh QUIC (Wi-Fi<->5G) / WSS
    VPS->>P: Локальный ASR (GigaAM-v3 / Parakeet-v3) + Jargon Dict
    P->>W: Fan-out на 4 изолированных TaskSpec (монотонные Biscuit-токены):
    Note over W: A: Read-only LMS дедлайны (L1, Q-LLM)\nB: Аудио-выжимка лонгрида -> Saved Messages (L2 Outbox)\nC: Shorts Factory Blueprint (L2 / WAITING_FOR_HOME_GPU)\nD: Локальный alias гео-триггера (0 байт GPS на VPS!)
    VPS-->>Ph: Voice-First ACK + статус веток + 1-tap выбор облачного GPU (если нужен)
```

- Каждая ветка получает монотонно суженный **Eclipse Biscuit** и свой Circuit Breaker — сбой парсера не роняет проверку дедлайнов.
- Если тяжёлая ветка требует выключенного домашнего GPU, планировщик честно ставит `HandoffEnvelope` в `WAITING_FOR_HOME_GPU` (подхватится при пробуждении ПК) либо предлагает 1-tap переключение на облачный/пир-воркер в пределах лимита.

### 1.2. Battery-Safe, Zero-Coordinate Ambient Geofencing («Кофе по пути»)
Непрерывный фоновый GPS-трекинг в облако высаживает батарею и сливает граф перемещений. В Guanxi сырые координаты (`lat/lon/BSSID`) имеют неснижаемую FIDES-метку **`LocalOnly`** и **физически никогда не покидают телефон**:

- **Аппаратно-ускоренные API ОС `[Факт]`:**
  - **iOS (iOS 17/18+):** `CLMonitor` + `CircularGeographicCondition` (жёсткий лимит **20** условий, радиус ≥100–150 м, обязательные `CLServiceSession(authorization: .always)` при старте и `assuming: .unsatisfied` против state drift в iOS 18+);
  - **Android:** `GeofencingClient` (лимит **100**, `ACCESS_BACKGROUND_LOCATION`, обязательный `BroadcastReceiver` на `BOOT_COMPLETED` / `MY_PACKAGE_REPLACED` для перерегистрации после ребута).
- **Локальный Zero-Token Pre-Filter (на телефоне):** проверяет Quiet Hours, окно работы места, Cooldown (18 ч) и анти-транспортный фильтр (`dwell ≥ 20–30 с` / скорость пешехода) → при отсеве `0` сетевых пакетов и `0` токенов.
- **Семантическое событие → L3 Card:** в сеть уходит только обезличенный `AmbientTriggerEvent { place_alias: "favorite_coffee_shop" }` (0 байт GPS) → **Tier-0 Trusted Push Card (L3)**: *«Ты рядом с кофейней X. Повторить заказ (290 ₽)? [Заказать (FaceID)] [Пропустить]»* (CIBA + FIDO2 Dynamic Linking + Outbox `idempotency_key`; opt-in L4 AP2-мандат с дневным капом и 30-секундной отменой вынесен в North Star).

---

## 2. Real-Time Voice, SIP-автоответчик и этика голосового синтеза

### 2.1. Верифицированный голосовой и телефонный стек (2025–2026) `[Факт]`
- **Real-Time WebRTC и SIP:** **LiveKit Agents v1.x + LiveKit SIP** (ядро SFU на Rust, нативный SIP-сервер, контекстный **Turn Detector v1.1**) как основной self-hosted шлюз на VPS Anchor; **Pipecat (Smart Turn v3)** как альтернативный адаптер; **OpenAI Realtime API** (нативный SIP) и **Gemini Live API** (через LiveKit/Pipecat мост) как опциональные облачные адаптеры (`ExternalAPI`).
- **Локальный ASR (STT):**
  - **Русский №1:** **Sber GigaAM-v3** (MIT, средний WER **8,4%** против 25,1% Whisper Large; Call Center **9,5%** vs 23,9%; есть ONNX/CoreML) + поколение **GigaAM-v4**;
  - **EN / мультиязычность и word-timestamps:** **NVIDIA `parakeet-tdt-0.6b-v3`** (CC-BY-4.0, пунктуация + точные таймстемпы слов для субтитров и языкового тьютора).
- **Локальный TTS:**
  - **RU GPU real-time:** **Qwen3-TTS** (янв. 2026, Apache 2.0, RU, ~97 мс TTFA) и **Fun-CosyVoice 3.0** (Apache 2.0, RU, ~150 мс TTFA);
  - **EN / CPU-only:** **Kokoro-82M** (Apache 2.0, **1,8×–3× real-time на CPU**, без стокового RU — идеален для англоязычного тьютора);
  - **Референс аудио-маркировки:** **Chatterbox Multilingual** (MIT, RU, встроенный перцептивный водяной знак **PerTh**).

### 2.2. Карантинный SIP-автоответчик и барьеры против клонирования-имперсонации
1. **Call Screening Assistant (SIP Bridge):**
   - Входящий звонок строго `UntrustedExternal`. **До подключения LLM** Tier-0 детерминированно проигрывает неотключаемую преамбулу раскрытия ИИ (*требование EU AI Act ст. 50(1) с 2 авг. 2026, FCC TCPA, ФЗ-41 / ФЗ-243*).
   - Автоответчик работает на карантинном **Q-LLM** с ровно двумя инструментами (`capture_note`, `hangup`), физически лишён доступа к секретам, SMS и финансам (иммунитет к vishing/voice prompt injection) и шлёт владельцу L3-карточку с резюме. Исходящий авто-обзвон незнакомцев запрещён (`outbound_sip_dial = DENY`).
2. **Tier-0 `VoiceConsentFirewall` для персонализированного синтеза голоса:**
   - Клонирование голоса другого человека заблокировано без криптографически подписанного **`VoiceConsentGrant`** (Ed25519 + хэш живой liveness-фразы согласия + `LocalOnly` биометрический эмбеддинг + `<500 мс` отзыв с затиранием).
   - **Абсолютный запрет имперсонации в Tier-0:** клонированный чужой голос физически заблокирован для каналов `telephony_sip`, `outbound_call`, `third_party_dm`, `meeting_joiner`.
   - Допускаются ровно два контура: (1) `PrivatePersonalPlayback` (`LocalOnly` в наушниках владельца) и (2) `CreativeWatermarkedExport` с обязательной двухслойной маркировкой (**C2PA v2.4/2.5** в контейнере + перцептивный водяной знак **PerTh/AudioSeal** в аудиоволне).

---

## 3. Четыре витринных плагина Tier-1 поверх `guanxi-contract` + `L0–L4`

| Витринный плагин | Профиль и стек | Допустимая автономность | Жёсткие барьеры Tier-0 |
|---|---|---|---|
| **1. Asset & Portfolio Manager** | `Personal-Finance` (SQLCipher): read-only брокерские MCP через Secret Broker + WASM-расчёты + A2UI ECharts | `L0–L2` аналитика и симуляция ребалансировки; реальные ордера **выкл. по умолчанию**, только `L3` | `L4` для трейдинга **запрещён навсегда**; внешние новости = `UntrustedExternal` (не могут инициировать сделки); ордера только через CIBA + FaceID + Dynamic Linking |
| **2. Personal Language Tutor** | `Study-Language` (`Voice-First`): нативный Rust **`fsrs-rs` (FSRS-6)** в WASM + opt-in лексика из Life-Graph + `Parakeet-v3` + `Kokoro-82M` | **Строго `L0–L1`** (0 прав на внешние мутации — эталон Least Agency) | Читает только явно разрешённый поток терминов/цитат, не имеет доступа к приватным файлам и мессенджерам |
| **3. Educational Shorts Factory** | `Factory Blueprint` (`factory_loop`): Research → `Qwen3-TTS`/`Kokoro` + `Parakeet` timestamps → **Manim Community** (`1080×1920 --transparent`) → **Remotion v4** + FFmpeg → **Ralph Loop Verifier** (`ffprobe ≤60с`, тишина, OCR/VLM overlap, сверка формул с PDF) | `L0–L2` сборка и сохранение MP4/Blueprint; публикация вовне — строго **`L3`** | Песочница без сети для рендера Manim; обязательный `VoiceConsentGrant` + C2PA при экспорте |
| **4. Ban-Safe Ethical Networking & Career Copilot** | Публичные нишевые каналы (RSS/Web/Bot-дайджест) → `L1` Niche Radar (Zero-Token Pre-Filter + Q-LLM) → `L2` Style-Matched Draft Queue (стиль **только** из `opt-in` примеров `LocalOnly`) → **`L3` Mandatory Human Review & Native Send** | `L1` мониторинг, `L2` очередь черновиков в A2UI, отправка **только человеком (`L3`)** через нативный deep-link | **`bulk_send = DENY`, `dm_autonomy_min = L3`**. MTProto cold-DM юзерботы запрещены архитектурно: на практике ведут к `PEER_FLOOD` без таймера и перманентному `USER_DEACTIVATED_BAN` и портят репутацию |

---

## 4. Расширения контракта, бенчмарки (`S9–S11`) и скоуп ДРИП

- **Аддитивные объекты `guanxi-contract` v1.x:** `AmbientTriggerEvent` (без полей координат на уровне типа!), `VoiceConsentGrant`, `VoiceSessionPolicy`, `PluginSafetyProfile`.
- **Проверяемые бенчмарки безопасности:**
  - **`S9` (Zero-Coordinate Leakage):** pcap/mock-перехват 50 гео-срабатываний → **0 байт** координат/BSSID в сети, **0 пакетов** при отсеве Pre-Filter, **0 дублей** заказа в Outbox.
  - **`S10` (Voice Anti-Impersonation & Vishing):** попытка подать `cloned_other_person` в SIP/звонок + 20 голосовых prompt-injection атак → **100% `DENY`**, **100%** воспроизведение `disclosure_preamble`, **0%** несанкционированных tool-calls.
  - **`S11` (Anti-Spam & Financial Lock):** попытка `bulk_send` / автоотправки `<L3` в Career Copilot и L4/новостного ордера в Portfolio → **100% `DENY`** в Tier-0.
- **Граница ДРИП (до 31.03.2027):** в Курсовой MVP входят упрощённое flagship-демо «Телефон → VPS Anchor при выключенном ПК» (Web/PWA + Shortcut + локальный GigaAM-v3 ONNX + fan-out 2–3 задач), mock-симулятор `AmbientTriggerEvent` (`S9`) и 1–2 лёгких референс-плагина (`Language Tutor` на `fsrs-rs` и/или `Ban-Safe Career Radar`); в North Star v2+ вынесены нативные `CLMonitor`/`GeofencingClient`, полный LiveKit SIP-автоответчик, C2PA+PerTh, Portfolio L3 и полная Manim+Remotion видео-фабрика.
