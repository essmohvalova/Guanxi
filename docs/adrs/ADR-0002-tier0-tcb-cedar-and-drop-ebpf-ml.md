# ADR-0002: Tier-0 TCB на AWS Cedar + 3-Mode Vault + песочницы ОС и отказ от `05-ebpf-jev`

- **ID:** `ADR-0002`
- **Date:** `2026-12-16`
- **Status:** `Accepted`
- **Author:** `@MattoYuzuru`
- **Area:** `area:runtime`
- **Related RFC / Issue:** [RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), [RFC-0002](../rfcs/RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md), [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md)

## Context

Ядро `guanxid` (Tier-0 TCB) обязано защищать хост, секреты и квоты от компрометации ИИ-агента через prompt injection и неконтролируемые действия дочерних процессов на macOS, Linux (и опционально Windows). В раннем дизайне `v2` рассматривались Biscuit-токены и 21-КБ ML-классификатор сетевых утечек `3p3r/aegis-firewall-exfil-net-host-light` (`05-ebpf-jev`) в качестве блокера Tier-0, а также только HTTP-прокси для Vault.

## Decision

1. **Движок политик Tier-0 — `AWS Cedar` (in-process Rust):** медиана `4–11 мкс` (`<0.1 мс` p95), строгая нормализация `realpath` в Rust до `like`, монотонное делегирование `mint_subgrant(parent, narrower_scope)` и передача динамических скоупов через `Request::context`.
2. **Отказ от ML-классификатора `05-ebpf-jev` как блокера Tier-0 (`Rejected`):** полностью удалён из обязательного контура безопасности; заменён на детерминированные песочницы ОС (`bwrap` + Landlock + Seccomp / Firecracker, `apple/container` / `libkrun` / Seatbelt, Windows AppContainer без `internetClient`) + Blind Egress Proxy + AWS Cedar.
3. **3-режимный Vault Broker, `0 карт в CDP` и Tier-0 DLP/TOFU ([ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md)):** Envelope-шифрование на диске (мастер-ключ в системном Keychain), Mode A (Reverse Proxy + OAuth2 refresh + запрет `3xx` replay + Anti-SSRF DNS-pinning), Mode B (`ssh-agent` sidecar, P2), Mode C (allowlisted MCP `stdio` env); жёсткий запрет `BANK_CARD_DENY` (`0` карт в LLM/CDP), дополненный обобщённым детерминированным Tier-0 DLP (Keyed-`BLAKE3` EDM `<= 15 MiB` / `< 1 мс` + Human TOFU `DestinationTrustStore` с `OwnerLocalOnly` без ML-блокеров в Tier-0; `Presidio`/`GLiNER-PII`/архивированный `llm-guard` отклонены в [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md)).
4. **Кросс-ОС IPC Auth и Anti-Clickjacking:** macOS `LOCAL_PEERTOKEN` (`audit_token_t`) + `SecCodeCheckValidity` + резюме и SHA-256 `L4`-действия прямо в системном `LAContext.localizedReason` (`NSPanel`, `0 JS`); Linux `SO_PEERCRED`; Windows Named Pipe DACL + `ImpersonateNamedPipeClient` + `TaskDialog` (P2).
5. **Resource Governor VRAM `<= 2 с`:** управление локальными серверами моделей (`mlx_lm.server`, `llama-server`) как sidecar-процессами через `SIGTERM → 1 500 мс → SIGKILL` (без опоры на отсутствующий HTTP `/unload`).

## Rejected Alternatives

- **ML-классификатор `3p3r/aegis-firewall-exfil-net-host-light` (`05-ebpf-jev`) в Tier-0 (`REJECTED`):** на red-team реплее (192 прогона) показал **35.0% FPR (350 ложных срабатываний на 1000)** и **22.32% FNR** (пропуск >1/5 реальных утечек); `lsm=bpf` выключен по умолчанию в Ubuntu 24.04 / Debian 12–13; userspace-хук на macOS/Windows слеп к дочерним сисколлам.
- **Biscuit для локальных политик и групповых квот:** заменён на `AWS Cedar` + SQLite Quota Ledger (`Reserve → Execute → Settle`) ради единого детерминированного движка политик без дублирования Datalog-стека.
- **Только HTTP-прокси для Vault:** не покрывал `ssh`, локальные БД и MCP `stdio`-серверы с cert-pinning/`webpki-roots`.
- **Linux `SO_PEERCRED` на macOS / `SMAppService.unregister→register`:** вызывает ошибки BTM (Error 113) и поломку подписи `.app` (`-67062`).

## Risks and Rollback

- **Риск:** сборка нативного Swift-хелпера `GuanxiSecUI` требует macOS-окружения и подписи. **Смягчение/откат:** `GuanxiSecUI` выделен в `P1` (~150 LOC Swift), а при экстренном откате (`Cut #6`) Tauri approval modal остаётся рабочим фолбэком с сохранением Cedar-проверок.

## Acceptance Criteria

- [x] Отказ от `05-ebpf-jev`, Biscuit и `SO_PEERCRED` на macOS зафиксирован в спецификации [os-security-vault-governor.md](../architecture/os-security-vault-governor.md) и реестре [docs/external/aws-cedar.md](../external/aws-cedar.md).
- [ ] В `S1` (`crates/guanxid`) реализован AWS Cedar (`realpath`, `mint_subgrant`, `Request::context`) и Vault Mode A с unit-тестами.
- [ ] В `S3` подтверждён отзыв пира `< 500 мс` через Cedar deny + `iroh CONNECTION_CLOSE` + `SIGKILL` (`Chaos C6`).
- [x] Пройдено независимое ревью субагентом-критиком.

## Independent Subagent Review

- **Date:** `2026-12-16` · **Reviewer Role:** `Independent Architecture & PR Critic (fresh context)` · **Verdict:** `PASS`
- **Findings Addressed:** Verified zero stale `05-ebpf-jev` / Biscuit / `SO_PEERCRED`-on-macOS drift across specs and ADRs; confirmed clean Rust crate boundaries and `docs/external/` registration (`aws-cedar.md`, `apple-local-authentication.md`).
