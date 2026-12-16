# OS Foundation, Tier-0 TCB, AWS Cedar, 3-Mode Vault и Resource Governor

> **Статус:** `Запланировано (v3.1 Freeze-Ready)` · Владелец: **Матвей (`area:runtime`)** · Связанные ADR: [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md).

## 1. Модель доверия `L0–L4` и AWS Cedar (`4–11 мкс`)
- **Монотонная шкала риска:** `L0` (чтение), `L1` (черновики), `L2` (обратимые локальные правки в `git worktree`), `L3` (внешние действия: письма, PR, API write), `L4` (критичные операции: деньги, удаление, смена политик — требуют биометрию Touch ID / системный PIN).
- **AWS Cedar (in-process Rust):** медиана `4–11 мкс` (`<0.1 мс` p95, OOPSLA 2024; см. [docs/external/aws-cedar.md](../external/aws-cedar.md)).
- **`realpath` строго до `like`:** нормализация путей и раскрытие симлинков выполняются в Rust до передачи в Cedar (так как оператор `like` с `*` пересекает `/`).
- **Делегирование без `L4`-спама:** Tier-0 API `mint_subgrant(parent, narrower_scope)` монотонно сужает права дочернего агента/роя в рамках `BudgetEnvelope`; динамические скоупы передаются через `Request::context` без мутации `Entities` в цикле.
- **Веб-taint на `Tier-B/C` (`14B–32B`):** после чтения непроверенного веба запрещены `L3/L4` и egress `SecretVault/LocalOnly`, но разрешены обратимые `L2`-правки в zero-egress `git worktree`.

## 2. Почему ML-классификатор `05-ebpf-jev` исключён из Tier-0
В ранней версии предлагался 21-КБ ML-классификатор `3p3r/aegis-firewall-exfil-net-host-light` (`05-ebpf-jev`). Он **полностью исключён из Tier-0** ([ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md)):
- на red-team реплее дал **35.0% FPR (350/1000 ложных банов)** и **22.32% FNR** (пропускает >1 из 5 реальных утечек);
- `lsm=bpf` выключен по умолчанию в Ubuntu 24.04 / Debian 12–13;
- на macOS/Windows userspace-хук не видит системные вызовы дочерних процессов.
- **Замена:** детерминированные песочницы ОС (`bwrap` + Landlock + Seccomp / Firecracker на Linux, `apple/container` / `libkrun` / Seatbelt на macOS, AppContainer без `internetClient` на Windows) + Blind Egress Proxy + AWS Cedar.

## 3. 3-режимный Vault Broker и `0 карт в CDP`
Нейросеть никогда не получает живые секреты — в промпте передаётся только ссылка `vault://cred_12`. На диске применяется **Envelope-шифрование** (ключи секретов завёрнуты в мастер-ключ из системного Keychain):
- **Mode A (`P0`):** локальный Reverse Proxy подставляет токен в HTTP-заголовок мимо LLM + Tier-0 OAuth2 `refresh_token`.
- **Mode B (`P2 Cut #3`):** узкие протокольные sidecars (`ssh-agent`) для не-HTTP протоколов.
- **Mode C (`P0`):** изолированная инъекция `env` строго в egress-allowlisted MCP `stdio`-песочницу (закрывает cert-pinning/`webpki-roots` и не-HTTP MCP).
- **Браузер (`CDP`):** политика `BANK_CARD_DENY` запрещает ввод реквизитов банковских карт (PAN/CVV) через Chrome DevTools Protocol.

## 4. Кросс-ОС IPC Auth и Нативный `GuanxiSecUI`
- **macOS (`P1`):** тонкий (~150 LOC Swift) хелпер (`NSPanel`, `0 JS`). Клиент IPC проверяется через `LOCAL_PEERTOKEN` (`audit_token_t`) + `SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity` (убран Linux-only `SO_PEERCRED`). Резюме и SHA-256 `L4`-действия зашиваются прямо в системный `LAContext.localizedReason` (анти-кликджекинг; см. [docs/external/apple-local-authentication.md](../external/apple-local-authentication.md)).
- **Linux:** `SO_PEERCRED`.
- **Windows (`P2 Cut #1`):** Named Pipe DACL + `ImpersonateNamedPipeClient` + per-boot CSPRNG-токен + `TaskDialog` (с явной оговоркой в threat model про `SendInput`).

## 5. 3-слойный Resource Governor (`PAUSE ALL <= 2 с`)
1. **Gate (`< 50 мс`):** мгновенная блокировка запуска новых шагов агента (быстрее реакции глаза).
2. **OS Throttle (`< 200 мс`):** понижение приоритета фоновых процессов, чтобы интерфейс пользователя не лагал.
3. **Park Lease + Parallel Drain & VRAM Unload (`<= 2 000 мс`, `p95 <= 1 800 мс`):** парковка активного лиза, параллельный слив буферов на диск (`<= 1 000 мс`) и одновременная выгрузка локальной модели из VRAM через управление sidecar-процессом **`SIGTERM → 1 500 мс → SIGKILL`** (у `mlx_lm.server` нет HTTP `/unload`, фолбэк нужен и для `llama-server`).
