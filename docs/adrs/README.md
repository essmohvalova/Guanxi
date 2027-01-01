# ADR (Architecture Decision Records) — Guanxi

В этой папке фиксируются **все** значимые архитектурные и инженерные решения проекта — включая отклонённые (`Rejected`) и заменённые (`Superseded`), чтобы история ошибок и компромиссов сохранялась для команды и ИИ-агентов.

Создать новый ADR:
```bash
python3 scripts/new_adr.py <slug> "<Название решения>" --author "<Имя>"
```

## Индекс ADR

| ID | Дата | Статус | Area | Название |
|---|---|---|---|---|
| [ADR-0001](ADR-0001-monorepo-stack-and-agent-harness.md) | 2026-12-16 | Accepted | `area:repo` | Единый стек монорепозитория (Rust + TS + Python), 6 общих скиллов, `docs/external/` и CI/PR guardrails |
| [ADR-0002](ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md) | 2026-12-16 | Accepted | `area:runtime` | Tier-0 TCB на AWS Cedar + 3-Mode Vault + песочницы ОС и отказ от ML-классификатора `05-ebpf-jev` |
| [ADR-0003](ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md) | 2026-12-16 | Accepted | `area:contract` | Заморозка портов `guanxi-contract` v1, `1.0×` ДРИП скоуп и карантин `v1.1/v2+` |
| [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md) | 2026-12-17 | Accepted | `area:contract` | Обобщённый Tier-0 DLP + Human TOFU, бюджет `StructuredPanel` (`depth<=32/nodes<=512`) и путь миграции на Zed GPUI |
| [ADR-0005](ADR-0005-evals-budget-and-gate1-freeze.md) | 2026-12-17 | Proposed | `area:contract` | Выбор бюджета evals (`$155–$220` vs `$450–$650`) и закрытие Gate 1 (`Contract v0.9 + --mock`) |
| [ADR-0006](ADR-0006-gate1-rpc-and-contract-hardening.md) | 2026-12-22 | Proposed | `area:contract` | Инварианты обработки RPC, недоверенных данных и границ после аудита Gate 1 |
| [ADR-0007](ADR-0007-core-persistence-and-delivery.md) | 2026-12-23 | Accepted | `area:runtime` | Локальное ядро, запись и восстановление операций |
| [ADR-0008](ADR-0008-sessions-and-delegated-context.md) | 2026-12-23 | Accepted | `area:contract` | Владение сессиями и обмен контекстом между агентами |
| [ADR-0009](ADR-0009-authority-and-profile-recovery.md) | 2026-12-23 | Accepted | `area:runtime` | Права на ресурсы, автономность и возврат сборки профиля |
| [ADR-0010](ADR-0010-runtime-measurement-and-c7.md) | 2026-12-23 | Accepted | `area:runtime` | Измерения ядра и раздельная приёмка C7 |
| [ADR-0011](ADR-0011-idna-psl-and-canonical-https-origin.md) | 2026-12-23 | Proposed | `area:contract` | Стратегия IDNA, PSL и канонического HTTPS origin для доверенных назначений (S1: B согласовано 2026-12-26, без заморозки `v1.0`) |
| [ADR-0012](ADR-0012-s1-cedar-acceptance-exception.md) | 2026-12-30 | Accepted | `area:runtime` | Приёмка S1 с отклонением по времени Cedar на 1024 правилах |
