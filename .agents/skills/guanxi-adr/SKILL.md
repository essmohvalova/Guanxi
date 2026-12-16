---
name: guanxi-adr
description: Create and maintain Architecture Decision Records (docs/adrs/ADR-NNNN-<slug>.md) using scripts/new_adr.py with strict metadata, rejected alternatives, verifiable acceptance criteria checkboxes, and mandatory independent subagent review. Use whenever committing to an architectural or implementation decision, including documenting rejected or superseded approaches.
---

# Guanxi ADR Skill

Используй этот скилл перед реализацией любого нетривиального изменения, при изменении контракта, стека, схемы данных, политики безопасности или при осознанном **откате / отклонении** неудачного архитектурного шага.

## Зачем документировать даже неудачные решения
Если гипотеза провалилась или была откачена (как ML-классификатор `05-ebpf-jev` в `ADR-0002`), это **обязательно фиксируется** в ADR со статусом `Rejected` или `Superseded`, чтобы следующие агенты и участники команды не наступали на те же грабли.

## Шаг 1. Создание ADR из шаблона
Запусти генератор (он автоматически подберёт следующий номер `NNNN` и текущую дату):
```bash
python3 scripts/new_adr.py <slug> "<Короткое название решения>" --author "<Имя>"
```
Затем добавь строку в индекс [docs/adrs/README.md](../../../docs/adrs/README.md).

## Шаг 2. Обязательная структура ADR (проверяется в `scripts/arch_fitness.py`)
Каждый ADR обязан содержать:
1. **Метаданные:** `ID`, `Date`, `Status` (`Proposed | Accepted | Superseded | Rejected`), `Author`, `Area` (`area:*`), `Related RFC / Issue`.
2. **Контекст (`## Context`):** какая проблема решается и какие ограничения действуют.
3. **Решение (`## Decision`):** точное, проверяемое описание принятого варианта (с путями модулей/портов).
4. **Отвергнутые альтернативы (`## Rejected Alternatives`):** минимум 1–2 альтернативы и *почему* они отклонены (с цифрами/фактами).
5. **Риски и план отката (`## Risks and Rollback`):** что может пойти не так и как безопасно откатиться.
6. **Критерии приёмки (`## Acceptance Criteria`):** конкретные проверяемые чекбоксы `- [ ]` (файлы, тесты, SLA, команды проверки — без размытых формулировок).
7. **Независимое ревью субагента (`## Independent Subagent Review`):** дата, роль ревьюера, список найденных рисков/дыр и подтверждение их закрытия.

## Шаг 3. Проверка
1. Если ADR меняет стык подсистем (`area:contract`), добавь `needs:joint-review` и согласуй с партнёром.
2. Прогони `python3 scripts/arch_fitness.py` — он автоматически проверит нумерацию, обязательные секции и регистрацию в `docs/adrs/README.md`.
