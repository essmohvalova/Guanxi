# Inspect AI (`inspect_harbor`), Terminal-Bench 4.1 и SWE-bench Live

- **Статус в Guanxi:** `MVP (P0)` · **Лицензия:** MIT
- **Официальная документация:** https://inspect.aisi.org.uk · https://www.tbench.ai
- **Где используется:** `bench/` (адаптер `M0..M5`, корпус `N=80`, трек `T3-TTC`).

## Ключевые факты и грабли
1. **Состав корпуса `N=80, K=3`:** `66` задач `Terminal-Bench 4.1` + `14` свежих стратифицированных задач `SWE-bench Live` (всегда репортить сводно и раздельно по сьютам).
2. **Бюджетный ограничитель:** все прогоны обязаны передавать `--max-budget-usd` и писать `run_manifest.json` (`git_sha`, модель, сид `20261215`, железо, стоимость).
3. **Отделение от PR CI:** тяжёлые LLM-evals запускаются только вручную или по расписанию (`.github/workflows/evals.yml`), никогда на PR (`unit.sh` и `e2e.sh` = `$0` LLM).
