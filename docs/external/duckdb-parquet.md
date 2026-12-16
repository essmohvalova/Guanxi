# DuckDB (`2.0 LTS`) и `zstd`-Parquet

- **Статус в Guanxi:** `MVP (P0)` · **Лицензия:** MIT
- **Официальная документация:** https://duckdb.org/docs/
- **Где используется:** `crates/guanxid/` (телеметрия `guanxi.v1.*`), `crates/guanxi-orchestrator/` (`Workshop V1`), `bench/` (Replication Package).

## Ключевые факты и грабли
1. **Прямые `zstd`-Parquet в MVP:** каталог `DuckLake 1.1` вынесен в `v1.1` (май 2027). В MVP телеметрия пишется в партиционированные `zstd`-Parquet файлы со стабильной схемой `OtelRecordV1` (`guanxi.v1.*`).
2. **Изоляция от upstream OTel-дрейфа:** запросы `Workshop V1` и Replication Package читают **только** замороженные колонки `guanxi.v1.*` (никогда сырые нестабильные `gen_ai.*`).
3. **Отказ от `MinIO OSS`:** MinIO OSS архивирован 25.04.2026 — не использовать в примерах и стендах.
