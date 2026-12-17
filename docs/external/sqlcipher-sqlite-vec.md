# SQLCipher и `sqlite-vec` (`v0.1.9`)

- **Статус в Guanxi:** `MVP (P0)` · **Лицензии:** BSD-style (SQLCipher) / Apache-2.0 or MIT (`sqlite-vec`)
- **Официальная документация:** https://www.zetetic.net/sqlcipher/sqlcipher-api/ · https://github.com/asg017/sqlite-vec
- **Где используется:** `crates/guanxid/` (Outbox/Journal/Quota Ledger/`DestinationTrustStore`) и `crates/guanxi-dendrem/` (память `<= 50K` векторов).

## Ключевые факты и грабли
1. **Не включать `PRAGMA cipher_memory_security = ON`:** вызывает `mlock`-проблемы и просадку скорости. Вместо этого: **`PRAGMA locking_mode = EXCLUSIVE` строго ДО включения `WAL`**, `PRAGMA temp_store = MEMORY` и кастомный zeroize-on-free аллокатор без `mlock` (0 утечек в `-shm`).
2. **2-табличный рескоринг `sqlite-vec v0.1.9`:** не полагаться на сложные фильтры внутри виртуальной таблицы `vec0` — выполнять KNN-поиск и явный SQL JOIN/рескоринг (ACT-R + `A-MAC-Lite`) по основной таблице.
3. **Порог активного окна:** на `500K float32` в SQLCipher честный скан занимает `1.1–1.7 с`. Активное горячее окно ограничено **`<= 50K`** векторов (`Warm < 30 мс`).
