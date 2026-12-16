# `iroh` P2P Mesh (`v1.7.x`)

- **Статус в Guanxi:** `MVP (P0)` · **Лицензия:** Apache-2.0 / MIT
- **Официальная документация:** https://www.iroh.computer · https://docs.rs/iroh
- **Где используется:** `crates/guanxid/` (`mesh`, VPS Anchor, Sleep Handoff, `Chaos C2/C3/C6`).

## Ключевые факты и грабли
1. **ТСПУ РФ и PQ `ClientHello`:** постквантовый обмен `X25519MLKEM768` в `iroh v1.7.0` раздувает `ClientHello` сверх `1460 Б`, что вызывает `ERR_CONNECTION_RESET` на ТСПУ. Обязательно включать компактный **`X25519` fallback**.
2. **Relay-безопасность:** по умолчанию `iroh-relay` открывает `access = "everyone"` и порт `:80`. В проде обязательно задать `[access]` allowlist доверенных `EndpointId`, выключить `:80` и работать через **`WSS` на TCP `443`**.
3. **Детектор срывов:** не слать периодические `>= 32 КБ` пробы — использовать пассивный детектор разрывов и разделение `LocalSingleNode` (0-VPS оффлайн) vs `FleetLinearizable`.
