# DeepSeek API (`/anthropic/messages`), Anthropic Prompt Caching и локальные sidecars

- **Статус в Guanxi:** `MVP (P0)`
- **Официальная документация:** https://api-docs.deepseek.com · https://docs.anthropic.com/en/docs/build-with-claude/prompt-caching · https://github.com/superfly/tokenizer
- **Где используется:** `crates/guanxid/` (LLM-адаптеры, Vault Mode A, Governor sidecar stop) и `crates/guanxi-orchestrator/` (KV-Cache, `defer_loading`, `guanxi cap run`).

## Ключевые факты и грабли
1. **Гибридный KV-Cache с 1-го хода:** `BP1=1h` (`~2.1K–2.8K` tok) + `BP2=5m` в хвосте. Не переключать TTL тёплого префикса `5m → 1h` посреди сессии (вызывает промах и перезапись `2.0×`).
2. **`defer_loading` vs локальные серверы:** `deepseek-flash` поддерживает `defer_loading` + `tool_reference` через `/anthropic/messages`. В `mlx_lm.server` и `vllm-metal` нет `LLGuidance`/`XGrammar-2` масок — для локальных моделей и самописных плагинов используется CLI `guanxi cap run <id> --json`.
3. **Выгрузка VRAM `<= 2 с`:** у `mlx_lm.server` нет HTTP `/unload` (`mx.metal.clear_cache()` устарел); оба локальных сервера (`mlx_lm.server`, `llama-server`) управляются как sidecar через `SIGTERM → 1 500 мс → SIGKILL`.
4. **Прайсы 2027:** учитывать удвоение `Gemini 3.8 Flash` (`01.01.2027`) и `1.25×` для `Gemini 4 Carbon` (`12.01.2027`).
