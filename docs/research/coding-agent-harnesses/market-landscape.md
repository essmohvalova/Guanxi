# Обзор рынка харнессов (топ‑20 и Herdr)

Срез на **5 декабря 2026 года**. Сводная карта популярных коммерческих и открытых харнессов для AI-агентов программирования — в дополнение к строгому [топ‑10 открытых кандидатов](README.md) с пересчитанными бенчмарками.

По данным [опроса Stack Overflow 2026](https://survey.stackoverflow.co/2026/ai/data/ai-code-agent) по использованию лидирует Claude Code (65,5% из 12 255 ответивших). В [Terminal-Bench 4.1](https://www.tbench.ai/?version=4) лидирует связка GitHub Copilot + Copilot Fusion (71,2%). В [Harness Leaderboard v0.1.14](https://huggingface.co/spaces/harness-hub/harness-leaderboard/blob/cacd43eed86ee03cf6607db33362a3937e3b1719/CHANGELOG.md#v0114-2026-12-04) на пяти одинаковых открытых моделях Copilot CLI и OpenCode делят первое место (52,3%).

## Топ‑20 харнессов

| # | Харнесс | Чем выделяется | Ссылки |
|---:|---|---|---|
| 1 | **Claude Code** | Зрелый терминальный агент с развитой экосистемой skills, хуков и подагентов. | [Документация](https://code.claude.com/docs/en/overview) |
| 2 | **Codex CLI** | Работа с репозиторием и автоматизация через `exec`, с настройками песочницы и подтверждений. | [GitHub](https://github.com/openai/codex) |
| 3 | **GitHub Copilot CLI** | Сильные результаты с открытыми моделями и интеграция с GitHub issues и PR. | [Документация](https://docs.github.com/en/copilot/concepts/copilot-surfaces/copilot-cli) |
| 4 | **OpenCode** | Открытый CLI с широким выбором провайдеров и поддержкой локальных моделей. | [Документация](https://opencode.ai/docs/) · [GitHub](https://github.com/anomalyco/opencode) |
| 5 | **Grok Build** (бывший Cursor) | Редактор, облачные агенты и терминальный клиент на харнессе Cursor (объединение 30 ноября 2026). | [Объявление](https://grok.com/news/cursor-is-now-grok-build) |
| 6 | **Google Antigravity** | Терминальный и настольный агент Google с фоновым запуском нескольких агентов (преемник потребительского Gemini CLI). | [Объявление Google](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/) |
| 7 | **Pi** | Минимальный открытый харнесс, удобный для разбора и расширения. | [Сайт](https://pi.dev/) · [GitHub](https://github.com/earendil-works/pi) |
| 8 | **Factory Droid** | Командная автоматизация через `droid exec`, MCP и мультиагентные Missions. | [Документация](https://docs.factory.com/droid-cli/overview) |
| 9 | **Devin** | Облачное делегирование и локальный Devin Desktop (бывший Windsurf). | [Devin Cloud](https://docs.devin.ai/get-started/devin-intro) · [Devin Desktop](https://devin.ai/desktop) |
| 10 | **OpenHands** | Открытый модульный SDK для встраивания готового агента в свою инфраструктуру. | [GitHub](https://github.com/OpenHands/software-agent-sdk) |
| 11 | **Kimi Code CLI** | Открытый агент Moonshot с плагинами, skills и поддержкой собственных агентов. | [GitHub](https://github.com/MoonshotAI/kimi-code) |
| 12 | **Cline** | Открытый агент для IDE, терминала и запуска через SDK. | [GitHub](https://github.com/cline/cline) |
| 13 | **oh-my-pi** | Форк Pi с дополнительными инструментами и собственным механизмом сжатия истории. | [GitHub](https://github.com/can1357/oh-my-pi) |
| 14 | **DeepSeek Harness** | Открытый плагинный харнесс DeepSeek (Cordis) с поддержкой нескольких API-протоколов. | [GitHub](https://github.com/deepseek-ai/deepseek-harness) |
| 15 | **Qwen Code** | Открытый терминальный агент Alibaba для Qwen и OpenAI-совместимых провайдеров. | [GitHub](https://github.com/QwenLM/qwen-code) |
| 16 | **Warp** | Терминал с локальными агентами и передачей сессий в облако. | [Документация](https://docs.warp.dev/agents/) |
| 17 | **JetBrains Junie** | Агент с контекстом проекта и редактора IntelliJ IDEA и других IDE JetBrains. | [Документация](https://www.jetbrains.com/help/ai-assistant/junie-agent.html) |
| 18 | **AWS Kiro** | Спецификационный подход с требованиями, дизайном и списком задач (IDE и CLI). | [Документация](https://kiro.dev/docs/specs/) |
| 19 | **Augment Auggie** | Терминальный агент с индексом кодовой базы Context Engine для крупных репозиториев. | [Документация](https://docs.augmentcode.com/cli/overview) |
| 20 | **Mistral Vibe** | Компактный открытый CLI Mistral; в декабрьском сравнении разделил первое место на модели Flint. | [GitHub](https://github.com/mistralai/mistral-vibe) |

## Отдельно на изучение (оркестрация и рантаймы поверх агентов)

- **Harnessly** (Ly Solutions) — открытая self-hosted командная среда поверх Claude Code, Codex и Antigravity с синхронизацией памяти, протоколом `peers` и собственными evals. [Подробный разбор](harnessly.md) · [GitHub](https://github.com/ly-solutions/harnessly)
- **Herdr** — открытый терминальный мультиплексор и рантайм специально для AI-агентов (Claude Code, Codex CLI, OpenCode и др.): держит персистентные терминалы агентов в фоне, позволяет агентам самим управлять панелями и ждать друг друга через CLI и socket API. [Сайт](https://herdr.dev) · [GitHub (`herdr`)](https://github.com/herdrdev/herdr) · [Ядро (`herdr-core`)](https://github.com/herdrdev/herdr-core)
- **Microsoft Freehand** — исследовательский открытый харнесс с авторскими результатами +5,1 п. п. при −49% цены против штатных харнессов на сильных моделях. [Страница исследования](https://microsoft.github.io/FreeHand/) · [GitHub](https://github.com/microsoft/FreeHand)
- **Hermes Agent** (Nous Research) — открытый агент с упором на перенос памяти и обновление skills между сессиями. [GitHub](https://github.com/NousResearch/hermes-agent)
