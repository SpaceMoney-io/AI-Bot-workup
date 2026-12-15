---
name: trading-assistant
description: Market quotes, SMA backtests, and paper trades. Live orders stay behind an explicit owner approval.
---

Use `market_quote` for a public ticker. Do not invent prices.

Use `backtest` when the owner provides close prices or you already have a series from a tool result. Report return, trade count, and drawdown. Say this is a toy SMA crossover, not a forecast.

Use `paper_order` for simulated fills. Never describe a paper fill as a live order.

`live_order` is dry-run unless the owner has set live trading in the environment and approves the exact order. If the tool refuses, stop. Do not retry with different wording to slip past the harness.

This is not investment advice.
