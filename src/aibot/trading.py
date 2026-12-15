"""Paper trading ledger and a small moving-average backtest. No network."""

from __future__ import annotations

import json
from typing import Any

from aibot.db import Database


def run_sma_backtest(closes: list[float], fast: int = 3, slow: int = 8) -> dict[str, Any]:
    if fast < 1 or slow <= fast:
        raise ValueError("fast window must be positive and shorter than slow")
    if len(closes) < slow + 1:
        raise ValueError("not enough closes for that window")
    cash = 1.0
    position = 0.0
    entry = 0.0
    trades = 0
    wins = 0
    peak = 1.0
    max_drawdown = 0.0
    equity = 1.0
    for index in range(slow, len(closes)):
        fast_avg = sum(closes[index - fast : index]) / fast
        slow_avg = sum(closes[index - slow : index]) / slow
        price = closes[index]
        if position == 0 and fast_avg > slow_avg:
            position = cash / price
            entry = price
            cash = 0.0
            trades += 1
        elif position > 0 and fast_avg < slow_avg:
            cash = position * price
            if price > entry:
                wins += 1
            position = 0.0
        equity = cash + position * price
        peak = max(peak, equity)
        if peak:
            max_drawdown = max(max_drawdown, (peak - equity) / peak)
    if position > 0:
        cash = position * closes[-1]
        if closes[-1] > entry:
            wins += 1
    return {
        "ending_equity": round(cash, 6),
        "return_pct": round((cash - 1) * 100, 4),
        "trades": trades,
        "wins": wins,
        "max_drawdown_pct": round(max_drawdown * 100, 4),
    }


class PaperBroker:
    def __init__(self, db: Database, starting_cash: float = 100_000.0) -> None:
        self.db = db
        row = db.query_one("SELECT cash, positions_json FROM paper_account WHERE id = 1")
        if row is None:
            db.execute(
                "INSERT INTO paper_account (id, cash, positions_json) VALUES (1, ?, ?)",
                (starting_cash, "{}"),
            )

    def state(self) -> dict[str, Any]:
        row = self.db.query_one("SELECT cash, positions_json FROM paper_account WHERE id = 1")
        assert row is not None
        return {"cash": float(row["cash"]), "positions": json.loads(str(row["positions_json"]))}

    def order(self, symbol: str, side: str, quantity: float, price: float) -> dict[str, Any]:
        if quantity <= 0 or price <= 0:
            raise ValueError("quantity and price must be positive")
        side_normal = side.lower()
        if side_normal not in {"buy", "sell"}:
            raise ValueError("side must be buy or sell")
        state = self.state()
        positions: dict[str, float] = state["positions"]
        cash = float(state["cash"])
        held = float(positions.get(symbol, 0))
        if side_normal == "buy":
            cost = quantity * price
            if cost > cash:
                raise ValueError("not enough paper cash")
            cash -= cost
            positions[symbol] = held + quantity
        else:
            if quantity > held:
                raise ValueError("not enough paper shares")
            cash += quantity * price
            left = held - quantity
            if left:
                positions[symbol] = left
            else:
                positions.pop(symbol, None)
        self.db.execute(
            "UPDATE paper_account SET cash = ?, positions_json = ? WHERE id = 1",
            (cash, json.dumps(positions)),
        )
        return {
            "symbol": symbol,
            "side": side_normal,
            "quantity": quantity,
            "price": price,
            "cash": cash,
        }
