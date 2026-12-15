"""Inbound channels accept the enrolled owner and nobody else."""

from aibot.channels.gate import ChannelGate, GateDecision

__all__ = ["ChannelGate", "GateDecision"]
