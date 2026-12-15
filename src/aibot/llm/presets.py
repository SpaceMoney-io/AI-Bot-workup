"""Starting points for local and abliterated open-weight models.

Names are examples. Publishers retag weights often; confirm the tag in Ollama or Hugging Face
before pulling. VRAM figures assume a Q4_K_M GGUF with a modest context, and they are approximate.
"""

from __future__ import annotations

from typing import Any

PRESETS: list[dict[str, Any]] = [
    {
        "id": "llama3.2-3b",
        "family": "Llama",
        "abliterated": False,
        "parameters": "3B",
        "quant": "Q4_K_M",
        "vram_gb": "3",
        "context_tokens": 8192,
        "ollama_example": "llama3.2",
        "notes": "Small default that runs on CPU or a 4 GB GPU. Good for a first chat.",
    },
    {
        "id": "llama3.1-8b-abliterated",
        "family": "Llama",
        "abliterated": True,
        "parameters": "8B",
        "quant": "Q4_K_M",
        "vram_gb": "6",
        "context_tokens": 8192,
        "ollama_example": "huihui_ai/llama3.1-abliterated:8b",
        "notes": "Example abliterated Llama 3.1 8B tag. Q5_K_M needs about 7 GB. Q8_0 needs about 9 GB.",
    },
    {
        "id": "llama3.1-70b-abliterated",
        "family": "Llama",
        "abliterated": True,
        "parameters": "70B",
        "quant": "Q4_K_M",
        "vram_gb": "40",
        "context_tokens": 8192,
        "ollama_example": "huihui_ai/llama3.1-abliterated:70b",
        "notes": "Needs a high-VRAM GPU or a split across two cards. Q3_K_M can fit near 32 GB with a shorter context.",
    },
    {
        "id": "qwen2.5-7b-abliterated",
        "family": "Qwen",
        "abliterated": True,
        "parameters": "7B",
        "quant": "Q4_K_M",
        "vram_gb": "6",
        "context_tokens": 16384,
        "ollama_example": "huihui_ai/qwen2.5-abliterated:7b",
        "notes": "Strong tool-use candidate at 7B. Q5_K_M is a good quality step if you have 8 GB.",
    },
    {
        "id": "qwen2.5-14b-abliterated",
        "family": "Qwen",
        "abliterated": True,
        "parameters": "14B",
        "quant": "Q4_K_M",
        "vram_gb": "10",
        "context_tokens": 16384,
        "ollama_example": "huihui_ai/qwen2.5-abliterated:14b",
        "notes": "Fits a 12 GB card at Q4_K_M. Q6_K wants about 14 GB.",
    },
    {
        "id": "qwen2.5-32b-abliterated",
        "family": "Qwen",
        "abliterated": True,
        "parameters": "32B",
        "quant": "Q4_K_M",
        "vram_gb": "20",
        "context_tokens": 16384,
        "ollama_example": "huihui_ai/qwen2.5-abliterated:32b",
        "notes": "A 24 GB GPU is the comfortable target for Q4_K_M plus context.",
    },
    {
        "id": "mistral-7b-abliterated",
        "family": "Mistral",
        "abliterated": True,
        "parameters": "7B",
        "quant": "Q4_K_M",
        "vram_gb": "6",
        "context_tokens": 8192,
        "ollama_example": "huihui_ai/mistral-abliterated:7b",
        "notes": "Fast 7B class model. Confirm the exact repository tag before pulling.",
    },
    {
        "id": "gemma2-9b-abliterated",
        "family": "Gemma",
        "abliterated": True,
        "parameters": "9B",
        "quant": "Q4_K_M",
        "vram_gb": "7",
        "context_tokens": 8192,
        "ollama_example": "huihui_ai/gemma2-abliterated:9b",
        "notes": "Q5_K_M is preferable when you have 10 GB or more.",
    },
    {
        "id": "deepseek-r1-distill-8b-abliterated",
        "family": "DeepSeek",
        "abliterated": True,
        "parameters": "8B",
        "quant": "Q4_K_M",
        "vram_gb": "6",
        "context_tokens": 16384,
        "ollama_example": "huihui_ai/deepseek-r1-abliterated:8b",
        "notes": "Reasoning distill. AI-Bot strips <think> blocks before parsing tool calls. Leave extra context for the trace.",
    },
    {
        "id": "llama3.1-8b",
        "family": "Llama",
        "abliterated": False,
        "parameters": "8B",
        "quant": "Q4_K_M",
        "vram_gb": "6",
        "context_tokens": 8192,
        "ollama_example": "llama3.1",
        "notes": "Unmodified Llama 3.1 8B. The same harness and permission layer apply.",
    },
]


def get_preset(preset_id: str) -> dict[str, Any] | None:
    for preset in PRESETS:
        if preset["id"] == preset_id:
            return preset
    return None
