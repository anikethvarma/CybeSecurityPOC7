import json
from pathlib import Path
from typing import Any, Dict

from .settings import settings

SETTINGS_PATH = Path("pyapp/data/runtime_settings.json")
ALLOWED_KEYS = {
    "ollama_endpoint",
    "ollama_model",
    "embedding_model",
    "llm_trigger_score",
    "llm_max_ratio",
}


def load_runtime_settings() -> Dict[str, Any]:
    if not SETTINGS_PATH.exists():
        return {}
    try:
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_runtime_settings(data: Dict[str, Any]) -> None:
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SETTINGS_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")


def update_runtime_settings(patch: Dict[str, Any]) -> Dict[str, Any]:
    current = load_runtime_settings()
    cleaned = {key: current.get(key) for key in ALLOWED_KEYS if key in current}
    for key, value in patch.items():
        if key not in ALLOWED_KEYS:
            continue
        cleaned[key] = value
    save_runtime_settings(cleaned)
    return get_effective_settings()


def get_effective_settings() -> Dict[str, Any]:
    base = {
        "ollama_endpoint": settings.llm_endpoint,
        "ollama_model": settings.llm_model,
        "embedding_model": settings.embedding_model,
        "llm_trigger_score": settings.llm_trigger_score,
        "llm_max_ratio": settings.llm_max_ratio,
    }
    overrides = load_runtime_settings()
    for key, value in overrides.items():
        if key not in ALLOWED_KEYS:
            continue
        if value is None or value == "":
            continue
        base[key] = value
    return base
