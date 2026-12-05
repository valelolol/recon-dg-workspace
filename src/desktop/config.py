"""Configuration file for the desktop app.

Persists the optional OpenAI-compatible model endpoint settings and the
server port to the user data directory. The config is plain JSON so it can be
edited by hand or read by the app.

Default config:
    {
        "model": {"enabled": false, "base_url": "", "api_key": ""},
        "port": 8000,
    }

The model settings point at an OpenAI-compatible endpoint (e.g. a local
llama.cpp / llama-swap server). When ``enabled`` is true and ``base_url``
is set (``api_key`` is optional — local endpoints commonly require no
authentication), the app starts the dashboard with the model backend
active; otherwise the grounded deterministic explanations are used. No model
is bundled.
"""

from __future__ import annotations

import json
import os
import platform

_DEFAULT_CONFIG = {
    "model": {
        "enabled": False,
        "base_url": "",
        "api_key": "",
    },
    "port": 8000,
}


def _config_dir() -> str:
    """The user data directory for RECON-DG (per-platform)."""
    if platform.system() == "Windows":
        base = os.environ.get(
            "LOCALAPPDATA",
            os.path.join(os.path.expanduser("~"), "AppData", "Local"),
        )
    else:
        base = os.environ.get(
            "XDG_DATA_HOME",
            os.path.join(os.path.expanduser("~"), ".local", "share"),
        )
    return os.path.join(base, "recon-dg")


def config_path() -> str:
    return os.path.join(_config_dir(), "config.json")


def log_path() -> str:
    """Path to the app's log file (in the user data directory)."""
    return os.path.join(_config_dir(), "recon-dg.log")


def load_config() -> dict:
    """Load the config, merging over the defaults (missing keys get defaults)."""
    cfg = json.loads(json.dumps(_DEFAULT_CONFIG))
    path = config_path()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return cfg
    if not isinstance(data, dict):
        return cfg
    # Merge model sub-dict.
    model = data.get("model")
    if isinstance(model, dict):
        cfg["model"].update(model)
    if "port" in data and isinstance(data["port"], int):
        cfg["port"] = data["port"]
    return cfg


def save_config(cfg: dict) -> str:
    """Write the config to disk. Returns the config path."""
    path = config_path()
    os.makedirs(_config_dir(), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    return path


def apply_model_env(cfg: dict) -> None:
    """Set the OpenAI-compatible environment variables the dashboard reads.

    The dashboard (and the explanation layer) read ``OPENAI_BASE_URL`` and
    ``OPENAI_API_KEY``. The API key is never echoed to the client.
    """
    model = cfg.get("model") or {}
    base_url = str(model.get("base_url") or "").strip()
    api_key = str(model.get("api_key") or "").strip()
    if model.get("enabled") and base_url:
        os.environ["OPENAI_BASE_URL"] = base_url
        if api_key:
            os.environ["OPENAI_API_KEY"] = api_key
        else:
            # No key configured: clear any stale one (it is optional).
            os.environ.pop("OPENAI_API_KEY", None)
    else:
        os.environ.pop("OPENAI_BASE_URL", None)
        os.environ.pop("OPENAI_API_KEY", None)
