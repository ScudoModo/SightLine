"""Central configuration.

Values are read from the environment, with a small built-in ``.env`` loader so
the project runs the same way on Linux, macOS and Windows without extra
dependencies.
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(os.environ.get("SOC_HOME", Path(__file__).resolve().parent.parent))


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader: KEY=VALUE lines, '#' comments, quoted values."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv(BASE_DIR / ".env")

DATA_DIR = Path(os.environ.get("SOC_DATA", BASE_DIR / "data"))
FIXTURE_DIR = DATA_DIR / "fixtures"
REPORTS_DIR = Path(os.environ.get("SOC_REPORTS", BASE_DIR / "reports"))
EVIDENCE_DIR = Path(os.environ.get("SOC_EVIDENCE", BASE_DIR / "evidence"))
RULES_PATH = Path(os.environ.get("SOC_RULES", BASE_DIR / "app" / "detect" / "rules.yaml"))
ANSWER_KEY_PATH = Path(os.environ.get("SOC_ANSWER_KEY", BASE_DIR / "app" / "detect" / "answer_key.yaml"))
DB_PATH = Path(os.environ.get("SOC_DB", DATA_DIR / "soc.db"))

# LLM
LLM_BACKEND = os.environ.get("SOC_LLM", "auto")  # auto | ollama | openai | deterministic
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("SOC_MODEL", "qwen2.5:3b")
LLM_TIMEOUT = float(os.environ.get("SOC_LLM_TIMEOUT", "120"))
LLM_TEMPERATURE = float(os.environ.get("SOC_TEMPERATURE", "0.2"))

# Any OpenAI-compatible endpoint (LM Studio, vLLM, Groq, OpenAI, ...)
OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
OPENAI_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")

# Correlation
CORRELATION_WINDOW_SECONDS = int(os.environ.get("SOC_CORRELATION_WINDOW", "900"))

# Server
HOST = os.environ.get("SOC_HOST", "127.0.0.1")
PORT = int(os.environ.get("SOC_PORT", "8000"))

for _d in (DATA_DIR, FIXTURE_DIR, REPORTS_DIR, EVIDENCE_DIR):
    _d.mkdir(parents=True, exist_ok=True)


def public_settings() -> dict:
    """Settings safe to show in the UI: never includes secrets."""
    return {
        "version": __import__("app").__version__,
        "llm_backend": LLM_BACKEND,
        "ollama_url": OLLAMA_URL,
        "ollama_model": OLLAMA_MODEL,
        "llm_timeout": LLM_TIMEOUT,
        "temperature": LLM_TEMPERATURE,
        "openai_configured": bool(OPENAI_API_KEY),
        "openai_base_url": OPENAI_BASE_URL,
        "openai_model": OPENAI_MODEL,
        "correlation_window": CORRELATION_WINDOW_SECONDS,
        "database": str(DB_PATH),
        "data_dir": str(DATA_DIR),
        "reports_dir": str(REPORTS_DIR),
        "evidence_dir": str(EVIDENCE_DIR),
        "rules": str(RULES_PATH),
        "answer_key": str(ANSWER_KEY_PATH),
    }
