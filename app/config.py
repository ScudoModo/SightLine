"""Sightline configuration.

Environment first, with a tiny .env loader so a fresh clone behaves the same on
Windows, macOS and Linux. ``SIGHTLINE_*`` names are canonical; the older
``SOC_*`` names keep working so existing deployments upgrade in place.
"""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

APP_NAME = "Sightline"
APP_TAGLINE = "See the attack before it spreads."
BASE_DIR = Path(os.environ.get("SIGHTLINE_HOME") or os.environ.get("SOC_HOME") or Path(__file__).resolve().parent.parent)


def _load_dotenv(path: Path) -> None:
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
_load_dotenv(BASE_DIR / ".env.local")


def env(*names: str, default: str = "") -> str:
    for name in names:
        value = os.environ.get(name)
        if value not in (None, ""):
            return value
    return default


def env_bool(*names: str, default: bool = False) -> bool:
    value = env(*names, default="1" if default else "0").strip().lower()
    return value not in {"0", "false", "no", "off"}


def env_int(*names: str, default: int) -> int:
    try:
        return int(env(*names, default=str(default)))
    except ValueError:
        return default


def env_float(*names: str, default: float) -> float:
    try:
        return float(env(*names, default=str(default)))
    except ValueError:
        return default


DATA_DIR = Path(env("SIGHTLINE_DATA", "SOC_DATA", default=str(BASE_DIR / "data")))
FIXTURE_DIR = DATA_DIR / "fixtures"
REPORTS_DIR = Path(env("SIGHTLINE_REPORTS", "SOC_REPORTS", default=str(BASE_DIR / "reports")))
EVIDENCE_DIR = Path(env("SIGHTLINE_EVIDENCE", "SOC_EVIDENCE", default=str(BASE_DIR / "evidence")))
RULES_PATH = Path(env("SIGHTLINE_RULES", "SOC_RULES", default=str(BASE_DIR / "app" / "detect" / "rules.yaml")))
ANSWER_KEY_PATH = Path(env("SIGHTLINE_ANSWER_KEY", "SOC_ANSWER_KEY", default=str(BASE_DIR / "app" / "detect" / "answer_key.yaml")))
DB_PATH = Path(env("SIGHTLINE_DB", "SOC_DB", default=str(DATA_DIR / "sightline.db")))

for _directory in (DATA_DIR, FIXTURE_DIR, REPORTS_DIR, EVIDENCE_DIR):
    _directory.mkdir(parents=True, exist_ok=True)


def _secret() -> str:
    supplied = env("SIGHTLINE_SECRET", "SOC_SECRET")
    if supplied:
        return supplied
    path = DATA_DIR / "secret.key"
    if path.is_file():
        return path.read_text(encoding="utf-8").strip()
    value = secrets.token_urlsafe(48)
    path.write_text(value, encoding="utf-8")
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:  # Windows ACLs are handled by the user profile
        pass
    return value


SECRET_KEY = _secret()
PUBLIC_URL = env("SIGHTLINE_PUBLIC_URL", "SOC_PUBLIC_URL", default="http://127.0.0.1:8000").rstrip("/")

# ---------------------------------------------------------------- auth
AUTH_ENABLED = env_bool("SIGHTLINE_AUTH", "SOC_AUTH", default=True)
SESSION_TTL = env_int("SIGHTLINE_SESSION_TTL", default=7 * 24 * 3600)
OTP_TTL = env_int("SIGHTLINE_OTP_TTL", default=10 * 60)
OTP_MAX_ATTEMPTS = env_int("SIGHTLINE_OTP_ATTEMPTS", default=5)
LOGIN_RATE_WINDOW = env_int("SIGHTLINE_LOGIN_WINDOW", default=600)
LOGIN_RATE_MAX = env_int("SIGHTLINE_LOGIN_RATE", default=5)
COOKIE_NAME = "sightline_session"
COOKIE_SECURE = env_bool("SIGHTLINE_COOKIE_SECURE", default=False)
ALLOW_SIGNUP = env_bool("SIGHTLINE_ALLOW_SIGNUP", default=True)

# SMTP is optional. Without it, the app uses a local dev mailbox (never in prod).
SMTP_HOST = env("SIGHTLINE_SMTP_HOST", "SMTP_HOST")
SMTP_PORT = env_int("SIGHTLINE_SMTP_PORT", "SMTP_PORT", default=587)
SMTP_USER = env("SIGHTLINE_SMTP_USER", "SMTP_USER")
SMTP_PASSWORD = env("SIGHTLINE_SMTP_PASSWORD", "SMTP_PASSWORD")
SMTP_FROM = env("SIGHTLINE_SMTP_FROM", "SMTP_FROM", default="Sightline <no-reply@sightline.local>")
SMTP_TLS = env_bool("SIGHTLINE_SMTP_TLS", default=True)
DEV_MAILBOX = env_bool("SIGHTLINE_DEV_MAILBOX", default=not bool(SMTP_HOST))
DEV_MAILBOX_PRIVATE = env_bool("SIGHTLINE_DEV_MAILBOX_PRIVATE", default=False)

# ---------------------------------------------------------------- models
LLM_BACKEND = env("SIGHTLINE_LLM", "SOC_LLM", default="auto")  # auto | provider | deterministic
OLLAMA_URL = env("SIGHTLINE_OLLAMA_URL", "OLLAMA_URL", default="http://127.0.0.1:11434").rstrip("/")
OLLAMA_MODEL = env("SIGHTLINE_OLLAMA_MODEL", "SOC_MODEL", default="qwen2.5:3b")
LLM_TIMEOUT = env_float("SIGHTLINE_LLM_TIMEOUT", "SOC_LLM_TIMEOUT", default=60)
LLM_TEMPERATURE = env_float("SIGHTLINE_TEMPERATURE", "SOC_TEMPERATURE", default=0.2)
LLM_MAX_TOKENS = env_int("SIGHTLINE_MAX_TOKENS", default=1200)
LLM_CHAIN = env(
    "SIGHTLINE_LLM_CHAIN",
    default="ollama,openai,anthropic,gemini,groq,openrouter,deepseek,mistral,together,custom",
)

OPENAI_BASE_URL = env("SIGHTLINE_OPENAI_BASE_URL", "OPENAI_BASE_URL", default="https://api.openai.com/v1").rstrip("/")
OPENAI_API_KEY = env("SIGHTLINE_OPENAI_API_KEY", "OPENAI_API_KEY")
OPENAI_MODEL = env("SIGHTLINE_OPENAI_MODEL", "OPENAI_MODEL", default="gpt-4o-mini")

PROVIDERS: dict[str, dict] = {
    "ollama": {
        "label": "Ollama", "kind": "ollama", "local": True,
        "base": OLLAMA_URL, "model": OLLAMA_MODEL, "key_env": (),
        "hint": "Runs on this machine. No key, no data leaves the host.",
    },
    "openai": {
        "label": "OpenAI", "kind": "openai", "local": False,
        "base": OPENAI_BASE_URL, "model": OPENAI_MODEL,
        "key_env": ("SIGHTLINE_OPENAI_API_KEY", "OPENAI_API_KEY"), "hint": "GPT-4o family through the official API.",
    },
    "anthropic": {
        "label": "Anthropic", "kind": "anthropic", "local": False,
        "base": env("SIGHTLINE_ANTHROPIC_BASE_URL", "ANTHROPIC_BASE_URL", default="https://api.anthropic.com/v1").rstrip("/"),
        "model": env("SIGHTLINE_ANTHROPIC_MODEL", "ANTHROPIC_MODEL", default="claude-3-5-sonnet-latest"),
        "key_env": ("SIGHTLINE_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY"), "hint": "Claude models, native Messages API.",
    },
    "gemini": {
        "label": "Google Gemini", "kind": "gemini", "local": False,
        "base": env("SIGHTLINE_GEMINI_BASE_URL", "GEMINI_BASE_URL", default="https://generativelanguage.googleapis.com/v1beta").rstrip("/"),
        "model": env("SIGHTLINE_GEMINI_MODEL", "GEMINI_MODEL", default="gemini-1.5-flash"),
        "key_env": ("SIGHTLINE_GEMINI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"), "hint": "Gemini Flash or Pro.",
    },
    "groq": {
        "label": "Groq", "kind": "openai", "local": False,
        "base": env("SIGHTLINE_GROQ_BASE_URL", "GROQ_BASE_URL", default="https://api.groq.com/openai/v1").rstrip("/"),
        "model": env("SIGHTLINE_GROQ_MODEL", "GROQ_MODEL", default="llama-3.3-70b-versatile"),
        "key_env": ("SIGHTLINE_GROQ_API_KEY", "GROQ_API_KEY"), "hint": "Very low-latency Llama and Mixtral.",
    },
    "openrouter": {
        "label": "OpenRouter", "kind": "openai", "local": False,
        "base": env("SIGHTLINE_OPENROUTER_BASE_URL", "OPENROUTER_BASE_URL", default="https://openrouter.ai/api/v1").rstrip("/"),
        "model": env("SIGHTLINE_OPENROUTER_MODEL", "OPENROUTER_MODEL", default="anthropic/claude-3.5-sonnet"),
        "key_env": ("SIGHTLINE_OPENROUTER_API_KEY", "OPENROUTER_API_KEY"), "hint": "One key, most frontier models.",
    },
    "deepseek": {
        "label": "DeepSeek", "kind": "openai", "local": False,
        "base": env("SIGHTLINE_DEEPSEEK_BASE_URL", "DEEPSEEK_BASE_URL", default="https://api.deepseek.com/v1").rstrip("/"),
        "model": env("SIGHTLINE_DEEPSEEK_MODEL", "DEEPSEEK_MODEL", default="deepseek-chat"),
        "key_env": ("SIGHTLINE_DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY"), "hint": "Low-cost reasoning and chat models.",
    },
    "mistral": {
        "label": "Mistral", "kind": "openai", "local": False,
        "base": env("SIGHTLINE_MISTRAL_BASE_URL", "MISTRAL_BASE_URL", default="https://api.mistral.ai/v1").rstrip("/"),
        "model": env("SIGHTLINE_MISTRAL_MODEL", "MISTRAL_MODEL", default="mistral-large-latest"),
        "key_env": ("SIGHTLINE_MISTRAL_API_KEY", "MISTRAL_API_KEY"), "hint": "European-hosted frontier models.",
    },
    "together": {
        "label": "Together", "kind": "openai", "local": False,
        "base": env("SIGHTLINE_TOGETHER_BASE_URL", "TOGETHER_BASE_URL", default="https://api.together.xyz/v1").rstrip("/"),
        "model": env("SIGHTLINE_TOGETHER_MODEL", "TOGETHER_MODEL", default="meta-llama/Llama-3.3-70B-Instruct-Turbo"),
        "key_env": ("SIGHTLINE_TOGETHER_API_KEY", "TOGETHER_API_KEY"), "hint": "Open-weight models at scale.",
    },
    "azure": {
        "label": "Azure OpenAI", "kind": "azure", "local": False,
        "base": env("SIGHTLINE_AZURE_BASE", "AZURE_OPENAI_ENDPOINT", default="").rstrip("/"),
        "model": env("SIGHTLINE_AZURE_MODEL", "AZURE_OPENAI_DEPLOYMENT", default="gpt-4o-mini"),
        "key_env": ("SIGHTLINE_AZURE_API_KEY", "AZURE_OPENAI_API_KEY"), "hint": "Enterprise deployment, your tenant.",
    },
    "custom": {
        "label": "Custom endpoint", "kind": "openai", "local": False,
        "base": env("SIGHTLINE_CUSTOM_BASE", "CUSTOM_LLM_BASE_URL", default="").rstrip("/"),
        "model": env("SIGHTLINE_CUSTOM_MODEL", "CUSTOM_LLM_MODEL", default="local-model"),
        "key_env": ("SIGHTLINE_CUSTOM_API_KEY", "CUSTOM_LLM_API_KEY", "OPENAI_API_KEY"), "hint": "vLLM, LM Studio, LiteLLM or any OpenAI-compatible server.",
    },
}


def update_provider(name: str, *, base: str | None = None, model: str | None = None) -> None:
    """Apply a runtime provider override chosen in the UI."""
    spec = PROVIDERS.get(name)
    if not spec:
        return
    if base:
        spec["base"] = base.rstrip("/")
    if model:
        spec["model"] = model


def save_env(updates: dict[str, str]) -> Path:
    """Persist non-empty values to .env with owner-only permissions.

    Used by the Settings page so a key entered in the browser survives a
    restart. The value is never logged or returned to the client.
    """
    path = BASE_DIR / ".env"
    existing: list[str] = []
    if path.is_file():
        existing = path.read_text(encoding="utf-8", errors="replace").splitlines()
    keys = set(updates)
    output = []
    for line in existing:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in keys:
                continue
        output.append(line)
    for key, value in updates.items():
        if value:
            os.environ[key] = value
            output.append(f"{key}={value}")
    path.write_text("\n".join(output).rstrip() + "\n", encoding="utf-8")
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return path


def provider_key(name: str) -> str:
    spec = PROVIDERS.get(name, {})
    for key_name in spec.get("key_env", ()):
        value = os.environ.get(key_name, "")
        if value:
            return value
    return ""


def provider_configured(name: str) -> bool:
    if name == "ollama":
        return True  # reachability is checked separately
    spec = PROVIDERS.get(name)
    if not spec:
        return False
    if not spec.get("base"):
        return False
    if name == "custom":
        return True
    return bool(provider_key(name))


def provider_env_names(name: str) -> tuple[str, str]:
    """Environment keys used to persist a provider's base URL and model."""
    if name == "ollama":
        return "SIGHTLINE_OLLAMA_URL", "SIGHTLINE_OLLAMA_MODEL"
    if name == "azure":
        return "SIGHTLINE_AZURE_BASE", "SIGHTLINE_AZURE_MODEL"
    if name == "custom":
        return "SIGHTLINE_CUSTOM_BASE", "SIGHTLINE_CUSTOM_MODEL"
    prefix = f"SIGHTLINE_{name.upper()}"
    return f"{prefix}_BASE_URL", f"{prefix}_MODEL"


def provider_status() -> list[dict]:
    """Public provider list. Keys are never returned, only a masked hint."""
    items = []
    for name, spec in PROVIDERS.items():
        key = provider_key(name)
        items.append(
            {
                "name": name,
                "label": spec["label"],
                "kind": spec["kind"],
                "local": spec["local"],
                "model": spec["model"],
                "base": spec["base"],
                "configured": provider_configured(name),
                "key_hint": (key[:4] + "…" + key[-4:]) if len(key) >= 12 else ("set" if key else ""),
                "hint": spec["hint"],
            }
        )
    return items


# ---------------------------------------------------------------- detection / server
CORRELATION_WINDOW_SECONDS = env_int("SIGHTLINE_CORRELATION_WINDOW", "SOC_CORRELATION_WINDOW", default=900)
HOST = env("SIGHTLINE_HOST", "SOC_HOST", default="127.0.0.1")
PORT = env_int("SIGHTLINE_PORT", "SOC_PORT", default=8000)
DEMO_MODE = env_bool("SIGHTLINE_DEMO", default=False)


def public_settings() -> dict:
    """Everything safe to render. Never includes secrets."""
    from . import __version__

    return {
        "app": APP_NAME,
        "tagline": APP_TAGLINE,
        "version": __version__,
        "llm_backend": LLM_BACKEND,
        "llm_chain": LLM_CHAIN,
        "ollama_url": OLLAMA_URL,
        "ollama_model": OLLAMA_MODEL,
        "llm_timeout": LLM_TIMEOUT,
        "temperature": LLM_TEMPERATURE,
        "max_tokens": LLM_MAX_TOKENS,
        "openai_configured": bool(OPENAI_API_KEY),
        "openai_base_url": OPENAI_BASE_URL,
        "openai_model": OPENAI_MODEL,
        "providers": provider_status(),
        "auth_enabled": AUTH_ENABLED,
        "allow_signup": ALLOW_SIGNUP,
        "dev_mailbox": DEV_MAILBOX,
        "smtp_configured": bool(SMTP_HOST),
        "session_ttl_hours": round(SESSION_TTL / 3600, 1),
        "otp_ttl_minutes": round(OTP_TTL / 60, 1),
        "public_url": PUBLIC_URL,
        "correlation_window": CORRELATION_WINDOW_SECONDS,
        "database": str(DB_PATH),
        "data_dir": str(DATA_DIR),
        "reports_dir": str(REPORTS_DIR),
        "evidence_dir": str(EVIDENCE_DIR),
        "rules": str(RULES_PATH),
        "answer_key": str(ANSWER_KEY_PATH),
        "demo_mode": DEMO_MODE,
    }
