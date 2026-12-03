# Configuration

Sightline reads environment variables first, then `.env`, then `.env.local`.
Every value is optional; the defaults run a complete local demo. `SIGHTLINE_*`
names are canonical, and the older `SOC_*` names are still accepted for paths,
detection and the legacy Ollama/OpenAI settings.

Copy `.env.example` to `.env` to start.

## Model routing

| Variable | Default | Purpose |
|---|---|---|
| `SIGHTLINE_LLM` | `auto` | `auto`, `deterministic`, or a provider name |
| `SIGHTLINE_LLM_CHAIN` | `ollama,openai,anthropic,gemini,groq,openrouter,deepseek,mistral,together,custom` | first reachable provider wins |
| `SIGHTLINE_LLM_TIMEOUT` | `60` | seconds per request |
| `SIGHTLINE_TEMPERATURE` | `0.2` | generation temperature |
| `SIGHTLINE_MAX_TOKENS` | `1200` | output cap |

`auto` follows the chain. If no provider is reachable, the deterministic rule
engine answers and records `deterministic-rules` on the incident. A provider
selected in `/settings` overrides the environment until changed.

### Ollama

| Variable | Default |
|---|---|
| `SIGHTLINE_OLLAMA_URL` | `http://127.0.0.1:11434` |
| `SIGHTLINE_OLLAMA_MODEL` | `qwen2.5:3b` |

```bash
ollama serve
ollama pull qwen2.5:3b
```

### Hosted providers

Each provider needs a key and optionally a base URL or model override. The
settings page can store these in `.env` for you.

| Provider | Key | Base URL variable | Model variable |
|---|---|---|---|
| OpenAI | `SIGHTLINE_OPENAI_API_KEY` | `SIGHTLINE_OPENAI_BASE_URL` | `SIGHTLINE_OPENAI_MODEL` |
| Anthropic | `SIGHTLINE_ANTHROPIC_API_KEY` | `SIGHTLINE_ANTHROPIC_BASE_URL` | `SIGHTLINE_ANTHROPIC_MODEL` |
| Gemini | `SIGHTLINE_GEMINI_API_KEY` | `SIGHTLINE_GEMINI_BASE_URL` | `SIGHTLINE_GEMINI_MODEL` |
| Groq | `SIGHTLINE_GROQ_API_KEY` | `SIGHTLINE_GROQ_BASE_URL` | `SIGHTLINE_GROQ_MODEL` |
| OpenRouter | `SIGHTLINE_OPENROUTER_API_KEY` | `SIGHTLINE_OPENROUTER_BASE_URL` | `SIGHTLINE_OPENROUTER_MODEL` |
| DeepSeek | `SIGHTLINE_DEEPSEEK_API_KEY` | `SIGHTLINE_DEEPSEEK_BASE_URL` | `SIGHTLINE_DEEPSEEK_MODEL` |
| Mistral | `SIGHTLINE_MISTRAL_API_KEY` | `SIGHTLINE_MISTRAL_BASE_URL` | `SIGHTLINE_MISTRAL_MODEL` |
| Together | `SIGHTLINE_TOGETHER_API_KEY` | `SIGHTLINE_TOGETHER_BASE_URL` | `SIGHTLINE_TOGETHER_MODEL` |
| Azure OpenAI | `SIGHTLINE_AZURE_API_KEY` | `SIGHTLINE_AZURE_BASE` | `SIGHTLINE_AZURE_MODEL` |
| Custom | `SIGHTLINE_CUSTOM_API_KEY` | `SIGHTLINE_CUSTOM_BASE` | `SIGHTLINE_CUSTOM_MODEL` |

Azure also reads `SIGHTLINE_AZURE_API_VERSION` (default
`2024-08-01-preview`). The custom adapter speaks the OpenAI chat-completions
protocol, so it works with vLLM, LM Studio, LiteLLM and most gateways.

The legacy bare names (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`,
`GROQ_API_KEY`, `AZURE_OPENAI_*`, `CUSTOM_LLM_*`) are still read.

### Provider commands

```bash
python -m app.cli providers
python -m app.cli providers --test openai
python -m app.cli run --backend deterministic
```

## Authentication

| Variable | Default | Purpose |
|---|---|---|
| `SIGHTLINE_AUTH` | `on` | enable passwordless login |
| `SIGHTLINE_ALLOW_SIGNUP` | `on` | allow new emails to create an account |
| `SIGHTLINE_PUBLIC_URL` | `http://127.0.0.1:8000` | used in magic links |
| `SIGHTLINE_SESSION_TTL` | `604800` | session lifetime in seconds |
| `SIGHTLINE_OTP_TTL` | `600` | magic link and code lifetime |
| `SIGHTLINE_OTP_ATTEMPTS` | `5` | wrong-code attempts before invalidation |
| `SIGHTLINE_LOGIN_WINDOW` | `600` | rate-limit window |
| `SIGHTLINE_LOGIN_RATE` | `5` | requests per window per email/IP |
| `SIGHTLINE_COOKIE_SECURE` | `off` | set `on` behind TLS |
| `SIGHTLINE_SECRET` | generated | HMAC key for tokens and sessions |

Without SMTP, sign-in messages go to the local dev mailbox at `/dev/inbox`.
Set `SIGHTLINE_DEV_MAILBOX=off` in production.

### SMTP

| Variable | Default |
|---|---|
| `SIGHTLINE_SMTP_HOST` | empty |
| `SIGHTLINE_SMTP_PORT` | `587` |
| `SIGHTLINE_SMTP_USER` | empty |
| `SIGHTLINE_SMTP_PASSWORD` | empty |
| `SIGHTLINE_SMTP_FROM` | `Sightline <no-reply@sightline.local>` |
| `SIGHTLINE_SMTP_TLS` | `on` |

When `SIGHTLINE_SMTP_HOST` is set, the dev mailbox defaults to off.

## Detection and storage

| Variable | Default | Purpose |
|---|---|---|
| `SIGHTLINE_CORRELATION_WINDOW` | `900` | seconds between alerts in one incident |
| `SIGHTLINE_DATA` | `./data` | fixtures and runtime data |
| `SIGHTLINE_REPORTS` | `./reports` | generated reports |
| `SIGHTLINE_EVIDENCE` | `./evidence` | append-only trace |
| `SIGHTLINE_DB` | `./data/sightline.db` | SQLite database |
| `SIGHTLINE_RULES` | `app/detect/rules.yaml` | rule file |
| `SIGHTLINE_ANSWER_KEY` | `app/detect/answer_key.yaml` | evaluation labels |

Point the paths at a writable volume when the install directory is read-only.

## Server

| Variable | Default |
|---|---|
| `SIGHTLINE_HOST` | `127.0.0.1` |
| `SIGHTLINE_PORT` | `8000` |

The default bind is loopback. Put a TLS reverse proxy in front of the console
before exposing it to a network.

## Writing a rule

Rules live in `app/detect/rules.yaml`. A count rule:

```yaml
- id: R-007
  title: Repeated MFA failures
  severity: high
  entity: user
  window: 300
  condition:
    type: count
    field: kind
    value: mfa_failure
    gte: 10
  mitre:
    - id: T1110
      tactic: Credential Access
      technique: Brute Force
```

Supported condition types:

- `count` - number of matching events in the window;
- `distinct` - distinct values of a field;
- `sequence` - an ordered pair (`first`, `then`).

Use `any_of` to match several field/value pairs. Keep severity at or above the
risk you are willing to defend in a report. Add a fixture event only if the
existing log set cannot exercise the rule, and update the answer key only for a
genuinely new labelled incident.

## Docker

`docker compose up --build` starts the console on port 8000 with a named volume
for data, reports and evidence. Compose keeps passwordless auth on and the dev
mailbox on for a local demo. For a throwaway environment:

```bash
SIGHTLINE_AUTH=off docker compose up --build
```

For a shared deployment, set `SIGHTLINE_AUTH=on`, configure SMTP, set
`SIGHTLINE_COOKIE_SECURE=on`, terminate TLS at a proxy and remove the dev
mailbox.

## Reset

```bash
python -m app.cli reset     # clear the database
python -m app.cli seed      # regenerate fixtures and devices
python -m app.cli run       # rebuild incidents and reports
```
