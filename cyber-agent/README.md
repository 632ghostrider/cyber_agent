# Cyber Agent

A cybersecurity AI assistant with CLI and web interfaces for file analysis, code review, log analysis, threat intelligence, and more.

## Features

- **File Analysis** – Analyze source code, binaries, archives, PDFs, packet captures, images, and config files
- **Secret Detection** – Scan files for hardcoded API keys, passwords, tokens, and credentials
- **Vulnerability Scanner** – Static analysis for SQL injection, XSS, command injection, path traversal, and more
- **Log Analysis** – Parse security logs for failed logins, brute-force attempts, and anomalies
- **IOC Extraction** – Extract IPs, domains, URLs, hashes, and CVEs from text
- **Decode Utility** – Decode base64, hex, and ROT13 encoded data
- **PCAP Analysis** – Network traffic analysis via tcpdump
- **LLM Integration** – OpenAI-compatible API (OpenAI, OpenRouter, Ollama, etc.)
- **Authorization Scoping** – Explicit authorization required before network/scan operations
- **Dual Interface** – CLI and Web UI (FastAPI)

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Configure your LLM provider
cp .env.example .env
# Edit .env with your API key and endpoint

# Run CLI mode
python run.py cli

# Run Web UI
python run.py web
# Opens at http://localhost:8000
```

## Configuration

Edit `.env` in the project root:

| Variable | Default | Description |
|---|---|---|
| `LLM_API_KEY` | – | API key for LLM provider |
| `LLM_BASE_URL` | – | Base URL (OpenAI, OpenRouter, etc.) |
| `LLM_MODEL` | `gpt-4` | Model name |
| `LLM_PROVIDER` | `openai` | Provider type |
| `OLLAMA_MODEL` | `llama3` | Ollama model fallback |
| `LLM_TIMEOUT` | `60` | API timeout in seconds |

Without an LLM configured, the agent runs in offline mode with built-in analysis tools.

## CLI Usage

```
cyber> help

Commands:
  /auth <scope>         Add authorization scope (e.g. /auth 10.0.0.0/24)
  /load <filepath>      Load and analyze a file
  /clear                Clear conversation history
  /history              Show conversation history
  /export <filepath>    Export analysis as JSON
  help                  Show this help
  quit                  Exit
```

## Web UI

```
python run.py web
```

FastAPI-based interface with file upload, chat, and authorization management.

## File Support

| Category | Formats |
|---|---|
| Code | `.py .js .ts .go .rs .c .cpp .java .rb .php` and more |
| Text/Logs | `.txt .log .csv .json .xml .yaml .yml .env` |
| Images | `.png .jpg .jpeg .gif .bmp .webp` |
| Archives | `.zip .tar .gz .bz2 .xz .rar .7z` |
| Binary | `.exe .dll .elf .so .dylib .bin .class .jar .apk` |
| PCAP | `.pcap .pcapng .cap` |
| PDF | `.pdf` |

## Security Notes

- All file analysis is local and offline-capable
- Secrets detected in uploaded files are redacted in output
- Network operations require explicit `/auth` scope authorization
- Archives are extracted safely with path traversal protection
- The agent enforces ethical use rules and blocks unauthorized offensive requests

## Project Structure

```
cyber-agent/
├── agent/
│   ├── core.py             # Agent logic & orchestration
│   ├── file_analyzer.py     # File classification, validation, secret scanning
│   ├── rules.py             # System prompt & tool definitions
│   └── tools.py             # Analysis tools (code, log, pcap, decode, IOC)
├── web/
│   ├── app.py               # FastAPI web application
│   └── templates/           # HTML templates
├── uploads/                 # Uploaded file storage
├── cli.py                   # CLI entry point
├── config.py                # Configuration loader
├── run.py                   # Launcher (cli | web)
└── requirements.txt         # Python dependencies
```

## License

MIT
