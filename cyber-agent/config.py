import os
from pathlib import Path


_dotenv = Path(__file__).parent / ".env"
if _dotenv.exists():
    for line in _dotenv.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "openai")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4")
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "")
LLM_TIMEOUT = int(os.getenv("LLM_TIMEOUT", "60"))
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3")

MAX_UPLOAD_SIZE_MB = 50
ALLOWED_EXTENSIONS = {
    "image": {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"},
    "text": {
        ".txt", ".log", ".md", ".json", ".xml", ".yaml", ".yml",
        ".csv", ".ini", ".cfg", ".conf", ".env", ".toml",
    },
    "code": {
        ".py", ".js", ".ts", ".go", ".rs", ".c", ".cpp", ".h", ".hpp",
        ".java", ".rb", ".php", ".pl", ".sh", ".bash", ".zsh",
        ".ps1", ".bat", ".kt", ".swift", ".scala", ".lua", ".r",
        ".sql", ".asm", ".s", ".wasm",
    },
    "config": {".dockerfile", ".yml", ".yaml", ".json", ".toml", ".ini"},
    "archive": {".zip", ".tar", ".gz", ".bz2", ".xz", ".rar", ".7z"},
    "binary": {".exe", ".dll", ".elf", ".so", ".dylib", ".bin", ".class", ".jar", ".apk", ".dex"},
    "pcap": {".pcap", ".pcapng", ".cap"},
    "pdf": {".pdf"},
}
STORAGE_PATH = os.path.join(os.path.dirname(__file__), "uploads")
