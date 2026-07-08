import sys
import json
from pathlib import Path

from agent.core import CyberAgent
from agent.file_analyzer import save_upload
from config import LLM_API_KEY, LLM_BASE_URL, LLM_TIMEOUT


def print_banner():
    banner = """
╔══════════════════════════════════════════╗
║        CYBER AGENT v1.0                  ║
║  Cybersecurity Analysis & Assist         ║
║  Type 'help' for commands                ║
║  Type 'quit' to exit                     ║
╚══════════════════════════════════════════╝
"""
    print(banner)


def print_help():
    print("""
Commands:
  /auth <scope>         Add authorization scope (e.g. /auth 10.0.0.0/24)
  /load <filepath>      Load and analyze a file
  /clear                Clear conversation history
  /history              Show conversation history
  /export <filepath>    Export analysis as JSON
  help                  Show this help
  quit                  Exit

You can also just type your question or analysis request directly.
""")


def main():
    print_banner()
    agent = CyberAgent()

    if LLM_API_KEY:
        try:
            from openai import OpenAI
            kwargs = {"api_key": LLM_API_KEY, "timeout": LLM_TIMEOUT}
            if LLM_BASE_URL:
                kwargs["base_url"] = LLM_BASE_URL
            agent.llm = OpenAI(**kwargs)
            print(" [LLM connected]\n")
        except Exception as e:
            print(f" [LLM init failed: {e}]\n")

    while True:
        try:
            text = input("cyber> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            break

        if not text:
            continue

        if text == "quit":
            print("Goodbye.")
            break
        elif text == "help":
            print_help()
            continue
        elif text == "/clear":
            agent.conversation_history = []
            print("History cleared.\n")
            continue
        elif text == "/history":
            for msg in agent.conversation_history[-10:]:
                role = msg["role"].upper()
                content = msg["content"][:200]
                print(f"[{role}] {content}...\n")
            continue
        elif text.startswith("/auth "):
            scope = text[6:].strip()
            agent.add_authorization(scope)
            print(f" Authorization scope added: {scope}\n")
            continue
        elif text.startswith("/load "):
            path = text[6:].strip()
            p = Path(path)
            if not p.exists():
                print(f" File not found: {path}\n")
                continue
            data = p.read_bytes()
            info = save_upload(data, p.name)
            print(f" File loaded: {p.name}")
            print(f" Category: {info.get('category', 'unknown')}")
            print(f" SHA256: {info.get('hash_sha256', '')[:32]}...")
            if info.get("warnings"):
                for w in info["warnings"]:
                    print(f" [!] {w}")
            files = [{"data": data, "name": p.name}]
            response = agent.process_message(f"Analyze this file: {p.name}", files=files)
            print(f"\n{response}\n")
            continue
        elif text.startswith("/export "):
            path = text[8:].strip()
            export = {
                "timestamp": __import__("datetime").datetime.now().isoformat(),
                "history": agent.conversation_history,
            }
            with open(path, "w") as f:
                json.dump(export, f, indent=2, default=str)
            print(f" Exported to {path}\n")
            continue

        response = agent.process_message(text)
        print(f"\n{response}\n")
