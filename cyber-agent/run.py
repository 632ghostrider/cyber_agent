#!/usr/bin/env python3
"""Cyber Agent - Cybersecurity AI Assistant

Usage:
  python run.py cli          Start CLI mode
  python run.py web          Start Web UI (default: http://localhost:8000)
  python run.py cli --help   CLI help
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    if len(sys.argv) < 2 or sys.argv[1] == "cli":
        from cli import main as cli_main
        cli_main()
    elif sys.argv[1] == "web":
        import uvicorn
        port = int(os.getenv("PORT", "8000"))
        print(f" Cyber Agent Web UI: http://localhost:{port}")
        uvicorn.run("web.app:app", host="0.0.0.0", port=port, reload=False)
    else:
        print("Usage: python run.py [cli|web]")
        sys.exit(1)


if __name__ == "__main__":
    main()
