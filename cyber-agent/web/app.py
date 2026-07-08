import os
import json
import uuid
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

from agent.core import CyberAgent
from agent.file_analyzer import save_upload
from config import LLM_API_KEY, LLM_BASE_URL, LLM_TIMEOUT, STORAGE_PATH, ALLOWED_EXTENSIONS

app = FastAPI(title="Cyber Agent", version="1.0")
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))

agent = CyberAgent()
if LLM_API_KEY:
    try:
        from openai import OpenAI
        kwargs = {"api_key": LLM_API_KEY, "timeout": LLM_TIMEOUT}
        if LLM_BASE_URL:
            kwargs["base_url"] = LLM_BASE_URL
        agent.llm = OpenAI(**kwargs)
    except Exception:
        pass

os.makedirs(STORAGE_PATH, exist_ok=True)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.post("/chat")
async def chat(message: str = Form(""), files: list[UploadFile] = File(None)):
    uploaded = []
    if files:
        for f in files:
            if f.filename:
                data = await f.read()
                ext = Path(f.filename).suffix.lower()
                allowed = {e for exts in ALLOWED_EXTENSIONS.values() for e in exts}
                if ext not in allowed:
                    uploaded.append({
                        "error": f"Extension '{ext}' not allowed",
                        "original_name": f.filename,
                    })
                    continue
                info = save_upload(data, f.filename)
                uploaded.append(info)

    response = agent.process_message(message, files=[
        {"data": open(u["stored_path"], "rb").read(), "name": u["original_name"]}
        for u in uploaded if "stored_path" in u
    ])

    return JSONResponse({
        "response": response,
        "files": uploaded,
        "needs_auth": len(agent.authorized_scopes) == 0
        and any(kw in message.lower() for kw in ["scan", "exploit", "attack", "hack", "recon"]),
    })


@app.post("/authorize")
async def authorize(scope: str = Form(...)):
    agent.add_authorization(scope)
    return JSONResponse({"status": "ok", "scopes": agent.authorized_scopes})


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "llm_connected": agent.llm is not None,
        "authorized_scopes": agent.authorized_scopes,
    }
