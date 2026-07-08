import json

from config import LLM_MODEL
from agent.rules import SYSTEM_PROMPT
from agent.file_analyzer import scan_for_secrets, save_upload
from agent.tools import (
    analyze_code, analyze_log, analyze_pcap_text,
    decode_data, extract_iocs,
)


class CyberAgent:
    def __init__(self, llm=None):
        self.llm = llm
        self.conversation_history = []
        self.system_prompt = SYSTEM_PROMPT
        self.authorized_scopes = []

    def add_authorization(self, scope: str):
        self.authorized_scopes.append(scope)

    def check_authorization(self, target: str) -> bool:
        if not self.authorized_scopes:
            return False
        for scope in self.authorized_scopes:
            if scope in target or target in scope:
                return True
        return False

    def process_message(self, message: str, files: list[dict] = None) -> str:
        files = files or []
        context = []
        file_results = []

        for f in files:
            result = self._process_upload(f)
            file_results.append(result)
            context.append(f"[File: {result['original_name']}] {json.dumps(result, indent=2)}")

        if context:
            enriched = (
                f"{message}\n\n---\n"
                f"[Uploaded Files Summary]\n" + "\n".join(context) + "\n---\n"
                f"Analyze the above files as part of your response. "
                f"Be concise, technical, and practical."
            )
        else:
            enriched = message

        self.conversation_history.append({"role": "user", "content": enriched})

        if self.llm:
            response = self._query_llm(enriched)
        else:
            response = self._fallback_response(message, file_results)

        self.conversation_history.append({"role": "assistant", "content": response})
        return response

    def _process_upload(self, file_info: dict) -> dict:
        data = file_info["data"]
        name = file_info["name"]

        info = save_upload(data, name)
        result = {
            "original_name": name,
            "size_bytes": info.get("size_bytes", 0),
            "category": info.get("category", "unknown"),
            "hash_sha256": info.get("hash_sha256", ""),
            "stored_path": info.get("stored_path", ""),
            "warnings": info.get("warnings", []),
        }

        if info.get("secrets"):
            result["secrets_found"] = [
                {"type": s["type"], "location": f"offset {s['position']}"}
                for s in info["secrets"]
            ]

        cat = info.get("category", "unknown")
        try:
            if cat == "code":
                tool_result = analyze_code(result["stored_path"])
                result["analysis"] = {
                    "lines": tool_result.get("lines"),
                    "findings": tool_result.get("findings", []),
                    "secrets_in_code": tool_result.get("secrets", []),
                }
            elif cat == "text" or cat == "config":
                text = data.decode("utf-8", errors="replace")
                result["analysis"] = {
                    "iocs": extract_iocs(text),
                    "secrets": scan_for_secrets(data),
                }
            elif cat == "pcap":
                pcap_result = {"note": "PCAP analysis requires tcpdump"}
                try:
                    from agent.tools import analyze_pcap_text
                    pcap_result = analyze_pcap_text(result["stored_path"])
                except ImportError:
                    pass
                result["analysis"] = pcap_result
        except Exception as e:
            result["analysis_error"] = str(e)

        return result

    def _query_llm(self, prompt: str) -> str:
        try:
            messages = [{"role": "system", "content": self.system_prompt}]
            for msg in self.conversation_history[-10:]:
                messages.append(msg)

            if self.llm.__class__.__name__ == "OpenAI":
                resp = self.llm.chat.completions.create(
                    model=LLM_MODEL, messages=messages, temperature=0.3, max_tokens=2000,
                )
                return resp.choices[0].message.content
            return "[LLM response placeholder - configure API key]"
        except Exception as e:
            return f"[LLM Error: {e}]"

    def _fallback_response(self, message: str, file_results: list[dict]) -> str:
        parts = ["## Analysis Results\n"]

        if file_results:
            for fr in file_results:
                parts.append(f"### File: {fr['original_name']}")
                parts.append(f"- Category: {fr['category']}")
                parts.append(f"- Size: {fr['size_bytes']} bytes")
                parts.append(f"- SHA256: `{fr['hash_sha256'][:16]}...`")
                if fr.get("warnings"):
                    parts.append("- Warnings:")
                    for w in fr["warnings"]:
                        parts.append(f"  - {w}")
                if fr.get("secrets_found"):
                    parts.append("- Secrets detected (redacted):")
                    for s in fr["secrets_found"]:
                        parts.append(f"  - {s['type']}")
                if fr.get("analysis"):
                    parts.append(f"- Analysis: ```json\n{json.dumps(fr['analysis'], indent=2)}\n```")
                parts.append("")

        msg_lower = message.lower()
        if any(kw in msg_lower for kw in ["code", "vulnerability", "vuln", "exploit", "cve"]):
            parts.append("> Code analysis requested. Provide the source file or paste code for review.")
        elif any(kw in msg_lower for kw in ["log", "auth", "failed", "error"]):
            parts.append("> Log analysis requested. Upload log files for detailed analysis.")
        elif any(kw in msg_lower for kw in ["scan", "port", "network", "recon"]):
            parts.append("> ⚠️ Network operations require explicit authorization. Define your scope first.")
        elif any(kw in msg_lower for kw in ["decode", "base64", "hex", "encrypt"]):
            parts.append("> Use the decode tool: provide encoded data to decode.")
        elif any(kw in msg_lower for kw in ["ioc", "indicator", "threat"]):
            parts.append("> IOC extraction ready. Provide logs or reports for analysis.")

        parts.append("---")
        parts.append("*Assumptions & Risks:*")
        parts.append("- All analysis is based on provided materials only")
        parts.append("- Verify findings in a controlled environment before any action")
        parts.append("- Ensure you have proper authorization for any target systems")
        parts.append("- This assistant does not execute code or connect to external systems")

        return "\n".join(parts)
