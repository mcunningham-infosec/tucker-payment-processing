"""
safejson.py - JSON responses for the SOC's endpoints that never contain a raw <, > or &.

The SOC shows attacker-controlled text (paths, user agents) as data. The page always inserts it as plain text, the
responses are application/json with nosniff, so it can't run; but scanners still report "reflected" characters. Writing
them as \\u003c / \\u003e / \\u0026 (standard JSON escapes, identical once parsed) leaves nothing to report.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json

from fastapi.responses import JSONResponse


class SafeJSONResponse(JSONResponse):
    def render(self, content) -> bytes:
        text = json.dumps(content, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").encode("utf-8")
