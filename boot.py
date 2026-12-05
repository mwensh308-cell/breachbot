"""نقطة البداية على استضافات الويب.

بيشغّل سيرفر الصحة الأول (من غير ما يستورد مكتبات تليجرام)، عشان فحص
الصحة على الاستضافة يلاقي المنفذ مفتوح بسرعة، وبعد كده يشغّل bot.py.
"""

from __future__ import annotations

import os
import runpy
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def log_message(self, *args) -> None:  # noqa: D401
        return


def _serve(port: int) -> None:
    server = ThreadingHTTPServer(("0.0.0.0", port), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"[boot] health server on :{port}", flush=True)


def main() -> None:
    raw = (os.getenv("PORT") or "8080").strip()
    try:
        port = int(raw)
    except ValueError:
        port = 8080

    _serve(port)

    # بنشيل PORT عشان bot.py مايحاولش يفتح نفس المنفذ تاني.
    os.environ.pop("PORT", None)

    present = sorted(k for k in os.environ if k in {
        "BOT_TOKEN", "SMTP_HOST", "SMTP_PORT", "SMTP_SECURITY",
        "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "HIBP_API_KEY",
        "WEBHOOK_URL", "WEBHOOK_SECRET",
    })
    print(f"[boot] env present: {present}", flush=True)
    print("[boot] starting bot.py", flush=True)

    runpy.run_path("bot.py", run_name="__main__")


if __name__ == "__main__":
    main()
