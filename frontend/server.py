"""Loopback CVMS server with read-only reports and analyst management."""

from __future__ import annotations

import argparse
import json
import mimetypes
import re
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle_reader  # noqa: E402
import analyst_store  # noqa: E402

STATIC_DIR = Path(__file__).resolve().parent / "static"
CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _content_type(path: Path) -> str:
    guessed, _ = mimetypes.guess_type(path.name)
    if path.suffix == ".js":
        return "application/javascript; charset=utf-8"
    if path.suffix == ".css":
        return "text/css; charset=utf-8"
    if path.suffix == ".html":
        return "text/html; charset=utf-8"
    if path.suffix == ".svg":
        return "image/svg+xml"
    return guessed or "application/octet-stream"


class CVMSRequestHandler(BaseHTTPRequestHandler):
    container_name = oracle_reader.DEFAULT_CONTAINER
    server_port = 8765
    server_version = "CVMSLocalUI/1.0"

    def _allowed_hosts(self) -> set[str]:
        hosts = {
            f"127.0.0.1:{self.server_port}",
            f"localhost:{self.server_port}",
        }
        if self.server_port == 80:
            hosts.update({"127.0.0.1", "localhost"})
        return hosts

    def _validate_host(self) -> bool:
        values = self.headers.get_all("Host")
        if not values or len(values) != 1:
            self._send_json({"error": "Invalid Host header."}, HTTPStatus.FORBIDDEN)
            return False
        raw = values[0].strip().lower()
        if raw not in self._allowed_hosts():
            self._send_json(
                {"error": "Host not allowed. Use 127.0.0.1 or localhost on the configured port."},
                HTTPStatus.FORBIDDEN,
            )
            return False
        return True

    def log_message(self, format: str, *args: Any) -> None:
        # Log method/path/status only; never log query strings that might carry filters.
        path_only = urlparse(self.path).path
        sys.stderr.write(f"[cvms-ui] {self.command} {path_only} {args[1] if len(args) > 1 else ''}\n")

    def _add_security_headers(self, *, is_api: bool = False) -> None:
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if is_api:
            self.send_header("Cache-Control", "no-store")
        else:
            self.send_header("Cache-Control", "no-cache")

    def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._add_security_headers(is_api=True)
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, rel_path: str) -> None:
        target = (STATIC_DIR / rel_path.lstrip("/")).resolve()
        if not target.is_file() or STATIC_DIR.resolve() not in target.parents:
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", _content_type(target))
        self.send_header("Content-Length", str(len(data)))
        self._add_security_headers(is_api=False)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if not self._validate_host():
            return
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json({"ok": True, "mode": "analyst-crud"})
            return

        if path == "/api/snapshot":
            try:
                data = oracle_reader.fetch_snapshot(self.container_name)
                self._send_json(data)
            except oracle_reader.OracleReadError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.SERVICE_UNAVAILABLE)
            return

        if path == "/api/reports":
            self._send_json({"reports": oracle_reader.list_reports(), "analyst_crud": True})
            return

        if path.startswith("/api/reports/"):
            report_id = path[len("/api/reports/") :].strip("/")
            qs = parse_qs(parsed.query, keep_blank_values=False)
            params = {k: v[0] for k, v in qs.items() if v}
            try:
                result = oracle_reader.run_report(report_id, params, self.container_name)
                self._send_json(result)
            except oracle_reader.OracleReadError as exc:
                status = HTTPStatus.BAD_REQUEST if report_id in oracle_reader.REPORTS else HTTPStatus.NOT_FOUND
                if "not running" in str(exc).lower() or "timed out" in str(exc).lower() or "docker" in str(exc).lower():
                    status = HTTPStatus.SERVICE_UNAVAILABLE
                self._send_json({"error": str(exc)}, status)
            return

        if path.startswith("/api/"):
            self._send_json({"error": "Endpoint not found"}, HTTPStatus.NOT_FOUND)
            return

        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self._add_security_headers(is_api=False)
            self.end_headers()
            return

        if path in {"", "/"}:
            self._send_static("index.html")
            return

        self._send_static(path)

    def _reject_write(self) -> None:
        if not self._validate_host():
            return
        self._send_json(
            {"error": "Method not allowed for this resource."},
            HTTPStatus.METHOD_NOT_ALLOWED,
        )

    def _change_analyst(self) -> None:
        if not self._validate_host():
            return
        route = re.fullmatch(r"/api/analysts(?:/([1-9][0-9]{0,14}))?", self.path)
        if not route or (self.command == "POST") != (route[1] is None):
            self._reject_write()
            return
        origin = "http://" + self.headers["Host"].lower()
        if (self.headers.get_all("Origin") != [origin]
                or self.headers.get_all("X-CVMS-Request") != ["analyst"]
                or self.headers.get_all("Sec-Fetch-Site", ["same-origin"]) != ["same-origin"]):
            self._send_json({"error": "Use the local CVMS page."}, HTTPStatus.FORBIDDEN)
            return
        if self.headers.get_all("Content-Type") != ["application/json"]:
            self._send_json({"error": "Expected application/json."}, HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
            return
        sizes = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(sizes) != 1
                or not re.fullmatch(r"[0-9]{1,4}", sizes[0]) or not 1 <= int(sizes[0]) <= 4096):
            self._send_json({"error": "Expected 1 to 4096 bytes."}, HTTPStatus.BAD_REQUEST)
            return
        try:
            payload = json.loads(self.rfile.read(int(sizes[0])).decode("utf-8"))
            analyst_store.change(self.command, route[1], payload, self.container_name)
        except (UnicodeError, json.JSONDecodeError, RecursionError):
            self._send_json({"error": "Invalid JSON."}, HTTPStatus.BAD_REQUEST)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except analyst_store.Conflict as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.CONFLICT)
        except analyst_store.StoreError:
            self._send_json({"error": "Could not confirm the change. Refresh before retrying."},
                            HTTPStatus.SERVICE_UNAVAILABLE)
        else:
            self._send_json({"ok": True}, HTTPStatus.CREATED if self.command == "POST" else HTTPStatus.OK)

    do_POST = do_PUT = do_DELETE = _change_analyst

    def do_PATCH(self) -> None:
        self._reject_write()

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local web frontend for CVMS.")
    parser.add_argument("--port", type=int, default=8765, help="Loopback port to listen on (default: 8765).")
    parser.add_argument(
        "--container",
        default=oracle_reader.DEFAULT_CONTAINER,
        help=f"Running Oracle Docker container name (default: {oracle_reader.DEFAULT_CONTAINER}).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify read-only Oracle connectivity and report count summary without starting the HTTP server.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    container = oracle_reader.validate_container_name(args.container)
    if args.check:
        snapshot = oracle_reader.fetch_snapshot(container)
        print(json.dumps({
            "ok": True,
            "mode": snapshot["mode"],
            "container": snapshot["container"],
            "fetched_at": snapshot["fetched_at"],
            "portfolio": snapshot["portfolio"],
        }, indent=2))
        return 0

    CVMSRequestHandler.container_name = container
    CVMSRequestHandler.server_port = args.port
    server = ThreadingHTTPServer(("127.0.0.1", args.port), CVMSRequestHandler)
    print(f"CVMS UI listening on http://127.0.0.1:{args.port} (container: {container})")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped CVMS read-only UI.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
