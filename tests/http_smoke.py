"""Exercise the complete HTTP flow on a fresh, temporary vault."""
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


# Проверяет условие и сообщает об ошибке теста.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# Проверяет веб-приложение на временной базе PostgreSQL.
def smoke(executable, assets):
    require(os.environ.get("PGDATABASE", "").startswith("ss_test_"),
            "Use an empty PostgreSQL test database prefixed with ss_test_")
    with tempfile.TemporaryDirectory(prefix="ss-http-") as path:
        root = Path(path)
        data = root / "data"
        key = root / "keys" / "master.key"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        subprocess.run([executable, "init", data, key], check=True)
        server = subprocess.Popen([executable, "serve", data, key, assets, str(port), origin])

        # Отправляет HTTP-запрос и проверяет код ответа.
        def request(method, url, expected=200, payload=None, *, auth=None, attach=None, with_csrf=True):
            headers = {}
            if method != "GET":
                headers["Origin"] = origin
            if auth:
                headers["Cookie"] = auth[0]
                if with_csrf:
                    headers["X-CSRF-Token"] = auth[1]
            if payload is not None:
                headers["Content-Type"] = "application/json"
                payload = json.dumps(payload).encode()
            if attach is not None:
                boundary = "securestorage-test-boundary"
                headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
                payload = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
                           'filename="sample.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'
                           ).encode() + attach + f"\r\n--{boundary}--\r\n".encode()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            try:
                conn.request(method, url, body=payload, headers=headers)
                response = conn.getresponse()
                body = response.read()
                require(response.status == expected, f"{method} {url}: {response.status} {body[:240]!r}")
                result = json.loads(body) if body and "application/json" in response.getheader(
                    "Content-Type", "") else body
                return result, response.getheaders()
            finally:
                conn.close()

        try:
            deadline = time.monotonic() + 45
            last_error = None
            while time.monotonic() < deadline:
                require(server.poll() is None, "server exited during startup")
                try:
                    page, _ = request("GET", "/")
                    require(b"app.js" in page, "HTML missing")
                    break
                except ConnectionError as exc:
                    last_error = exc
                    time.sleep(0.15)
            else:
                raise RuntimeError(f"server did not start: {last_error}; process={server.poll()}")

            # Регистрирует пользователя и возвращает данные сессии.
            def account(name):
                credentials = {"login": name, "password": "course-test-only-2026"}
                request("POST", "/api/auth/register", 201, credentials)
                profile, headers = request("POST", "/api/auth/login", payload=credentials)
                cookie = next(value for name, value in headers if name.lower() == "set-cookie")
                require("httponly" in cookie.lower(), "HttpOnly attribute missing")
                return cookie.split(";", 1)[0], profile["csrf_token"]

            alice, bob = account("student_a"), account("student_b")
            request("GET", "/api/report/preview", 401)
            request("GET", "/api/report/preview", 404, auth=alice)
            request("POST", "/api/report", 201, {"state": ""}, auth=alice)
            empty_report, _ = request("GET", "/api/report/preview", auth=alice)
            require(empty_report["items"] == [], "empty report preview")
            plain = bytes(range(256)) * 1025
            item, _ = request("POST", "/api/files", 201, auth=alice, attach=plain)
            url = "/api/files/" + item["id"]
            request("POST", url + "/verify", 403, auth=alice, with_csrf=False)
            request("GET", url + "/download", 404, auth=bob)
            verified, _ = request("POST", url + "/verify", auth=alice)
            require(verified["status"] == "VERIFIED", "verification status")
            downloaded, _ = request("GET", url + "/download", auth=alice)
            require(downloaded == plain, "file byte equality failed")
            archived, _ = request("POST", "/api/registry", 201,
                                  {"file": item["id"], "note": "контроль"}, auth=alice)
            request("PATCH", "/api/registry/" + archived["id"], 204, {"note": "готово"}, auth=alice)
            request("POST", "/api/report", 201, {"state": "VERIFIED"}, auth=alice)
            report, _ = request("GET", "/api/report", auth=alice)
            require(report.startswith(b"SSRP") and len(report) == 338, "binary report format")
            checks, _ = request("GET", "/api/registry?report=1", auth=alice)
            require(checks["items"][0]["note"] == "готово", "could not read exported record")
            request("GET", "/api/report/preview", 404, auth=bob)
            request("PATCH", "/api/registry/" + archived["id"], 204, {"note": "изменено"}, auth=alice)
            preview, _ = request("GET", "/api/report/preview", auth=alice)
            require(preview["items"] == checks["items"], "preview must use the generated report")

            for index in range(100):
                request("POST", "/api/registry", 201,
                        {"file": item["id"], "note": f"запись {index}"}, auth=alice)
            request("POST", "/api/report", 201, {"state": "VERIFIED"}, auth=alice)
            full_preview, _ = request("GET", "/api/report/preview", auth=alice)
            require(len(full_preview["items"]) == 101, "preview must include more than one registry page")

            encrypted = data / "objects" / (item["id"] + ".enc")
            with encrypted.open("r+b") as handle:
                handle.seek(60)
                byte = handle.read(1)
                handle.seek(60)
                handle.write(bytes([byte[0] ^ 1]))
            damaged, _ = request("POST", url + "/verify", auth=alice)
            require(damaged["status"] == "CORRUPTED", "did not detect damaged file")
            failure, _ = request("GET", url + "/download", 409, auth=alice)
            require(isinstance(failure, dict), "corrupted download returned a file")
            request("DELETE", url, 204, auth=alice)
            request("POST", "/api/auth/logout", 204, auth=alice)
            request("GET", "/api/me", 401, auth=alice)
            print("HTTP scenarios passed; SHA-256:", hashlib.sha256(downloaded).hexdigest())
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    require(len(sys.argv) == 3, "Usage: python tests/http_smoke.py EXECUTABLE WEB_DIRECTORY")
    smoke(*[str(Path(arg).resolve(strict=True)) for arg in sys.argv[1:]])
