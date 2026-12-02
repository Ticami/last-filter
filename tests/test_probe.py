import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import probe


def serve(routes, spa=False):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = routes.get(self.path)
            if body is None and spa:
                body = "<html>app shell</html>"
            self.send_response(200 if body is not None else 404)
            self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write((body or "nope").encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def test_finds_exposed_paths_and_cors():
    srv, url = serve({"/": "home", "/.env": "SECRET=abc", "/admin": "<h1>Admin panel</h1>", "/api/users": '[{"id":1}]'})
    try:
        res = probe.probe(url)
    finally:
        srv.shutdown()
    where = {r.where for r in res if r.check == "exposed-path"}
    assert {"/.env", "/admin", "/api/users"} <= where
    assert any(r.check == "cors" and r.severity == "error" for r in res)


def test_spa_catch_all_is_not_a_false_positive():
    srv, url = serve({"/": "<html>app shell</html>"}, spa=True)
    try:
        res = probe.probe(url)
    finally:
        srv.shutdown()
    assert not [r for r in res if r.check == "exposed-path"]


def test_refuses_public_hosts_without_flag(capsys):
    assert probe.main(["http://example.com"]) == 2
    assert "Refusing" in capsys.readouterr().err
