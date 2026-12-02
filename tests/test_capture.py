import json
import shutil
import subprocess
import sys
import threading
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

import pytest

import capture

CHROME = shutil.which("chrome") or shutil.which("google-chrome") or shutil.which("chromium") or Path("C:/Program Files/Google/Chrome/Application/chrome.exe").exists()


def test_build_gif_and_png_downscale(tmp_path):
    from PIL import Image

    for n, c in (("a", "red"), ("b", "blue")):
        Image.new("RGB", (1600, 900), c).save(tmp_path / f"{n}.png")
    capture.save_png(tmp_path / "a.png", 1100)
    assert Image.open(tmp_path / "a.png").width == 1100
    capture.build_gif([tmp_path / "a.png", tmp_path / "b.png"], tmp_path / "d.gif", 500, 400)
    assert Image.open(tmp_path / "d.gif").n_frames == 2


def test_unknown_action_is_rejected():
    with pytest.raises(ValueError):
        capture.run_action(None, {"dance": 1})


@pytest.mark.skipif(not CHROME, reason="Chrome not installed")
def test_end_to_end_with_real_browser(tmp_path):
    (tmp_path / "site").mkdir()
    (tmp_path / "site" / "index.html").write_text('<h1 id="t">Hello</h1><button id="b" onclick="document.getElementById(\'t\').textContent=\'Clicked\'">go</button>')
    handler = lambda *a, **k: SimpleHTTPRequestHandler(*a, directory=str(tmp_path / "site"), **k)  # noqa: E731
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = {"out": "out", "base_url": f"http://127.0.0.1:{srv.server_port}", "viewport": [800, 500],
           "shots": [{"name": "one", "path": "/", "wait": 0.5}, {"name": "two", "actions": [{"click": "#b"}], "wait": 0.5}],
           "gifs": [{"name": "demo", "frames": ["one", "two"], "ms": 300, "width": 400}]}
    (tmp_path / "c.json").write_text(json.dumps(cfg))
    try:
        assert capture.main([str(tmp_path / "c.json")]) == 0
    finally:
        srv.shutdown()
    assert (tmp_path / "out" / "one.png").stat().st_size > 1000
    assert (tmp_path / "out" / "demo.gif").exists()
