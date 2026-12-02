#!/usr/bin/env python3
"""Start an app, photograph its screens with headless Chrome and build GIFs for the README.

    python capture.py CONFIG.json

Requires: Chrome or Edge installed, and `pip install selenium pillow` (Selenium downloads the driver itself).

CONFIG.json
{
  "out": "docs",                      # where images go (relative to the config file)
  "viewport": [1280, 800],
  "start": {                          # optional: command that starts the app
    "cmd": ["python", "-m", "app.web"],
    "cwd": ".",
    "url": "http://127.0.0.1:8000/",  # polled until it answers
    "timeout": 40
  },
  "base_url": "http://127.0.0.1:8000",
  "shots": [
    {"name": "home", "path": "/", "wait": 2, "full_page": false,
     "actions": [{"click": "#go"}, {"type": ["#name", "Ana"]}, {"select": ["#size", "2"]},
                 {"js": "window.scrollTo(0, 0)"}, {"wait": 1}, {"resize": [1280, 1200]}]}
  ],
  "gifs": [{"name": "demo", "frames": ["home", "result"], "ms": 2000, "width": 860}],
  "max_width": 1100                   # PNGs wider than this are downscaled
}
A shot without "path" continues on the current page, so a flow (fill a form, click, photograph) is just a list of shots.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from PIL import Image

MAX_FULL_PAGE = 3000


def make_driver(width: int, height: int):
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options

    opts = Options()
    for a in ("--headless=new", "--hide-scrollbars", "--force-device-scale-factor=1", "--lang=en-US", "--no-sandbox"):
        opts.add_argument(a)
    opts.add_argument(f"--window-size={width},{height}")
    driver = webdriver.Chrome(options=opts)  # Selenium Manager finds/downloads the driver
    driver.set_window_size(width, height)
    return driver


def wait_for(url: str, timeout: float) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=2)
            return
        except urllib.error.HTTPError:
            return  # the server answered, even if with an error page
        except OSError:
            time.sleep(0.5)
    raise TimeoutError(f"{url} did not answer within {timeout}s")


def run_action(driver, action: dict) -> None:
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support.ui import Select

    if "click" in action:
        el = driver.find_element(By.CSS_SELECTOR, action["click"])
        try:
            el.click()
        except Exception:  # covered by a sticky header, off-screen, animating...: scroll to it and click through the DOM
            driver.execute_script("arguments[0].scrollIntoView({block: 'center'}); arguments[0].click();", el)
    elif "type" in action:
        sel, text = action["type"]
        el = driver.find_element(By.CSS_SELECTOR, sel)
        el.clear()
        el.send_keys(text)
    elif "select" in action:
        sel, value = action["select"]
        el = Select(driver.find_element(By.CSS_SELECTOR, sel))
        try:
            el.select_by_value(str(value))
        except Exception:
            el.select_by_visible_text(str(value))
    elif "js" in action:
        driver.execute_script(action["js"])
    elif "resize" in action:
        driver.set_window_size(*action["resize"])
    elif "wait" in action:
        time.sleep(float(action["wait"]))
    else:
        raise ValueError(f"unknown action: {action}")


def save_png(raw_path: Path, max_width: int) -> None:
    im = Image.open(raw_path).convert("RGB")
    if im.width > max_width:
        im = im.resize((max_width, round(im.height * max_width / im.width)), Image.LANCZOS)
    im.save(raw_path, optimize=True)


def build_gif(frames: list[Path], dest: Path, ms: int, width: int) -> None:
    images = []
    for f in frames:
        im = Image.open(f).convert("RGB")
        im = im.resize((width, round(im.height * width / im.width)), Image.LANCZOS)
        images.append(im.quantize(colors=128, method=Image.MEDIANCUT))
    images[0].save(dest, save_all=True, append_images=images[1:], duration=ms, loop=0, optimize=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("config", type=Path)
    args = ap.parse_args(argv)
    base = args.config.resolve().parent
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    out = (base / cfg.get("out", "docs")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    width, height = cfg.get("viewport", [1280, 800])
    proc = None
    driver = None
    try:
        start = cfg.get("start")
        if start:
            proc = subprocess.Popen(start["cmd"], cwd=(base / start.get("cwd", ".")).resolve(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait_for(start["url"], start.get("timeout", 40))
        driver = make_driver(width, height)
        for shot in cfg["shots"]:
            if "path" in shot:
                driver.get(cfg["base_url"].rstrip("/") + shot["path"])
            time.sleep(shot.get("wait", 1.5))
            for action in shot.get("actions", []):
                run_action(driver, action)
            if shot.get("full_page"):
                h = min(driver.execute_script("return document.documentElement.scrollHeight"), MAX_FULL_PAGE)
                driver.set_window_size(width, max(height, h))
                time.sleep(0.5)
            target = out / f"{shot['name']}.png"
            driver.save_screenshot(str(target))
            save_png(target, cfg.get("max_width", 1100))
            driver.set_window_size(width, height)
            print(f"  shot  {target}")
        for g in cfg.get("gifs", []):
            frames = [out / f"{n}.png" for n in g["frames"]]
            dest = out / f"{g['name']}.gif"
            build_gif(frames, dest, g.get("ms", 1800), g.get("width", 860))
            print(f"  gif   {dest} ({dest.stat().st_size // 1024} KB)")
    finally:
        if driver:
            driver.quit()
        if proc:
            proc.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
