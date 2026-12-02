# capture.json reference

`scripts/capture.py` reads a JSON file, optionally starts your app, drives headless Chrome/Edge, saves screenshots and builds GIFs. Paths inside the file are relative to the file itself.

```json
{
  "out": "docs",
  "viewport": [1280, 800],
  "max_width": 1100,
  "start": {
    "cmd": ["python", "-m", "app.web"],
    "cwd": ".",
    "url": "http://127.0.0.1:8000/",
    "timeout": 40
  },
  "base_url": "http://127.0.0.1:8000",
  "shots": [
    { "name": "home", "path": "/", "wait": 2 },
    { "name": "result",
      "actions": [ { "click": "#btn-run" }, { "wait": 5 } ],
      "full_page": true }
  ],
  "gifs": [ { "name": "demo", "frames": ["home", "result"], "ms": 2500, "width": 860 } ]
}
```

| Field | Meaning |
|---|---|
| `start` | Optional. Command that starts the app; `url` is polled until it answers. Omit it if the app is already running. |
| `shots[].path` | Navigate to `base_url + path`. Omit it to keep working on the current page (so a flow is a list of shots). |
| `shots[].wait` | Seconds to wait after loading (default 1.5). |
| `shots[].actions` | `{"click": css}`, `{"type": [css, text]}`, `{"select": [css, value]}`, `{"js": code}`, `{"resize": [w, h]}`, `{"wait": seconds}`. |
| `shots[].full_page` | Resize the window to the page height (max 3000 px) before the screenshot. |
| `gifs[]` | Frames are shot names; `ms` per frame; `width` in pixels. |

Tips
- Use CSS selectors that are stable (`#id`, `[data-testid=...]`).
- Seed the app with fictional data first; never photograph real people or credentials.
- Streamlit and other apps that render slowly need a larger `wait` (4-6 s).
- Needs Chrome or Edge installed and `pip install selenium pillow`.
