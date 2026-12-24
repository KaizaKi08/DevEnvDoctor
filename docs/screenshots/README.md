# Screenshots and demo

These images come from the real PySide6 `MainWindow` in this repository.

- `dashboard-en.png` / `dashboard-zh.png`: full dashboard with the synthetic demo report.
- `mcp-details-en.png` / `mcp-details-zh.png`: MCP-only, actionable-only filtered view with the detail pane.
- `demo.gif`: short UI interaction (filter by MCP, show actionable items, switch language).

The screenshots and GIF use a synthetic report. MCP findings are produced by the real collector from the synthetic files in `D:\DevEnvDoctorDemo\{profile,project}`; tool rows use the real probe-result mapping with synthetic outcomes. The demo paths are intentionally under `D:\DevEnvDoctorDemo`, not a real user profile. No real account, token, API key, or private configuration is included.

Regenerate them from the repository root:

```powershell
.\.venv\Scripts\python.exe -m pip install pillow
$env:QT_QPA_PLATFORM = "windows"
.\.venv\Scripts\python.exe build_support\make_demo_screenshots.py
```

The script writes the demo configs outside the repository and overwrites the images in this folder. Remove `D:\DevEnvDoctorDemo` when you are done if you do not need the demo fixtures.
