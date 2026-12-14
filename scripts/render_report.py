"""Render a stored scan report (JSON) as HTML and PDF.

    python scripts/render_report.py report.json [--html out.html] [--pdf out.pdf]

HTML comes from ``common.report_html``; the PDF is that page printed by a headless
Chromium browser (Microsoft Edge or Google Chrome, found on PATH or in the usual
install folders, or given with --browser). No extra Python packages are needed.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess  # nosec B404 - runs a local browser with fixed arguments
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.report_html import render_html  # noqa: E402

BROWSERS = [
    "msedge",
    "chrome",
    "google-chrome",
    "chromium",
    "chromium-browser",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
]


def find_browser(given: str | None = None) -> str:
    for candidate in [given] if given else BROWSERS:
        found = shutil.which(candidate) or (candidate if Path(candidate).is_file() else None)
        if found:
            return found
    raise SystemExit("no Edge/Chrome found for the PDF; pass --browser or skip --pdf")


def html_to_pdf(html_path: Path, pdf_path: Path, browser: str | None = None) -> None:
    exe = find_browser(browser)
    with tempfile.TemporaryDirectory() as profile:  # isolated, throwaway browser profile
        subprocess.run(  # noqa: S603  # nosec B603 - fixed arguments, local file
            [
                exe,
                "--headless",
                "--disable-gpu",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--no-pdf-header-footer",
                f"--print-to-pdf={pdf_path.resolve()}",
                html_path.resolve().as_uri(),
            ],
            check=True,
            capture_output=True,
            timeout=120,
        )
    if not pdf_path.is_file() or pdf_path.stat().st_size == 0:
        raise SystemExit(f"the browser did not write {pdf_path}")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("report", type=Path)
    p.add_argument("--html", type=Path)
    p.add_argument("--pdf", type=Path)
    p.add_argument("--browser")
    a = p.parse_args()
    report = json.loads(a.report.read_text(encoding="utf-8"))
    html_path = a.html or a.report.with_suffix(".html")
    html_path.write_text(render_html(report), encoding="utf-8")
    print(f"HTML: {html_path}")
    if a.pdf:
        html_to_pdf(html_path, a.pdf, a.browser)
        print(f"PDF:  {a.pdf}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
