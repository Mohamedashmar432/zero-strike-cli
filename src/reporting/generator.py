from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from src.schemas.scan_result import ScanResult
from src.utils.logger import get_logger

logger = get_logger(__name__)

_TEMPLATES_DIR = Path(__file__).parent / "templates"

# Chromium-based browsers that can headlessly print pixel-perfect PDFs.
# Tried in order — first found wins.
_CHROMIUM_CANDIDATES = [
    # Microsoft Edge (always present on Windows 10/11)
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    # Google Chrome
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    # Chromium
    r"C:\Program Files\Chromium\Application\chrome.exe",
]


def _find_chromium() -> Path | None:
    for candidate in _CHROMIUM_CANDIDATES:
        p = Path(candidate)
        if p.exists():
            return p
    return None


class ReportGenerator:
    def __init__(self) -> None:
        self._env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES_DIR)),
            autoescape=False,
        )

    def generate(self, scan_result: ScanResult, output_dir: Path, scan_id: str = "") -> Path:
        _log = get_logger(__name__, scan_id)
        output_dir.mkdir(parents=True, exist_ok=True)

        html = self._render_html(scan_result)

        html_path = output_dir / f"zero-strike-report-{scan_result.scan_id[:8]}.html"
        html_path.write_text(html, encoding="utf-8")

        pdf_path = output_dir / f"zero-strike-report-{scan_result.scan_id[:8]}.pdf"
        _log.info("Converting HTML -> PDF: %s", pdf_path)
        self._html_to_pdf(html, html_path, pdf_path)
        _log.info("Report written: %s", pdf_path)
        return pdf_path

    def _render_html(self, scan_result: ScanResult) -> str:
        template = self._env.get_template("report.html.j2")
        return template.render(result=scan_result)

    def _html_to_pdf(self, html: str, html_path: Path, output_path: Path) -> None:
        """PDF rendering priority:
        1. Playwright (if installed) — Python-controlled Chromium, pixel-perfect
        2. Edge / Chrome headless — system Chromium, pixel-perfect
        3. WeasyPrint — needs GTK3 on Windows
        4. xhtml2pdf — last resort, limited CSS support
        """
        if self._try_playwright(html, output_path):
            return
        if self._try_chromium_headless(html_path, output_path):
            return
        if self._try_weasyprint(html, output_path):
            return
        self._html_to_pdf_xhtml2pdf(html, output_path)

    def _try_playwright(self, html: str, output_path: Path) -> bool:
        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as pw:
                browser = pw.chromium.launch()
                page = browser.new_page()
                page.set_content(html, wait_until="networkidle")
                page.pdf(
                    path=str(output_path),
                    format="A4",
                    print_background=True,
                    margin={"top": "0", "right": "0", "bottom": "0", "left": "0"},
                )
                browser.close()
            logger.info("PDF rendered via Playwright (Chromium)")
            return True
        except Exception as exc:
            logger.debug("Playwright unavailable: %s", exc)
            return False

    def _try_chromium_headless(self, html_path: Path, output_path: Path) -> bool:
        """Use Edge or Chrome headless to print the HTML to PDF.

        The HTML file is already saved to disk so we can pass a file:// URL.
        """
        browser = _find_chromium()
        if not browser:
            return False

        # Use a temp dir for the PDF output since --print-to-pdf writes to a fixed name
        with tempfile.TemporaryDirectory() as tmp:
            tmp_pdf = Path(tmp) / "output.pdf"
            file_url = html_path.resolve().as_uri()
            cmd = [
                str(browser),
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-extensions",
                "--run-all-compositor-stages-before-draw",
                "--disable-features=TranslateUI",
                "--no-first-run",
                "--no-default-browser-check",
                f"--print-to-pdf={tmp_pdf}",
                "--no-margins",
                "--print-to-pdf-no-header",
                file_url,
            ]
            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=60,
                    text=True,
                )
                if tmp_pdf.exists() and tmp_pdf.stat().st_size > 1000:
                    import shutil
                    shutil.copy2(str(tmp_pdf), str(output_path))
                    logger.info("PDF rendered via %s (headless)", browser.name)
                    return True
                logger.debug("Chromium headless produced no valid PDF. rc=%d stderr=%s",
                             result.returncode, result.stderr[:300])
                return False
            except Exception as exc:
                logger.debug("Chromium headless failed: %s", exc)
                return False

    def _try_weasyprint(self, html: str, output_path: Path) -> bool:
        try:
            from weasyprint import HTML
            HTML(string=html).write_pdf(str(output_path))
            logger.info("PDF rendered via WeasyPrint")
            return True
        except OSError as exc:
            if "libgobject" in str(exc) or "cannot load library" in str(exc):
                logger.debug("WeasyPrint unavailable (GTK3 not installed)")
                return False
            raise

    def _html_to_pdf_xhtml2pdf(self, html: str, output_path: Path) -> None:
        logger.warning(
            "Falling back to xhtml2pdf — CSS Grid/Flexbox not supported. "
            "Install Edge/Chrome or run: pip install playwright && playwright install chromium "
            "for pixel-perfect PDF output."
        )
        try:
            from xhtml2pdf import pisa
        except ImportError:
            raise RuntimeError(
                "No PDF renderer available.\n"
                "Best option: pip install playwright && playwright install chromium\n"
                "Or install GTK3 for WeasyPrint: "
                "https://github.com/tschoonj/GTK-for-Windows-Runtime-Environment-Installer"
            )

        with open(str(output_path), "wb") as f:
            result = pisa.CreatePDF(html.encode("utf-8"), dest=f, encoding="utf-8")
        if result.err:
            raise RuntimeError(f"xhtml2pdf conversion failed with {result.err} errors.")
