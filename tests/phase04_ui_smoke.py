"""Browser check of actual unavailable-runtime state; no APK is executed."""
import io
import secrets
import subprocess
import zipfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
SCREENSHOTS = ROOT / "docs/screenshots"


def fixture():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest/>")
        archive.writestr("classes.dex", b"dex\n035\0synthetic")
    return stream.getvalue()


def main():
    email, password = f"phase04-ui-{secrets.token_hex(6)}@example.com", secrets.token_urlsafe(24)
    command = ["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "api",
               "python", "-m", "api.app.auth.bootstrap", email, "--stdin-password"]
    subprocess.run(command, input=password + "\n", text=True, capture_output=True, cwd=ROOT, check=True)
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=str(EDGE), headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 950})
        page.goto("http://127.0.0.1:4173", wait_until="networkidle")
        page.get_by_label("Email").fill(email)
        page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Sign in").click()
        page.get_by_label("Authorized APK").set_input_files({"name": "synthetic.apk", "mimeType": "application/vnd.android.package-archive", "buffer": fixture()})
        page.get_by_role("button", name="Upload APK").click()
        page.get_by_role("tab", name="Runtime").wait_for(timeout=30000)
        page.get_by_role("tab", name="Runtime").click()
        page.get_by_text("Runtime analysis: unsupported").wait_for(timeout=30000)
        assert page.get_by_text("Runner unavailable", exact=True).count() == 1
        assert page.get_by_text("No observed behavior records", exact=False).count() == 1
        assert page.get_by_role("button", name="Queue isolated run").count() == 0
        page.screenshot(path=str(SCREENSHOTS / "phase04-runtime-unavailable-desktop.png"), full_page=True)
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout overflows"
        page.screenshot(path=str(SCREENSHOTS / "phase04-runtime-unavailable-mobile.png"), full_page=True)
        browser.close()
    print("PASS Phase 04 browser unavailable-state and responsive layout; no dynamic execution")


if __name__ == "__main__":
    main()
