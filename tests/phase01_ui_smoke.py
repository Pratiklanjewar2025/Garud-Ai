"""Optional browser QA: python tests/phase01_ui_smoke.py (needs Playwright and Edge)."""
import io
import secrets
import subprocess
import zipfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
SCREENSHOTS = ROOT / "docs/screenshots"


def main():
    if not EDGE.exists():
        raise SystemExit("Microsoft Edge is required for this optional UI check")
    email, password = f"phase01-ui-{secrets.token_hex(6)}@example.com", secrets.token_urlsafe(24)
    command = ["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap", email, "--stdin-password"]
    subprocess.run(command, input=password + "\n", text=True, capture_output=True, cwd=ROOT, check=True)
    apk = io.BytesIO()
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest/>")
        archive.writestr("classes.dex", b"dex\n035\0ui-fixture")
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=str(EDGE), headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 950}, device_scale_factor=1)
        page.goto("http://127.0.0.1:4173", wait_until="networkidle")
        assert page.get_by_text("Investigator sign in").is_visible()
        page.screenshot(path=str(SCREENSHOTS / "phase01-login.png"), full_page=True)
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile login overflows horizontally"
        page.screenshot(path=str(SCREENSHOTS / "phase01-login-mobile.png"), full_page=True)
        page.set_viewport_size({"width": 1440, "height": 950})
        page.get_by_label("Email").fill(email)
        page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Sign in").click()
        page.get_by_text("New APK intake").wait_for(timeout=10000)
        page.get_by_label("Case title").fill("Synthetic UI review")
        page.get_by_label("Authorized APK").set_input_files({"name": "ui-fixture.apk", "mimeType": "application/vnd.android.package-archive", "buffer": apk.getvalue()})
        page.get_by_role("button", name="Upload APK").click()
        page.get_by_text("apk_intake", exact=False).wait_for(timeout=30000)
        page.get_by_text("PARTIAL", exact=False).first.wait_for(timeout=30000)
        assert page.get_by_text("No findings from intake", exact=False).is_visible()
        assert page.get_by_role("button", name="Upload APK").is_disabled()
        page.screenshot(path=str(SCREENSHOTS / "phase01-result.png"), full_page=True)
        page.set_viewport_size({"width": 390, "height": 844})
        page.screenshot(path=str(SCREENSHOTS / "phase01-result-mobile.png"), full_page=True)
        if not page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"):
            offenders = page.evaluate("""[...document.querySelectorAll('body *')].filter(el => el.getBoundingClientRect().right > window.innerWidth + 1).slice(0,10).map(el => [el.tagName,el.className,Math.round(el.getBoundingClientRect().right)])""")
            raise AssertionError(f"mobile layout overflows horizontally: {offenders}")
        print("PASS browser login, upload, live result, and dark responsive shell")
        browser.close()


if __name__ == "__main__":
    main()
