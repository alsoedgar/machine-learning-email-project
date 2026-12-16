"""Run with python check_dashboard.py after installing Playwright Chromium."""
import threading

from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from web_app import app


def check_layout(browser, url, width):
    page = browser.new_page(viewport={"width": width, "height": 850})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))

    def local_only(route):
        if route.request.url.startswith(url + "/"):
            route.continue_()
        else:
            errors.append(route.request.url)
            route.abort()

    page.route("**/*", local_only)
    page.goto(url)
    page.click("#sampleBtn")
    page.press("#emailInput", "Control+Enter")
    expect(page.locator("#resBadge")).to_have_text("POTENTIAL PHISHING")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.fill("#emailInput", "Different message")
    expect(page.locator("#resultsCard")).to_be_hidden()
    page.click("#clearBtn")
    expect(page.locator("#assessBtn")).to_be_disabled()

    page.set_input_files("#fileInput", {
        "name": "test.eml",
        "mimeType": "message/rfc822",
        "buffer": b"Subject: Meeting\n\nPlease bring the meeting notes tomorrow.",
    })
    page.click("#assessBtn")
    expect(page.locator("#resBadge")).to_have_text("LIKELY SAFE")
    assert not errors, errors
    page.close()


if __name__ == "__main__":
    with make_server("127.0.0.1", 0, app) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                for width in (1366, 390):
                    check_layout(browser, f"http://127.0.0.1:{server.server_port}", width)
                browser.close()
        finally:
            server.shutdown()
            thread.join()
