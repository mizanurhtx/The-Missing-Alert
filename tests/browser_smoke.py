"""Run with the dev server running and Playwright Chromium installed."""
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

URL = "http://127.0.0.1:8765"
out = Path("reports")
out.mkdir(exist_ok=True)
errors = []
with sync_playwright() as pw:
    browser = pw.chromium.launch()
    page = browser.new_page(viewport={"width": 1440, "height": 1050})
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.goto(URL)
    page.locator("#profile").select_option("incident")
    page.locator("#run").click()
    expect(page.locator("#status")).to_contain_text("Combined incident")
    expect(page.locator(".stat").first).to_contain_text("16 of 20")
    expect(page.locator("#run")).to_be_enabled()
    page.screenshot(path=str(out / "dashboard.png"))
    page.get_by_role("button", name="Inspect events").click()
    expect(page.get_by_role("dialog")).to_contain_text("alias")
    page.keyboard.press("Escape")
    page.get_by_role("button", name="Replay recovery").click()
    expect(page.locator(".stat").first).to_contain_text("20 of 20")
    page.get_by_role("link", name="Telemetry").click()
    expect(page.locator("main")).to_contain_text("Connector health")
    page.get_by_role("link", name="ATT&CK").click()
    expect(page.locator(".tiles .panel")).to_have_count(8)
    page.get_by_role("link", name="History").click()
    page.get_by_role("button", name="Compare").first.click()
    expect(page.get_by_role("dialog")).to_contain_text("Matched by case ID")
    page.keyboard.press("Escape")
    page.locator("#import").click()
    page.locator("#file").set_input_files("examples/investigate.json")
    page.locator("#submit").click()
    expect(page.locator("#status")).to_contain_text("Imported suite")
    page.locator("#export").click()
    with page.expect_download() as info:
        page.locator("#markdown").click()
    assert info.value.suggested_filename.endswith(".md")
    with page.expect_download() as info:
        page.locator("#json").click()
    assert info.value.suggested_filename.endswith(".json")
    page.keyboard.press("Escape")
    page.goto(Path("dist/The-Missing-Alert-Demo.html").resolve().as_uri())
    expect(page.locator("#mode")).to_contain_text("Offline preview")
    for width in (320,390,768,1024,1440):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_function("document.documentElement.scrollWidth <= innerWidth")
    page.locator("#profile").select_option("drift")
    page.locator("#run").click()
    expect(page.locator("#page")).to_contain_text("19 of 20")
    page.get_by_role("button", name="Apply mapping & replay").click()
    expect(page.locator("#page")).to_contain_text("20 of 20")
    assert not errors, errors
    browser.close()
