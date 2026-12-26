"""Run from the repository root after generating the demo report."""
import json
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright
from cryptoscope.__main__ import render
from cryptoscope.contracts import load_reports

record, = load_reports([Path('demo/report/findings.json')])
with tempfile.TemporaryDirectory() as folder, sync_playwright() as pw:
    path = Path(folder)
    page_file = path/'review.html'
    page_file.write_bytes(render([record, {**record, 'target': 'PRIVATE_SECOND_TARGET'}]))
    browser = pw.chromium.launch()
    page = browser.new_page()
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.goto(page_file.as_uri())
    assert page.locator('summary').count() == 3
    page.locator('input').fill('high')
    assert page.locator('summary').count() == 1
    page.locator('summary').click()
    assert page.locator('details[open]').count() == 1
    page.locator('aside button').last.click()
    assert page.locator('h1').inner_text() == 'PRIVATE_SECOND_TARGET'
    page.locator('aside button').first.click()
    for button in ('download', 'html'):
        with page.expect_download() as event:
            page.locator('#'+button).click()
        event.value.save_as(path/button)
    assert json.loads((path/'download').read_bytes()) == record
    exported = (path/'html').read_bytes()
    assert b'PRIVATE_SECOND_TARGET' not in exported
    standalone = path/'standalone.html'
    standalone.write_bytes(exported)
    page.goto(standalone.as_uri())
    assert page.locator('aside button').count() == 1
    assert page.locator('summary').count() == 3
    assert not errors, errors
    browser.close()
