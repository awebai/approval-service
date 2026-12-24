"""What every browser test stands on: the service on its own routes and CSP, one Chromium, and a page with
the page's own functions exposed."""

import pytest
from drawing import context, expose
from playwright.sync_api import sync_playwright
from service import serving

from approval_service.grading import EnrollmentGrading
from approval_service.http import create_app


@pytest.fixture(scope="session")
def origin():
    # The service without a database or registry: its routes, assets and CSP are its own, and a call that
    # needs its store answers internal_error.
    app = create_app(
        None,
        public=None,
        origin="https://approval.example.test",
        rp_id="approval.example.test",
        grading=EnrollmentGrading("passkey_only", None),
    )
    with serving(app) as url:
        yield url


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            yield browser
        finally:
            browser.close()


@pytest.fixture
def page(origin, browser):
    ctx = context(browser, 390)
    page = ctx.new_page()
    page.goto(origin + "/")
    expose(page)
    try:
        yield page
    finally:
        ctx.close()
