"""What every browser test stands on: the service on its own routes and CSP, one Chromium, and a page with
the page's own functions exposed."""

import socket
import threading

import pytest
import uvicorn
from drawing import context, expose
from playwright.sync_api import sync_playwright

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
    # Listening before the server runs: a request waits in the queue until it serves, so nothing waits for it.
    listener = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    thread = threading.Thread(
        target=server.run, kwargs={"sockets": [listener]}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)
        listener.close()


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
