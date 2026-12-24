"""The page's look, in Chromium, served by the service's own routes and CSP.

The stylesheet and fonts must load under the page's CSP; every text and every button edge must reach the AA
contrast ratio in light and dark; each view has one filled button; a request's buttons come after what it does
and its check code, and before the facts kept for checking; nothing on a phone is wider than the phone.
"""

import json
import socket
import threading
import time
from importlib.resources import files
from pathlib import Path

import pytest
import uvicorn
from playwright.sync_api import sync_playwright

from approval_service.definitions import definition, render_display
from approval_service.grading import EnrollmentGrading
from approval_service.http import create_app

VECTORS = Path(__file__).parents[1] / "vectors"
WIDTHS = (390, 1280)


@pytest.fixture(scope="module")
def origin():
    app = create_app(
        None,
        public=None,
        origin="https://approval.example.test",
        rp_id="approval.example.test",
        grading=EnrollmentGrading("passkey_only", None),
    )
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "the service did not start"
        time.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            yield browser
        finally:
            browser.close()


def owner_item(case_id):
    case = next(
        c
        for c in json.loads((VECTORS / "owner-act-definitions-v1.json").read_text())[
            "cases"
        ]
        if c["id"] == case_id
    )
    return {
        "locator": case_id,
        "request": case["request"],
        "digest": "0" * 64,
        "display": definition("owner_act.sign")["display"],
        "rendered": render_display(case["request"]),
    }


def fixed_item():
    case = next(
        c
        for c in json.loads((VECTORS / "enforcer-requester-v1.json").read_text())[
            "cases"
        ]
        if c["id"] == "presentation-exact-caller"
    )
    return {
        "locator": "fixed",
        "request": case["request"],
        "digest": case["needs_human"]["digest"],
        "display": definition("human.add")["display"],
        "rendered": render_display(case["request"]),
    }


PERSON = "did:aw:2Uq51iFVLnqmgbVY3vLZtMD5PR87"
# Who asked, as /browser/pending gives it for a team member.
ASKED = {"alias": "ana", "team": "demo"}


def expose(page):
    """The page's drawing functions are private to its module; expose them, as test_display.py does."""
    page.add_script_tag(
        type="module",
        content=files("approval_service").joinpath("assets/app.mjs").read_text()
        + "\nwindow.awsign = {display, showFailure, showOutcome, showRequests, showSignedIn, showSignedOut, showEnrolment, run};",
    )
    page.wait_for_function("typeof window.awsign === 'object'")


def draw(page, script, *args):
    page.evaluate(
        f"([a, b, c]) => {{ const p = window.awsign; {script} }}",
        list(args) + [None] * (3 - len(args)),
    )


def confirmation_item():
    # A real enrolment confirmation request, as the confirmation options carry it.
    case = next(
        c
        for c in json.loads((VECTORS / "enforcer-requester-v1.json").read_text())[
            "cases"
        ]
        if c["id"] == "creation-is-not-effect"
    )
    return {
        "locator": "confirmation",
        "request": case["request"],
        "digest": case["expected_digest"],
        "display": definition("enrollment.confirm")["display"],
        "rendered": render_display(case["request"]),
    }


def views(origin, page):
    """Each state of the page, drawn by the page's own functions; yields its name once it is on the page."""
    page.goto(origin + "/")
    page.evaluate("document.fonts.ready")
    yield "sign in"
    expose(page)
    draw(page, "p.showFailure(a, b);", "enrollment_not_active", None)
    yield "refused"
    page.goto(origin + "/")
    expose(page)
    draw(page, "p.showEnrolment('register', a);", "example.com")
    yield "enrol"
    draw(page, "p.showEnrolment('registered', a);", "example.com")
    yield "enrol, key registered"
    page.goto(origin + "/")
    expose(page)
    draw(
        page,
        "p.showEnrolment('confirm', a, b);",
        "customer.example",
        confirmation_item(),
    )
    yield "enrolment confirmation"
    page.goto(origin + "/")
    expose(page)
    body = {"person": PERSON, "organisation": "example.com"}
    draw(
        page, "p.showSignedIn(a); p.showRequests({...a, requests: []}, () => {});", body
    )
    yield "signed in, nothing pending"
    draw(
        page,
        "p.showOutcome(b, 'approve'); p.showRequests({...a, requests: c}, () => {});",
        body,
        owner_item("revoke-registration"),
        [
            {**owner_item("designate-human-reader"), "asked_by": ASKED},
            owner_item("activate-registration"),
            owner_item("activate-set-two-installations"),
        ],
    )
    page.locator("#requests summary").click()
    yield "pending, with check code and technical details open, after an approval"
    draw(
        page,
        "p.showOutcome(b, 'deny'); p.showRequests({...a, requests: [b]}, () => {});",
        body,
        fixed_item(),
    )
    yield "pending, fixed definition, after a cancel"


def context(browser, width, scheme="light"):
    # The page's CSP refuses the inline module that exposes the renderer; the CSP itself is checked on its own
    # in test_stylesheet_and_fonts_load_under_the_pages_own_csp.
    return browser.new_context(
        viewport={"width": width, "height": 900},
        color_scheme=scheme,
        bypass_csp=True,
    )


def test_stylesheet_and_fonts_load_under_the_pages_own_csp(origin, browser):
    page = browser.new_page()
    try:
        page.add_init_script(
            "document.addEventListener('securitypolicyviolation', e => "
            "(window.violations ??= []).push(e.violatedDirective + ' ' + e.blockedURI))"
        )
        loaded = []
        page.on(
            "response",
            lambda r: (
                loaded.append((r.url.rsplit("/", 1)[1], r.status))
                if r.url.endswith(".woff2")
                else None
            ),
        )
        for path in ("/", "/enroll#an-enrolment"):
            response = page.goto(origin + path)
            csp = response.headers["content-security-policy"]
            assert "style-src 'self'" in csp and "font-src 'self'" in csp
            assert "default-src 'none'" in csp
            # Ask Chromium for both faces, as the page uses them; a face whose URL is wrong or refused errors here.
            faces = page.evaluate(
                """async () => {
                  await document.fonts.load('600 15px Inter');
                  await document.fonts.load('15px "JetBrains Mono"');
                  await document.fonts.ready;
                  return [...document.fonts].map(f => [f.family, f.status]);
                }"""
            )
            assert sorted((f.strip('"'), status) for f, status in faces) == [
                ("Inter", "loaded"),
                ("JetBrains Mono", "loaded"),
            ]
            assert page.evaluate("window.violations ?? []") == []
            assert page.evaluate(
                "getComputedStyle(document.body).fontFamily"
            ).startswith("Inter")
            assert (
                page.evaluate(
                    "getComputedStyle(document.querySelector('#login')).minHeight"
                )
                == "48px"
            )
        assert ("inter.woff2", 200) in loaded and (
            "jetbrains-mono.woff2",
            200,
        ) in loaded
        css = page.request.get(origin + "/assets/awsign.css")
        assert css.headers["content-type"].startswith("text/css")
        for font in ("inter.woff2", "jetbrains-mono.woff2"):
            r = page.request.get(origin + "/assets/" + font)
            assert r.headers["content-type"] == "font/woff2" and r.body()[:4] == b"wOF2"
    finally:
        page.close()


# Colours as the browser paints them: a canvas turns any CSS colour into sRGB, and a background with alpha is laid
# over the ones under it.
CONTRAST = """() => {
  const canvas = document.createElement('canvas'); canvas.width = canvas.height = 1;
  const g = canvas.getContext('2d', {willReadFrequently: true});
  const rgba = css => { g.clearRect(0, 0, 1, 1); g.fillStyle = '#000'; g.fillStyle = css; g.fillRect(0, 0, 1, 1);
    const [r, gg, b, a] = g.getImageData(0, 0, 1, 1).data; return [r, gg, b, a / 255]; };
  const over = (top, under) => top.slice(0, 3).map((c, i) => c * top[3] + under[i] * (1 - top[3]));
  const ground = el => {
    const layers = [];
    for (let e = el; e; e = e.parentElement) layers.push(rgba(getComputedStyle(e).backgroundColor));
    let colour = rgba(getComputedStyle(document.documentElement).backgroundColor).slice(0, 3);
    for (const layer of layers.reverse()) colour = over(layer, colour);
    return colour;
  };
  const lum = c => { const [r, g2, b] = c.map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
    return 0.2126 * r + 0.7152 * g2 + 0.0722 * b; };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const found = [];
  for (const el of document.querySelectorAll('body *')) {
    if (!el.checkVisibility()) continue;
    const own = [...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim());
    const style = getComputedStyle(el);
    if (own) {
      const back = ground(el);
      const fore = over(rgba(style.color), back);
      found.push({what: 'text', text: el.textContent.trim().slice(0, 40), ratio: ratio(fore, back), need: 4.5});
    }
    if (el.tagName === 'BUTTON') {
      const page = ground(el.parentElement);
      const fill = over(rgba(style.backgroundColor), page);
      const edge = over(rgba(style.borderTopColor), page);
      found.push({what: 'button edge', text: el.textContent, ratio: Math.max(ratio(fill, page), ratio(edge, page)), need: 3});
    }
  }
  return found;
}"""


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", WIDTHS)
def test_every_text_and_button_edge_meets_aa_contrast(origin, browser, width, scheme):
    ctx = context(browser, width, scheme)
    page = ctx.new_page()
    try:
        checked = 0
        for view in views(origin, page):
            for item in page.evaluate(CONTRAST):
                checked += 1
                assert item["ratio"] >= item["need"], (view, item)
        assert checked > 60
    finally:
        ctx.close()


FILLED = """([root, selector]) => [...root.querySelectorAll(selector)].filter(b => b.checkVisibility()
  && getComputedStyle(b).backgroundColor !== 'rgba(0, 0, 0, 0)').map(b => b.textContent)"""


@pytest.mark.parametrize("width", WIDTHS)
def test_one_filled_button_per_view_and_per_request(origin, browser, width):
    ctx = context(browser, width)
    page = ctx.new_page()
    try:
        filled = {}
        for view in views(origin, page):
            filled[view] = page.evaluate(
                FILLED,
                [
                    page.locator("main").element_handle(),
                    ":scope > button, #enrollment button, #requests > button",
                ],
            )
            for article in page.locator("#requests article:has(button)").all():
                buttons = article.locator("button")
                assert page.evaluate(FILLED, [article.element_handle(), "button"]) == [
                    buttons.first.text_content()
                ], view
        assert filled["sign in"] == ["Sign in with an approval key"]
        assert filled["enrol"] == ["Register a key"]
        assert filled["pending, fixed definition, after a cancel"] == []
        assert filled["enrol, key registered"] == []
    finally:
        ctx.close()


@pytest.mark.parametrize("width", WIDTHS)
def test_request_reads_act_code_buttons_then_facts(origin, browser, width):
    ctx = context(browser, width)
    page = ctx.new_page()
    try:
        for view in views(origin, page):
            if view.startswith("pending, fixed definition"):
                # What it approves and who asks (the first two names and values), then the buttons, then the rest.
                article = page.locator("#requests article")
                requester = article.locator(":scope > pre").nth(1).bounding_box()
                enforcer = article.locator(":scope > p").nth(2).bounding_box()
                approve = article.locator("button").first.bounding_box()
                assert requester["y"] < approve["y"] < enforcer["y"]
            if not view.startswith("pending, with check code"):
                continue
            article = page.locator("#requests article")
            heading, consequence, code, approve, facts, technical = (
                article.locator(selector).first.bounding_box()
                for selector in (
                    "h2",
                    ":scope > p",
                    ".check-code",
                    "button",
                    "dl",
                    "details",
                )
            )
            cancel = article.locator("button").last.bounding_box()
            assert heading["y"] < consequence["y"] < code["y"] < approve["y"]
            assert (
                max(approve["y"], cancel["y"]) + cancel["height"]
                <= facts["y"]
                < technical["y"]
            )
            assert approve["height"] >= 48 and cancel["height"] >= 48
            column = page.locator("main").bounding_box()
            if width == 390:
                assert approve["width"] == pytest.approx(column["width"] - 40, abs=1)
                assert cancel["y"] > approve["y"]
            else:
                assert cancel["y"] == approve["y"] and cancel["x"] > approve["x"]
    finally:
        ctx.close()


def test_nothing_is_wider_than_a_phone(origin, browser):
    ctx = context(browser, 390)
    page = ctx.new_page()
    try:
        for view in views(origin, page):
            assert page.evaluate("document.scrollingElement.scrollWidth") <= 390, view
            smallest = page.evaluate(
                """() => Math.min(...[...document.querySelectorAll('body *')].filter(e => e.checkVisibility()
                  && [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()))
                  .map(e => parseFloat(getComputedStyle(e).fontSize)))"""
            )
            assert smallest >= 15, view
    finally:
        ctx.close()


@pytest.mark.parametrize("width", WIDTHS)
def test_keyboard_meets_a_request_in_the_order_it_is_read(origin, browser, width):
    ctx = context(browser, width)
    page = ctx.new_page()
    try:
        for view in views(origin, page):
            if view.startswith("pending, with check code"):
                break
        page.locator("main > h1").click()
        walked = []
        for _ in range(6):
            page.keyboard.press("Tab")
            walked.append(page.evaluate("document.activeElement.textContent"))
        action = owner_item("designate-human-reader")["rendered"]["action"]
        assert walked[:4] == [
            "Your ID",
            action,
            "Cancel",
            "Technical details",
        ]
    finally:
        ctx.close()
