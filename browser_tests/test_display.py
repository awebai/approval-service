"""Render the actual approval row in Chromium, without a service or signers."""

import json
from importlib.resources import files
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

from approval_service.definitions import definition


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            yield browser
        finally:
            browser.close()


@pytest.fixture
def row(browser):
    assets = files("approval_service").joinpath("assets")
    html = (
        assets.joinpath("index.html")
        .read_text()
        .replace('<script type="module" src="/assets/app.mjs"></script>', "")
    )
    cases = json.loads(
        (Path(__file__).parents[1] / "vectors/enforcer-requester-v1.json").read_text()
    )["cases"]
    case = next(c for c in cases if c["id"] == "presentation-exact-caller")
    item = {
        "request": case["request"],
        "digest": case["needs_human"]["digest"],
        "display": definition("human.add")["display"],
    }
    page = browser.new_page()
    try:
        page.set_content(html)
        # Expose the real module's private renderer, without replacing any DOM
        # behavior, requests, trust reader or approval-service implementation.
        page.add_script_tag(
            type="module",
            content=assets.joinpath("app.mjs").read_text()
            + "\nwindow.renderApprovalForTest = display;",
        )
        page.evaluate(
            "item => document.querySelector('#requests').append(window.renderApprovalForTest(item))",
            item,
        )
        yield page.locator("#requests article"), item, page
    finally:
        page.close()


def test_digest_and_other_string_values_are_plain(row):
    article, item, _ = row
    assert article.count() == 1
    for value in (
        item["digest"],
        item["request"]["organisation"],
        item["request"]["enforcer"]["audience"],
        item["request"]["act"]["target"]["person"],
    ):
        assert article.get_by_text(value, exact=True).count() == 1
        assert article.get_by_text(json.dumps(value), exact=True).count() == 0


def test_structured_values_keep_their_json_types(row):
    article, item, _ = row
    technical = article.locator("pre").all_text_contents()
    for value in (item["request"]["requester"], item["request"]["act"]):
        assert json.dumps(value, indent=2) in technical
    assert str(item["request"]["act"]["expected_revision"]) in technical


def test_plain_strings_remain_text_not_markup(row):
    _, item, page = row
    value = '<img src=x onerror="window.injected=true">'
    item["request"]["organisation"] = value
    page.evaluate(
        "item => document.querySelector('#requests').replaceChildren(window.renderApprovalForTest(item))",
        item,
    )
    article = page.locator("#requests article")
    assert article.get_by_text(value, exact=True).count() == 1
    assert article.locator("img").count() == 0
    assert page.evaluate("window.injected === undefined")


def test_owner_act_words_lead_and_technical_values_stay_folded(row):
    from approval_service.definitions import render_display

    _, _, page = row
    case = next(
        c
        for c in json.loads(
            (
                Path(__file__).parents[1] / "vectors/owner-act-definitions-v1.json"
            ).read_text()
        )["cases"]
        if c["id"] == "designate-human-reader"
    )
    item = {
        "request": case["request"],
        "digest": "0" * 64,
        "display": definition("owner_act.sign")["display"],
        "rendered": render_display(case["request"]),
    }
    page.evaluate(
        "item => document.querySelector('#requests').replaceChildren(window.renderApprovalForTest(item))",
        item,
    )
    article = page.locator("#requests article")
    assert article.locator("h2").text_content() == case["display"]["heading"]
    assert article.get_by_text(case["display"]["consequence"], exact=True).is_visible()
    assert article.locator("code").text_content() == "9ce0 c026 4c91 4601"
    signing = case["request"]["act"]["target"]["signing_sha256"]
    assert not article.get_by_text(signing, exact=True).is_visible()
    article.locator("summary").click()
    assert article.get_by_text(signing, exact=True).is_visible()


def test_a_set_shows_no_empty_row_for_the_app_it_does_not_name(row):
    from approval_service.definitions import render_display

    _, _, page = row
    case = next(
        c
        for c in json.loads(
            (
                Path(__file__).parents[1] / "vectors/owner-act-definitions-v1.json"
            ).read_text()
        )["cases"]
        if c["id"] == "activate-set-two-installations"
    )
    item = {
        "request": case["request"],
        "digest": "0" * 64,
        "display": definition("owner_act.sign")["display"],
        "rendered": render_display(case["request"]),
    }
    page.evaluate(
        "item => document.querySelector('#requests').replaceChildren(window.renderApprovalForTest(item))",
        item,
    )
    article = page.locator("#requests article")
    facts = case["request"]["act"]["target"]["facts"]
    assert article.get_by_text(facts["bindings_sha256"], exact=True).is_visible()
    article.locator("summary").click()
    labels = article.locator("details > p").all_text_contents()
    assert "target.aud" in labels
    assert "target.app_id" not in labels and "target.origin" not in labels
