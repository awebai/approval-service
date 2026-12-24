"""The approval row, drawn by the page's own display() in Chromium from frozen requests."""

import json

import pytest
from drawing import OWNER_ACTS, REQUESTS, call, case, item

SHOW = "document.querySelector('#requests').replaceChildren(p.display(args[0]));"


@pytest.fixture
def row(page):
    shown = item(REQUESTS, "presentation-exact-caller")
    call(page, SHOW, shown)
    return page.locator("#requests article"), shown, page


def test_digest_and_other_string_values_are_plain(row):
    article, shown, _ = row
    assert article.count() == 1
    for value in (
        shown["digest"],
        shown["request"]["organisation"],
        shown["request"]["enforcer"]["audience"],
        shown["request"]["act"]["target"]["person"],
    ):
        assert article.get_by_text(value, exact=True).count() == 1
        assert article.get_by_text(json.dumps(value), exact=True).count() == 0


def test_structured_values_keep_their_json_types(row):
    article, shown, _ = row
    technical = article.locator("pre").all_text_contents()
    for value in (shown["request"]["requester"], shown["request"]["act"]):
        assert json.dumps(value, indent=2) in technical
    assert str(shown["request"]["act"]["expected_revision"]) in technical


def test_plain_strings_remain_text_not_markup(row):
    _, shown, page = row
    value = '<img src=x onerror="window.injected=true">'
    shown["request"]["organisation"] = value
    call(page, SHOW, shown)
    article = page.locator("#requests article")
    assert article.get_by_text(value, exact=True).count() == 1
    assert article.locator("img").count() == 0
    assert page.evaluate("window.injected === undefined")


def test_owner_act_words_lead_and_technical_values_stay_folded(row):
    _, _, page = row
    expected = case(OWNER_ACTS, "designate-human-reader")
    call(page, SHOW, item(OWNER_ACTS, "designate-human-reader"))
    article = page.locator("#requests article")
    assert article.locator("h2").text_content() == expected["display"]["heading"]
    assert article.get_by_text(
        expected["display"]["consequence"], exact=True
    ).is_visible()
    assert article.locator("code").text_content() == "9ce0 c026 4c91 4601"
    signing = expected["request"]["act"]["target"]["signing_sha256"]
    assert not article.get_by_text(signing, exact=True).is_visible()
    article.locator("summary").click()
    assert article.get_by_text(signing, exact=True).is_visible()


def test_a_set_shows_no_empty_row_for_the_app_it_does_not_name(row):
    _, _, page = row
    shown = item(OWNER_ACTS, "activate-set-two-installations")
    call(page, SHOW, shown)
    article = page.locator("#requests article")
    facts = shown["request"]["act"]["target"]["facts"]
    assert article.get_by_text(facts["bindings_sha256"], exact=True).is_visible()
    article.locator("summary").click()
    labels = article.locator("details > p").all_text_contents()
    assert "target.aud" in labels
    assert "target.app_id" not in labels and "target.origin" not in labels
