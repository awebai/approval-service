"""Each state of the page says something a person can read, drawn by the page's own functions in Chromium.

The journey that reaches these states against the real service is the image smoke's; here each state is
drawn alone, from data shaped as the service returns it.
"""

import json

import pytest
from drawing import ASKED, OWNER_ACTS, PERSON, REQUESTS, call, expose, item


def text(page, selector):
    return page.locator(selector).inner_text()


def test_a_refusal_is_a_sentence_shown_as_a_failure_with_the_code_folded(page):
    before = text(page, "#status")
    call(page, "p.showFailure(args[0], args[1]);", "credential_not_enrolled", None)
    failure = page.locator("#failure")
    assert failure.is_visible() and failure.get_attribute("role") == "alert"
    assert failure.locator("p").inner_text() == (
        "This key is not set up here. Use the key you enrolled. If you have never enrolled one, "
        "you need an enrollment link first."
    )
    code = failure.locator("details code")
    assert not code.is_visible()
    failure.locator("summary").click()
    assert code.inner_text() == "credential_not_enrolled"
    assert text(page, "#status") == before


@pytest.mark.parametrize(
    "code, organisation, sentence",
    [
        (
            "NotAllowedError",
            None,
            "The key was not used. Try again, and touch or unlock your key when the browser asks.",
        ),
        (
            "enrollment_not_found",
            None,
            "This link no longer works. Ask the person who sent it for a new one.",
        ),
        (
            "grade_insufficient",
            "example.com",
            "This key cannot be used for example.com. Use a different security key or passkey.",
        ),
        (
            "grade_insufficient",
            None,
            "This key cannot be used here. Use a different security key or passkey.",
        ),
        (
            "enrollment_not_active",
            None,
            "Your key is registered but not active yet. The person who sent you the enrollment link has to activate it.",
        ),
        ("session_expired", "example.com", "You were signed out. Sign in again."),
        (
            "request_expired",
            "example.com",
            "This request is no longer waiting. It expired or was already answered.",
        ),
        (
            "snapshot_unavailable",
            None,
            "awsign cannot check this right now. Try again in a minute.",
        ),
        (
            "binding_mismatch",
            None,
            (
                "Something went wrong. Try again; if it keeps failing, give the code under Technical details "
                "to the person who sent you here."
            ),
        ),
    ],
)
def test_each_refusal_family_has_its_sentence(page, code, organisation, sentence):
    call(page, "p.showFailure(args[0], args[1]);", code, organisation)
    assert text(page, "#failure p") == sentence
    assert "w3.org" not in text(page, "main")


def test_after_approving_the_page_says_what_was_approved(page):
    shown = item(OWNER_ACTS, "designate-human-reader")
    call(page, "p.showOutcome(args[0], 'approve');", shown)
    # The act's question already names who and where; the line ends with it.
    assert text(page, "#outcome") == (
        "Approved: " + shown["rendered"]["heading"].removesuffix("?") + "."
    )


def test_after_canceling_the_page_says_nothing_was_changed(page):
    call(
        page,
        "p.showOutcome(args[0], 'deny');",
        item(REQUESTS, "presentation-exact-caller"),
    )
    assert text(page, "#outcome") == "Canceled. Nothing was changed."


def test_one_request_at_a_time_with_a_count(page):
    waiting = [
        item(OWNER_ACTS, "designate-human-reader"),
        item(OWNER_ACTS, "activate-registration"),
        item(OWNER_ACTS, "revoke-registration"),
    ]
    call(page, "p.showRequests({requests: args[0]}, () => {});", waiting)
    assert page.locator("#requests article").count() == 1
    assert text(page, "#requests h2") == waiting[0]["rendered"]["heading"]
    assert text(page, "#count") == "1 of 3"
    call(page, "p.showRequests({requests: args[0]}, () => {});", waiting[:1])
    assert not page.locator("#count").is_visible()


def test_a_request_answers_through_its_own_buttons(page):
    shown = item(OWNER_ACTS, "designate-human-reader")
    call(
        page,
        "p.showRequests({requests: [args[0]]}, (shown, act) => { window.answered = [shown.locator, act]; });",
        shown,
    )
    page.get_by_role("button", name="Cancel").click()
    assert page.evaluate("window.answered") == [shown["locator"], "deny"]
    page.get_by_role("button", name=shown["rendered"]["action"]).click()
    assert page.evaluate("window.answered") == [shown["locator"], "approve"]


def test_nothing_waiting_says_so(page):
    call(page, "p.showRequests({requests: []}, () => {});")
    assert text(page, "#requests") == "Nothing is waiting for your approval."


def test_signed_in_names_the_organization_and_keeps_the_id_one_click_away(page):
    call(
        page,
        "p.showSignedIn(args[0]);",
        {"person": PERSON, "organisation": "example.com"},
    )
    assert text(page, "#status") == "Signed in to example.com"
    assert not page.locator("#login").is_visible()
    assert not page.get_by_text(PERSON).is_visible()
    page.locator("#identity summary").click()
    assert text(page, "#identity code") == PERSON


def test_a_refusal_that_is_not_a_sign_out_leaves_the_page_signed_in(page):
    # This service has no database, so it answers the list with internal_error, as when its database fails.
    call(
        page,
        "p.showSignedIn(args[0]); p.run(() => p.refresh());",
        {"organisation": "customer.example", "person": PERSON},
    )
    page.locator("#failure").wait_for()
    assert (
        text(page, "#failure p")
        == "awsign cannot check this right now. Try again in a minute."
    )
    assert text(page, "#status") == "Signed in to customer.example"
    assert not page.locator("#login").is_visible()


def test_enrolment_shows_one_step_at_a_time(page):
    call(page, "p.showRegister(args[0]);", "example.com")
    assert not page.locator("#login").is_visible()
    assert text(page, "#enrollment h2") == "Set up your approval key"
    assert text(page, "#enrollment p") == (
        "An approval key is a passkey or security key you use to approve changes in example.com. "
        "Register one now; a second is a spare in case you lose the first."
    )
    buttons = page.locator("main button:visible")
    assert buttons.all_inner_texts() == ["Register a key"]

    call(page, "p.showRegistered();")
    # The heading, then what happened and what next, then the button.
    assert text(page, "#enrollment p") == (
        "Key registered. Register a second one if you have it. Then the person who sent you the link has "
        "to continue. Keep the link: you come back to it to confirm."
    )
    heading = page.locator("#enrollment h2").bounding_box()["y"]
    words = page.locator("#enrollment p").bounding_box()["y"]
    assert heading < words < page.locator("#register").bounding_box()["y"]
    assert buttons.all_inner_texts() == ["Register another key"]


def test_the_enrolment_confirmation_button_follows_what_it_confirms(page):
    shown = item(REQUESTS, "creation-is-not-effect")
    call(page, "p.showConfirm(args[0]);", shown)
    assert page.locator("main button:visible").all_inner_texts() == [
        "Confirm with your key"
    ]
    article = page.locator("#requests article")
    # The definition's own words: a question, what it does, then the button, then the facts.
    assert (
        text(page, "#requests h2") == "Confirm your approval keys for customer.example?"
    )
    consequence = article.get_by_text(
        "The keys you just registered become the keys you approve with in customer.example.",
        exact=True,
    ).bounding_box()
    button = article.get_by_role("button", name="Confirm with your key").bounding_box()
    rest = article.locator("dt", has_text="Organization").bounding_box()
    assert consequence["y"] < button["y"] < rest["y"]

    call(page, "p.showConfirmed();")
    assert page.locator("#requests").inner_text() == ""
    assert page.locator("main button:visible").count() == 0
    assert text(page, "#status") == (
        "Confirmed. The person who sent you the link has to activate your key before you can sign in with it."
    )


def test_an_ended_session_leaves_the_sign_in_page_with_its_refusal(page):
    sign_in = text(page, "#status")
    # A pending action whose call meets an ended session, through the page's own run().
    call(
        page,
        "p.showSignedIn(args[0]); p.showOutcome(args[1], 'deny');"
        " p.showRequests({requests: [args[1], args[1]]}, () => p.run(async () => { throw new Error('session_expired'); }));",
        {"person": PERSON, "organisation": "example.com"},
        item(OWNER_ACTS, "designate-human-reader"),
    )
    page.get_by_role("button", name="Cancel").click()
    page.locator("#failure").wait_for()
    assert text(page, "#status") == sign_in
    assert text(page, "#failure p") == "You were signed out. Sign in again."
    for gone in ("#identity", "#outcome", "#count", "#requests article"):
        assert not page.locator(gone).is_visible(), gone
    # Sign in is back, and the keyboard reaches it after the refusal's details.
    page.locator("main > h1").click()
    walked = []
    for _ in range(3):
        page.keyboard.press("Tab")
        walked.append(page.evaluate("document.activeElement.textContent"))
    assert walked[:2] == ["Technical details", "Sign in with an approval key"]


def enrolment_page(page, origin):
    # The enrolment route without a link: the page draws nothing by itself.
    page.goto(origin + "/enroll")
    expose(page)


def test_an_ended_window_on_the_enrolment_page_asks_to_open_the_link_again(
    page,
    origin,
):
    enrolment_page(page, origin)
    call(
        page,
        "p.showRegister(args[0]); p.showFailure('challenge_expired', args[0]);",
        "example.com",
    )
    assert (
        text(page, "#failure p")
        == "This took too long. Open your enrollment link again."
    )
    assert not page.locator("#login").is_visible()


def test_an_ended_window_before_the_enrolment_form_shows_asks_the_same(
    page,
    origin,
):
    # Another tab can replace the browser token between this tab's first two calls.
    enrolment_page(page, origin)
    # As a link opens: Sign in hidden, the form not yet shown, the first call refused.
    call(
        page,
        "document.getElementById('login').hidden = true;"
        " p.run(async () => { throw new Error('csrf_invalid'); });",
    )
    page.locator("#failure").wait_for()
    assert (
        text(page, "#failure p")
        == "This took too long. Open your enrollment link again."
    )
    assert not page.locator("#login").is_visible()


def test_a_request_changed_since_it_was_shown_is_shown_again_before_any_key_prompt(
    page,
    origin,
):
    shown = item(REQUESTS, "creation-is-not-effect")
    changed = item(REQUESTS, "creation-is-not-effect")
    changed["digest"] = "b" * 64
    changed["request"]["act"]["expected_revision"] += 1
    answers = [shown, changed]

    def options(route):
        answer = answers.pop(0)
        body = {
            "request": answer["request"],
            "digest": answer["digest"],
            "rendered": answer["rendered"],
            "id": "x",
        }
        route.fulfill(json=body)

    # Played back, not the service: a request that changes between two calls needs an open enrollment and a
    # registry, which the integration suite and the image smoke have and this service, with no database, does not.
    page.route(
        "**/browser/enrollment/options",
        lambda r: r.fulfill(json={"organisation": "customer.example", "csrf": "c"}),
    )
    page.route("**/browser/enrollment/confirmation/options", options)
    page.add_init_script(
        "navigator.credentials.get = async () => { window.prompted = true; throw new Error('no'); };"
    )
    page.goto(origin + "/enroll#link")
    page.get_by_role("button", name="Confirm with your key").click()
    # The digest and the act sit under Technical details, closed.
    page.locator("pre", has_text="b" * 64).wait_for(state="attached")
    # The new request is on screen, with its own button; the key was never asked.
    assert not answers
    assert page.evaluate("window.prompted === undefined")
    assert page.get_by_role("button", name="Confirm with your key").count() == 1
    # Said, where a screen reader hears it, and focus on the new request's heading.
    assert (
        text(page, "#outcome")
        == "This request changed while you were reading it. Nothing was confirmed. Read it again before you confirm."
    )
    assert page.locator("#outcome").get_attribute("role") == "status"
    assert page.evaluate(
        "document.activeElement === document.querySelector('#requests h2')"
    )
    assert (
        json.loads(
            page.locator("pre", has_text="expected_revision").first.text_content()
        )["expected_revision"]
        == (changed["request"]["act"]["expected_revision"])
    )


def test_a_team_member_request_says_who_asked_before_the_buttons(page):
    shown = {**item(OWNER_ACTS, "designate-human-reader"), "asked_by": ASKED}
    call(page, "p.showRequests({requests: [args[0]]}, () => {});", shown)
    article = page.locator("#requests article")
    asked = article.get_by_text("Asked by ana in demo", exact=True)
    code = article.locator(".check-code").bounding_box()
    button = article.locator(".actions button").first.bounding_box()
    assert code["y"] < asked.bounding_box()["y"] < button["y"]


def test_a_request_without_a_verified_asker_says_nothing_about_who_asked(page):
    call(
        page,
        "p.showRequests({requests: [args[0]]}, () => {});",
        item(OWNER_ACTS, "designate-human-reader"),
    )
    assert page.locator("#requests .asked").count() == 0


def test_a_technical_request_keeps_its_record_without_asked_by(page):
    # human.add from a team member: its layout waits for its words, and stays as it was.
    call(
        page,
        "p.showRequests({requests: [args[0]]}, () => {});",
        {**item(REQUESTS, "presentation-exact-caller"), "asked_by": ASKED},
    )
    assert page.locator("#requests h2").text_content() == "Add a human"
    assert page.locator("#requests .asked").count() == 0
