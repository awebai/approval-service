"""The page's own functions, exposed to a test and called in Chromium, and the requests they draw."""

import copy
import json
from functools import cache
from importlib.resources import files
from pathlib import Path

from approval_service.definitions import render_display

VECTORS = Path(__file__).parents[1] / "vectors"
OWNER_ACTS = "owner-act-definitions-v1"
REQUESTS = "enforcer-requester-v1"
PERSON = "did:aw:2Uq51iFVLnqmgbVY3vLZtMD5PR87"
# Who asked, as /browser/pending gives it for a team member.
ASKED = {"alias": "ana", "team": "demo"}


def context(browser, width, scheme="light"):
    # The page's CSP refuses the inline module that exposes its functions; the CSP itself is checked on its own
    # in test_look.test_stylesheet_and_fonts_load_under_the_pages_own_csp.
    return browser.new_context(
        viewport={"width": width, "height": 900},
        color_scheme=scheme,
        bypass_csp=True,
    )


def expose(page):
    """The page's drawing functions are private to its module; expose them as window.awsign."""
    page.add_script_tag(
        type="module",
        content=files("approval_service").joinpath("assets/app.mjs").read_text()
        + "\nwindow.awsign = {display, showFailure, showOutcome, showRequests, showSignedIn, showSignedOut,"
        " showRegister, showRegistered, showConfirm, showConfirmed, refresh, run};",
    )
    page.wait_for_function("typeof window.awsign === 'object'")


def call(page, script, *args):
    """Run script with the exposed functions as p and the arguments as args."""
    return page.evaluate(
        f"(args) => {{ const p = window.awsign; {script} }}", list(args)
    )


@cache
def _cases(vector):
    return {
        c["id"]: c
        for c in json.loads((VECTORS / f"{vector}.json").read_text())["cases"]
    }


def case(vector, case_id):
    return copy.deepcopy(_cases(vector)[case_id])


def item(vector, case_id):
    """A frozen request as the page is given it, with the words render_display fills from it. An owner-act
    case carries no digest; the page shows the one it is given."""
    c = case(vector, case_id)
    return {
        "locator": case_id,
        "request": c["request"],
        "digest": c.get("expected_digest", "0" * 64),
        "rendered": render_display(c["request"]),
    }
