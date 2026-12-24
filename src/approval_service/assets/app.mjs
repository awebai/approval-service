// All assets and display definitions are local. No external scripts or links.
const status = document.querySelector('#status');
const login = document.querySelector('#login');
const list = document.querySelector('#requests');
let csrf;
let enrollment;
const locator = decodeURIComponent(location.hash.slice(1));
// The enrollment page is its route, from the first call on, before its form is shown.
const enrolling = location.pathname === '/enroll';
function bytes(text) {
  const raw = atob(text.replaceAll('-', '+').replaceAll('_', '/'));
  return Uint8Array.from(raw, ch => ch.charCodeAt(0));
}
function encoded(buffer) {
  const input = new Uint8Array(buffer); let raw = '';
  for (let start = 0; start < input.length; start += 4096) raw += String.fromCharCode(...input.subarray(start, start + 4096));
  return btoa(raw).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}
async function post(path, value) {
  const response = await fetch(path, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(value)});
  const body = await response.json();
  if (!response.ok) throw new Error(body.error?.code ?? 'Request failed');
  return body;
}
function assertion(credential) {
  return {id: encoded(credential.rawId), client_data_json: encoded(credential.response.clientDataJSON), authenticator_data: encoded(credential.response.authenticatorData), signature: encoded(credential.response.signature)};
}
async function get(options) {
  const publicKey = {...options, challenge: bytes(options.challenge)};
  delete publicKey.id; delete publicKey.deadline; delete publicKey.request; delete publicKey.rendered; delete publicKey.digest;
  if (publicKey.allowCredentials) publicKey.allowCredentials = publicKey.allowCredentials.map(c => ({...c, id: bytes(c.id)}));
  return navigator.credentials.get({publicKey});
}
// Where a request's buttons go: after what it does, before the values kept for checking.
function actions() {
  const group = document.createElement('div'); group.className = 'actions'; return group;
}
function show(label, value, parent) {
  const title = document.createElement('p'); title.textContent = label; parent.append(title);
  const content = document.createElement('pre'); content.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2); parent.append(content);
}
// A request, from the words its bundled definition fills from the checked act: what it does
// in the person's words, the one value to compare, the buttons, a quiet list of facts, then the
// technical record. A definition without person words yet (its action is null) is technical on
// purpose: its consequence is labelled, the requester shows before the buttons, and its record
// lies open, since it has no facts to show instead.
function display(item) {
  const r = item.rendered;
  const worded = r.action !== null;
  const box = document.createElement('article');
  const heading = document.createElement('h2'); heading.textContent = r.heading; box.append(heading);
  if (worded) {
    const consequence = document.createElement('p'); consequence.textContent = r.consequence; box.append(consequence);
  } else {
    show(WORDS.approves, r.consequence, box);
    show('Requester', item.request.requester, box);
  }
  if (r.check_code) {
    const code = document.createElement('section'); code.className = 'check-code';
    const label = document.createElement('h3'); label.textContent = r.check_code.label;
    const value = document.createElement('p'); const mono = document.createElement('code');
    mono.textContent = r.check_code.value; value.append(mono);
    const note = document.createElement('p'); note.textContent = r.check_code.note;
    code.append(label, value, note); box.append(code);
  }
  // Who asks, only when the service verified it: a team member's alias and team. A
  // technical-on-purpose request keeps its record as it was, without this line.
  if (worded && item.asked_by) {
    const asked = document.createElement('p'); asked.className = 'asked';
    asked.textContent = WORDS.askedBy(item.asked_by); box.append(asked);
  }
  box.append(actions());
  if (r.fields.length) {
    const facts = document.createElement('dl');
    for (const field of r.fields) {
      const term = document.createElement('dt'); term.textContent = field.label;
      const detail = document.createElement('dd'); detail.textContent = field.value;
      facts.append(term, detail);
    }
    box.append(facts);
  }
  let record = box;
  if (worded) {
    record = document.createElement('details');
    const summary = document.createElement('summary'); summary.textContent = WORDS.technical; record.append(summary);
    show('Reference', r.reference, record);
    show('Requester', item.request.requester, record);
  }
  show('Enforcer', item.request.enforcer.audience, record);
  if (!worded) show('Organization', item.request.organisation, record);
  for (const field of r.technical_fields.filter(f => f !== 'organisation')) {
    // An act family without the member (a set names no single app) shows no row.
    const value = field.split('.').reduce((v, part) => v?.[part], item.request.act);
    if (value !== undefined) show(field, value, record);
  }
  show('Exact act', item.request.act, record);
  show('Deadline', new Date(item.request.deadline * 1000).toISOString(), record);
  show('Full request commitment', item.digest, record);
  if (worded) box.append(record);
  return box;
}
// The page's own words, drafted by aweb-cloud-expert-customer-path; Juan decides them. The act's words come
// from its hashed definition, never from here.
const WORDS = {
  signedIn: organisation => `Signed in to ${organisation}`,
  nothing: 'Nothing is waiting for your approval.',
  count: (at, of) => `${at} of ${of}`,
  approved: heading => `Approved: ${heading.replace(/\?$/, '')}.`,
  canceled: 'Canceled. Nothing was changed.',
  askedBy: ({alias, team}) => `Asked by ${alias} in ${team}`,
  changed: 'This request changed while you were reading it. Nothing was confirmed. Read it again before you confirm.',
  enrol: organisation => `An approval key is a passkey or security key you use to approve changes in ${organisation}. Register one now; a second is a spare in case you lose the first.`,
  registered: 'Key registered. Register a second one if you have it. Then the person who sent you the link has to continue. Keep the link: you come back to it to confirm.',
  registerAnother: 'Register another key',
  confirmed: 'Confirmed. The person who sent you the link has to activate your key before you can sign in with it.',
  technical: 'Technical details',
  approves: 'What this approves',
  approve: 'Approve',
  deny: 'Deny',
  cancel: 'Cancel',
};
// A refusal is one sentence that says what is wrong and what to do; the service's code stays under the
// technical details. Codes not named here take the general sentence.
const REFUSALS = {
  key_not_used: () => 'The key was not used. Try again, and touch or unlock your key when the browser asks.',
  link: () => 'This link no longer works. Ask the person who sent it for a new one.',
  key_refused: organisation => organisation ? `This key cannot be used for ${organisation}. Use a different security key or passkey.`
    : 'This key cannot be used here. Use a different security key or passkey.',
  key_registered: () => 'This key is already registered. Use a different one.',
  key_limit: () => 'You have registered as many keys as you can.',
  confirming: () => 'This is already being confirmed in another window. Finish there.',
  not_enrolled: () => 'This key is not set up here. Use the key you enrolled. If you have never enrolled one, you need an enrollment link first.',
  not_active: () => 'Your key is registered but not active yet. The person who sent you the enrollment link has to activate it.',
  signed_out: () => 'You were signed out. Sign in again.',
  too_long: () => 'This took too long. Open your enrollment link again.',
  gone: () => 'This request is no longer waiting. It expired or was already answered.',
  backup: organisation => organisation ? `This key can no longer be used for ${organisation}: it can be copied to other devices, and ${organisation} only accepts keys that cannot. Use your other key, or ask for a new enrollment link.`
    : 'This key can no longer be used here: it can be copied to other devices, and only keys that cannot are accepted. Use your other key, or ask for a new enrollment link.',
  unavailable: () => 'awsign cannot check this right now. Try again in a minute.',
  other: () => 'Something went wrong. Try again; if it keeps failing, give the code under Technical details to the person who sent you here.',
};
const FAMILIES = {
  NotAllowedError: 'key_not_used',
  enrollment_not_found: 'link', enrollment_expired: 'link', enrollment_browser_expired: 'link', enrollment_not_pending: 'link',
  attestation_profile_unsupported: 'key_refused', grade_insufficient: 'key_refused', enterprise_attestation_refused: 'key_refused',
  identifying_attestation_refused: 'key_refused', registration_uv_required: 'key_refused', discoverable_credential_required: 'key_refused',
  duplicate_credential: 'key_registered', credential_conflict: 'key_registered',
  credential_limit: 'key_limit',
  enrollment_already_confirming: 'confirming',
  credential_not_enrolled: 'not_enrolled',
  enrollment_not_active: 'not_active',
  session_expired: 'signed_out', session_invalid: 'signed_out', session_token_invalid: 'signed_out', csrf_invalid: 'signed_out',
  challenge_expired: 'signed_out', sign_in_again: 'signed_out',
  request_expired: 'gone', request_not_found: 'gone', already_decided: 'gone', selection_conflict: 'gone',
  credential_backup_eligible: 'backup',
  rate_limited: 'unavailable', internal_error: 'unavailable',
};
function family(code) {
  return FAMILIES[code] ?? (code.endsWith('_unavailable') ? 'unavailable' : 'other');
}
const failure = document.querySelector('#failure');
const outcome = document.querySelector('#outcome');
const count = document.querySelector('#count');
const identity = document.querySelector('#identity');
const enrollmentSection = document.querySelector('#enrollment');
const register = document.querySelector('#register');
let organisation;
// The sign-in words are the page's own, as it first loads.
const signIn = status.textContent;

// What the page shows. Each takes the data it shows and nothing else, so every state can be drawn alone.
function showFailure(code, where) {
  // On an enrollment page nobody is signed in: an ended window means opening the link again.
  const name = family(code) === 'signed_out' && enrolling ? 'too_long' : family(code);
  const sentence = document.createElement('p'); sentence.textContent = REFUSALS[name](where);
  const details = document.createElement('details');
  const summary = document.createElement('summary'); summary.textContent = WORDS.technical;
  const value = document.createElement('code'); value.textContent = code;
  details.append(summary, value);
  failure.replaceChildren(sentence, details); failure.hidden = false;
}
// A session that has ended leaves the sign-in page, with nothing of what was shown under it.
function showSignedOut() {
  status.textContent = signIn; login.hidden = false; identity.hidden = true;
  outcome.hidden = true; count.hidden = true; list.replaceChildren();
}
function showSignedIn(body) {
  login.hidden = true;
  status.textContent = WORDS.signedIn(body.organisation);
  identity.querySelector('code').textContent = body.person; identity.hidden = false;
}
function showOutcome(item, act) {
  outcome.textContent = act === 'approve' ? WORDS.approved(item.rendered.heading) : WORDS.canceled;
  outcome.hidden = false;
}
// One request at a time, the first that waits; its buttons say the act and Cancel, after what it does.
function showRequests(body, answer) {
  list.replaceChildren();
  count.hidden = body.requests.length < 2; count.textContent = WORDS.count(1, body.requests.length);
  if (!body.requests.length) {
    const nothing = document.createElement('p'); nothing.textContent = WORDS.nothing; list.append(nothing); return;
  }
  const item = body.requests[0];
  const box = display(item);
  const r = item.rendered;
  const words = r.action !== null ? [[r.action, 'approve'], [WORDS.cancel, 'deny']] : [[WORDS.approve, 'approve'], [WORDS.deny, 'deny']];
  for (const [text, act] of words) {
    const button = document.createElement('button'); button.textContent = text;
    button.onclick = () => answer(item, act);
    box.querySelector('.actions').append(button);
  }
  list.append(box);
}
// Enrollment, one step at a time: register a key, and another once one is registered; then, once the
// request is open, confirm it; then done. Each step draws the enrollment section as that step has it:
// its words and the register button, or neither.
function enrollmentStep(words) {
  enrollmentSection.hidden = false; login.hidden = true;
  const text = enrollmentSection.querySelector('p');
  text.hidden = register.hidden = words === null;
  if (words !== null) text.textContent = words;
}
function showRegister(where) {
  enrollmentStep(WORDS.enrol(where));
}
function showRegistered() {
  enrollmentStep(WORDS.registered);
  register.textContent = WORDS.registerAnother; register.className = 'another';
}
function showConfirm(confirmation) {
  enrollmentStep(null);
  enrollmentSection.querySelector('h2').hidden = true;
  const box = display(confirmation);
  const button = document.createElement('button'); button.textContent = confirmation.rendered.action;
  box.querySelector('.actions').append(button);
  list.replaceChildren(box);
  return button;
}
function showConfirmed() {
  enrollmentStep(null);
  list.replaceChildren(); status.textContent = WORDS.confirmed;
}

async function refresh() {
  const response = await fetch('/browser/pending', {credentials: 'same-origin'});
  const body = await response.json();
  // The sign-in button is for a person who is not signed in, and only them.
  login.hidden = response.ok;
  if (!response.ok) throw new Error(body.error?.code ?? 'sign_in_again');
  organisation = body.organisation;
  showSignedIn(body);
  showRequests(body, (item, act) => run(async () => {
    const selection = {locator: item.locator, csrf};
    try {
      if (act === 'deny') await post('/browser/approval/deny', selection);
      else {
        const options = await post('/browser/approval/options', selection);
        const credential = await get(options);
        await post('/browser/approval/finish', {...selection, id: options.id, assertion: assertion(credential)});
      }
    } catch (error) {
      // A request that is no longer waiting leaves the page with its refusal; the next one, if any, takes its place.
      if (family(error.message) === 'gone') await refresh();
      throw error;
    }
    showOutcome(item, act);
    await refresh();
  }));
}
async function run(action) {
  failure.hidden = true; outcome.hidden = true;
  try { await action(); } catch (error) {
    const code = error.name === 'Error' ? error.message : error.name;
    if (family(code) === 'signed_out' && !enrolling) showSignedOut();
    showFailure(code, organisation);
  }
}
login.onclick = () => run(async () => {
  const options = await post('/browser/login/options', {});
  const credential = await get(options);
  const body = await post('/browser/login/finish', {id: options.id, assertion: assertion(credential), user_handle: encoded(credential.response.userHandle)});
  csrf = body.csrf; await refresh();
});
// The enrollment's browser token and organisation, and its key's registration options.
async function enrollmentOptions() {
  enrollment = await post('/browser/enrollment/options', {locator});
  organisation = enrollment.organisation;
}
// Each ceremony takes fresh options: the service gives a browser two minutes for one.
async function confirmationOptions() {
  await enrollmentOptions();
  return post('/browser/enrollment/confirmation/options', {locator, csrf: enrollment.csrf});
}
if (enrolling && locator) {
  login.hidden = true; status.textContent = '';
  run(async () => {
    let options;
    try { options = await confirmationOptions(); } catch (error) {
      if (error.message !== 'request_not_found') throw error;
      showRegister(organisation); return;
    }
    confirmStep(options);
  });
}
// The key signs only the request on screen: if it changed since it was drawn, draw the new one and wait.
function confirmStep(options) {
  showConfirm({request: options.request, digest: options.digest, rendered: options.rendered}).onclick = () => run(async () => {
    const fresh = await confirmationOptions();
    if (fresh.digest !== options.digest) {
      // Said, and the person taken to the new request's heading: the old button they pressed is gone.
      confirmStep(fresh);
      outcome.textContent = WORDS.changed; outcome.hidden = false;
      const heading = list.querySelector('h2'); heading.tabIndex = -1; heading.focus();
      return;
    }
    const credential = await get(fresh);
    await post('/browser/enrollment/confirmation/finish', {locator, csrf: enrollment.csrf, id: fresh.id, assertion: assertion(credential)});
    showConfirmed();
  });
}
register.onclick = () => run(async () => {
  await enrollmentOptions();
  const options = enrollment.public_key;
  const credential = await navigator.credentials.create({publicKey: {...options, challenge: bytes(options.challenge), user: {...options.user, id: bytes(options.user.id)}}});
  await post('/browser/enrollment/register', {locator, csrf: enrollment.csrf, registration: {id: encoded(credential.rawId), client_data_json: encoded(credential.response.clientDataJSON), attestation_object: encoded(credential.response.attestationObject)}, client_extension_results: credential.getClientExtensionResults()});
  showRegistered();
});
