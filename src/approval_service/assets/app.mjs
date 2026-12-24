// All assets and display definitions are local. No external scripts or links.
const status = document.querySelector('#status');
const login = document.querySelector('#login');
const list = document.querySelector('#requests');
let csrf;
let enrollment;
const locator = decodeURIComponent(location.hash.slice(1));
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
  delete publicKey.id; delete publicKey.deadline; delete publicKey.request; delete publicKey.display; delete publicKey.digest;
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
// Words filled from the checked act by the bundled definition: the act in the
// person's words, the one value to compare, then a quiet list of facts.
function rendered(item) {
  const r = item.rendered;
  const box = document.createElement('article');
  const heading = document.createElement('h2'); heading.textContent = r.heading; box.append(heading);
  const consequence = document.createElement('p'); consequence.textContent = r.consequence; box.append(consequence);
  if (r.check_code) {
    const code = document.createElement('section'); code.className = 'check-code';
    const label = document.createElement('h3'); label.textContent = r.check_code.label;
    const value = document.createElement('p'); const mono = document.createElement('code');
    mono.textContent = r.check_code.value; value.append(mono);
    const note = document.createElement('p'); note.textContent = r.check_code.note;
    code.append(label, value, note); box.append(code);
  }
  box.append(actions());
  const facts = document.createElement('dl');
  for (const field of r.fields) {
    const term = document.createElement('dt'); term.textContent = field.label;
    const detail = document.createElement('dd'); detail.textContent = field.value;
    facts.append(term, detail);
  }
  box.append(facts);
  const details = document.createElement('details');
  const summary = document.createElement('summary'); summary.textContent = 'Technical details'; details.append(summary);
  show('Reference', r.reference, details);
  show('Requester', item.request.requester, details);
  show('Enforcer', item.request.enforcer.audience, details);
  for (const field of r.technical_fields.filter(f => f !== 'organisation')) {
    show(field, field.split('.').reduce((v, part) => v?.[part], item.request.act), details);
  }
  show('Exact act', item.request.act, details);
  show('Deadline', new Date(item.request.deadline * 1000).toISOString(), details);
  show('Full request commitment', item.digest, details);
  box.append(details);
  return box;
}
function display(item) {
  if (item.rendered?.action) return rendered(item);
  const box = document.createElement('article');
  const heading = document.createElement('h2'); heading.textContent = item.display.heading; box.append(heading);
  show('What this approves', item.display.consequence, box);
  show('Requester', item.request.requester, box);
  box.append(actions());
  show('Enforcer', item.request.enforcer.audience, box);
  show('Organisation', item.request.organisation, box);
  for (const field of item.display.technical_fields.filter(f => f !== 'organisation')) {
    const value = field.split('.').reduce((v, part) => v?.[part], item.request.act);
    show(field, value, box);
  }
  show('Exact act', item.request.act, box);
  show('Deadline', new Date(item.request.deadline * 1000).toISOString(), box);
  show('Full request commitment', item.digest, box);
  return box;
}
async function refresh() {
  const response = await fetch('/browser/pending', {credentials: 'same-origin'});
  const body = await response.json();
  // The sign-in button is for a person who is not signed in, and only them.
  login.hidden = response.ok;
  if (!response.ok) throw new Error(body.error?.code ?? 'Sign in again');
  list.replaceChildren(); status.textContent = `Signed in as ${body.person}`;
  for (const item of body.requests) {
    const box = display(item);
    const words = item.rendered?.action ? [[item.rendered.action, 'approve'], ['Cancel', 'deny']] : [['Approve', 'approve'], ['Deny', 'deny']];
    for (const [text, act] of words) {
      const button = document.createElement('button'); button.textContent = text;
      button.onclick = () => run(async () => {
        const selection = {locator: item.locator, csrf};
        if (act === 'deny') await post('/browser/approval/deny', selection);
        else {
          const options = await post('/browser/approval/options', selection);
          const credential = await get(options);
          await post('/browser/approval/finish', {...selection, id: options.id, assertion: assertion(credential)});
        }
        await refresh();
      });
      box.querySelector('.actions').append(button);
    }
    list.append(box);
  }
}
async function run(action) {
  try { await action(); } catch (error) { status.textContent = error.message; }
}
login.onclick = () => run(async () => {
  const options = await post('/browser/login/options', {});
  const credential = await get(options);
  const body = await post('/browser/login/finish', {id: options.id, assertion: assertion(credential), user_handle: encoded(credential.response.userHandle)});
  csrf = body.csrf; await refresh();
});
if (location.pathname === '/enroll' && locator) {
  document.querySelector('#enrollment').hidden = false;
  status.textContent = 'Register a key for the enrollment opened by your issuer.';
}
document.querySelector('#register').onclick = () => run(async () => {
  enrollment = await post('/browser/enrollment/options', {locator});
  const options = enrollment.public_key;
  const credential = await navigator.credentials.create({publicKey: {...options, challenge: bytes(options.challenge), user: {...options.user, id: bytes(options.user.id)}}});
  await post('/browser/enrollment/register', {locator, csrf: enrollment.csrf, registration: {id: encoded(credential.rawId), client_data_json: encoded(credential.response.clientDataJSON), attestation_object: encoded(credential.response.attestationObject)}, client_extension_results: credential.getClientExtensionResults()});
  status.textContent = 'Key registered. Register a second key if available, then ask your issuer to prepare enrollment confirmation.';
});
document.querySelector('#confirm').onclick = () => run(async () => {
  enrollment = await post('/browser/enrollment/options', {locator});
  const options = await post('/browser/enrollment/confirmation/options', {locator, csrf: enrollment.csrf});
  list.replaceChildren(display({request: options.request, digest: options.digest, display: options.display}));
  const button = document.createElement('button'); button.textContent = 'Confirm with your key';
  button.onclick = () => run(async () => {
    const credential = await get(options);
    await post('/browser/enrollment/confirmation/finish', {locator, csrf: enrollment.csrf, id: options.id, assertion: assertion(credential)});
    status.textContent = 'Enrollment confirmed. Your issuer must commit your identity and activate the enrollment before sign-in.';
    list.replaceChildren();
  });
  list.append(button);
});
