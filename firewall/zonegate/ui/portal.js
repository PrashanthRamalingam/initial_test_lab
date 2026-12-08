'use strict';
const $ = id => document.getElementById(id);

async function call(method, path, body) {
  const res = await fetch(path, { method, headers: { 'X-ZG-Portal': '1', 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}

function show(state) {
  $('product').textContent = state.product + ' network sign-in';
  const signedIn = !!state.user;
  $('fields').classList.toggle('hidden', signedIn || !state.enabled);
  $('go').classList.toggle('hidden', signedIn || !state.enabled);
  $('out').classList.toggle('hidden', !signedIn);
  $('error').textContent = '';
  if (!state.enabled) $('intro').textContent = 'Sign-in is switched off on this network.';
  else if (signedIn) {
    $('intro').textContent = 'You are signed in as ' + state.user + ' until ' +
      new Date(state.expires * 1000).toLocaleString() + '. You can close this page.';
  } else $('intro').textContent = 'Sign in to use this network.';
}

$('form').addEventListener('submit', async ev => {
  ev.preventDefault();
  try {
    show(await call('POST', '/api/portal/login', { username: $('user').value.trim(), password: $('pass').value }));
  } catch (e) { $('error').textContent = e.message; }
  $('pass').value = '';
});
$('out').addEventListener('click', async () => {
  try { show(await call('POST', '/api/portal/logout', {})); } catch (e) { $('error').textContent = e.message; }
});
call('GET', '/api/portal').then(show).catch(e => { $('error').textContent = e.message; });
