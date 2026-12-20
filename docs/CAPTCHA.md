# Human verification (CAPTCHA)

Install `tools/proton-hv-capture.user.js` in a userscript manager (Violentmonkey or
Tampermonkey). It runs on `verify.proton.me`, captures the solved CAPTCHA token, and
POSTs it to the running `auth` command, so no copy-paste is needed. It does not solve the
CAPTCHA; you still solve it yourself.

`auth` opens the verification page in your **system default browser**, so the userscript
manager must be installed and enabled in that browser.

## Verify the script is running

Open DevTools (F12) → Console on the `verify.proton.me` page. You should see:

```
[thunderbridge] HV capture active — solve the CAPTCHA, the rest is automatic.
```

After you solve the CAPTCHA it logs `token captured -> sending to thunderbridge`. If the
`HV capture active` line is missing, the script is not running (see below).

## Chromium browsers (Chrome, Brave, Edge)

Under Manifest V3, Tampermonkey needs userscripts explicitly allowed or it silently runs
nothing — and a browser update can reset this. If the `HV capture active` line does not
appear, in the browser that opened the page:

1. Open the extensions page (`brave://extensions`, `chrome://extensions`, ...).
2. Enable **Developer mode** (top-right toggle), and/or open **Tampermonkey → Details**
   and enable **Allow User Scripts** if that toggle is present.
3. Confirm the extension and the `thunderbridge HV token capture` script are both enabled,
   then reload `verify.proton.me`.

## Manual fallback (console, no userscript)

If you cannot install a userscript manager, paste this into the DevTools Console on
`verify.proton.me` **before** solving the CAPTCHA. It captures the solved token, tries to
POST it to the running `auth` command automatically, and also copies it to the clipboard and
prints it so you can paste it into the terminal `>` prompt if the auto-POST is blocked:

```js
(() => {
  const PORT = 8722, seen = new Set();

  function fromMessage(m) {
    if (!m) return null;
    if (typeof m === 'string') { try { m = JSON.parse(m); } catch { return null; } }
    if (typeof m !== 'object') return null;
    const token = m.token || (m.payload && m.payload.token) || (m.data && m.data.token);
    if (!token) return null;
    const kind = String(m.type || (m.payload && m.payload.type) || '');
    if (/captcha|human[_-]?verification/i.test(kind)) return token;
    if (/captcha|human[_-]?verification/i.test(JSON.stringify(m))) return token;
    return null;
  }

  function deliver(token) {
    if (!token || seen.has(token)) return;
    seen.add(token);
    console.log('%c[thunderbridge] TOKEN captured:', 'color:#0f0;font-weight:bold');
    console.log('%c' + token, 'color:#0f0');
    try { navigator.clipboard.writeText(token); console.log('[thunderbridge] copied to clipboard'); } catch {}
    try {
      fetch('http://127.0.0.1:' + PORT + '/token', {
        method: 'POST', body: token, headers: { 'Content-Type': 'text/plain' }, mode: 'no-cors'
      }).then(() => console.log('%c[thunderbridge] sent to thunderbridge — back to the terminal.', 'color:#0f0'))
        .catch(() => console.warn('[thunderbridge] auto-send blocked — paste the token into the terminal.'));
    } catch { console.warn('[thunderbridge] auto-send blocked — paste the token into the terminal.'); }
  }

  // 1) Hook the page's window.parent.postMessage call.
  try {
    const orig = window.postMessage;
    if (orig && !orig.__tb) {
      const hooked = function (m) { const t = fromMessage(m); if (t) deliver(t); return orig.apply(this, arguments); };
      hooked.__tb = true; window.postMessage = hooked;
    }
  } catch {}

  // 2) Also listen for messages delivered to this window (iframe -> parent).
  window.addEventListener('message', (e) => { const t = fromMessage(e.data); if (t) deliver(t); }, true);

  console.log('%c[thunderbridge] HV capture active — solve the CAPTCHA, the rest is automatic.', 'color:#0f0;font-weight:bold');
})();
```

Browsers may block the cross-origin POST to `127.0.0.1` (Chrome/Brave Private Network
Access); that is fine — the token is on your clipboard and in the console, so paste it into
the terminal `>` prompt and press Enter. For a setup that always auto-delivers, install the
userscript above instead.

