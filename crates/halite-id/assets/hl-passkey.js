// Halite ID: passkeys (WebAuthn) in the browser. Buttons with data-passkey="register" or
// data-passkey="signin" ask the server for options, call the browser's WebAuthn API, and
// send the result back. Bytes travel as base64url; the CSRF token goes in X-CSRF-Token.
// Loaded from this origin only (the CSP allows no inline scripts).
"use strict";
(function () {
  function toB64url(buf) {
    const bytes = new Uint8Array(buf);
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function fromB64url(s) {
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }
  async function post(url, csrf, body) {
    const resp = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body || {}),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || "The server refused the request.");
    return data;
  }
  function show(el, text) {
    const out = el.parentElement.querySelector("[data-passkey-status]");
    if (out) out.textContent = text;
  }
  async function register(button) {
    const csrf = button.dataset.csrf;
    const nameField = document.getElementById(button.dataset.nameField || "");
    const field = (id) => (document.getElementById(id) || {}).value || "";
    const opts = await post("/account/passkeys/options", csrf, {
      current: field(button.dataset.currentField),
      code: field(button.dataset.codeField),
    });
    const publicKey = {
      challenge: fromB64url(opts.challenge),
      rp: opts.rp,
      user: { id: fromB64url(opts.user.id), name: opts.user.name, displayName: opts.user.displayName },
      pubKeyCredParams: opts.pubKeyCredParams,
      authenticatorSelection: opts.authenticatorSelection,
      attestation: "none",
      timeout: opts.timeout,
      excludeCredentials: (opts.excludeCredentials || []).map((c) => ({ type: "public-key", id: fromB64url(c) })),
    };
    const cred = await navigator.credentials.create({ publicKey });
    const done = await post("/account/passkeys", csrf, {
      name: nameField ? nameField.value : "",
      clientDataJSON: toB64url(cred.response.clientDataJSON),
      attestationObject: toB64url(cred.response.attestationObject),
    });
    location.assign(done.next || "/account");
  }
  async function signin(button) {
    const csrf = button.dataset.csrf;
    const opts = await post("/login/passkey/options", csrf);
    const publicKey = {
      challenge: fromB64url(opts.challenge),
      rpId: opts.rpId,
      timeout: opts.timeout,
      userVerification: opts.userVerification,
      allowCredentials: opts.allowCredentials.map((c) => ({ type: "public-key", id: fromB64url(c) })),
    };
    const cred = await navigator.credentials.get({ publicKey });
    const done = await post("/login/passkey", csrf, {
      credentialId: toB64url(cred.rawId),
      clientDataJSON: toB64url(cred.response.clientDataJSON),
      authenticatorData: toB64url(cred.response.authenticatorData),
      signature: toB64url(cred.response.signature),
      next: button.dataset.next || "/",
    });
    location.assign(done.next || "/");
  }
  document.addEventListener("click", function (event) {
    const button = event.target instanceof Element ? event.target.closest("[data-passkey]") : null;
    if (!button) return;
    event.preventDefault();
    if (!window.PublicKeyCredential) {
      show(button, "This browser doesn't support passkeys.");
      return;
    }
    show(button, "Follow your browser's prompt…");
    const run = button.dataset.passkey === "register" ? register : signin;
    run(button).catch((e) => show(button, e.name === "NotAllowedError" ? "Cancelled or timed out." : e.message));
  });
})();
