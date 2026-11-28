// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem
//
// The GUI's only script besides htmx (LLD Server 12.2: no inline scripts). It adds the CSRF header to htmx requests
// and runs the WebAuthn ceremonies: sign-in and step-up build the same challenge as mmp-approve,
// SHA-256("MMP-LOGIN-v1" || 0x00 || nonce || lowercase server name) (Common 6.2, 6.3, R215), with the browser's own
// origin; a browser approval signs the object digest the server computed for the reviewed request (Common 6.1),
// which the server accepts only where the POLICY allows browser approvals (simple mode).
"use strict";
(function () {
  function csrf() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.getAttribute("content") : "";
  }
  document.addEventListener("htmx:configRequest", function (e) {
    e.detail.headers["X-CSRF-Token"] = csrf();
  });

  function b64u(buf) {
    var s = "", b = new Uint8Array(buf);
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function post(url, body) {
    return fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.error || ("HTTP " + r.status));
        return j;
      });
    });
  }
  function say(el, text, bad) {
    if (!el) return;
    el.textContent = text;
    el.className = bad ? "msg bad" : "msg";
  }
  async function loginChallenge(nonceB64, serverName) {
    var label = new TextEncoder().encode("MMP-LOGIN-v1");
    var nonce = unb64u(nonceB64);
    var host = new TextEncoder().encode(serverName.toLowerCase());
    var b = new Uint8Array(label.length + 1 + nonce.length + host.length);
    b.set(label, 0); b[label.length] = 0; b.set(nonce, label.length + 1); b.set(host, label.length + 1 + nonce.length);
    return new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  }
  function assertionJSON(cred) {
    var r = cred.response, a = {
      raw_id: b64u(cred.rawId), authenticator_data: b64u(r.authenticatorData),
      client_data_json: b64u(r.clientDataJSON), signature: b64u(r.signature)
    };
    if (r.userHandle && r.userHandle.byteLength) a.user_handle = b64u(r.userHandle);
    return a;
  }
  async function signIn(user, finishURL) {
    var b = await post("/ui/auth/begin", { user: user });
    if (!b.credential_ids.length) throw new Error("no security key is registered for this user name");
    var ch = await loginChallenge(b.nonce, b.server_name);
    var cred = await navigator.credentials.get({ publicKey: {
      challenge: ch, rpId: b.rp_id, userVerification: "required", timeout: 120000,
      allowCredentials: b.credential_ids.map(function (id) { return { type: "public-key", id: unb64u(id) }; })
    }});
    return post(finishURL, { challenge_id: b.challenge_id, assertion: assertionJSON(cred) });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var lf = document.getElementById("login-form");
    if (lf) lf.addEventListener("submit", function (e) {
      e.preventDefault();
      var msg = document.getElementById("login-msg");
      say(msg, "Touch your security key…");
      signIn(lf.elements.user.value.trim(), "/ui/auth/finish").then(function () {
        window.location.assign(lf.getAttribute("data-next") || "/");
      }).catch(function (err) { say(msg, "Sign-in failed: " + err.message, true); });
    });

    var su = document.getElementById("stepup-button");
    if (su) su.addEventListener("click", function () {
      var msg = document.getElementById("stepup-msg");
      say(msg, "Touch your security key…");
      signIn(su.getAttribute("data-user"), "/ui/stepup/finish").then(function () {
        say(msg, "Confirmed for 5 minutes. Going back…");
        window.location.assign(su.getAttribute("data-back") || "/");
      }).catch(function (err) { say(msg, "Not confirmed: " + err.message, true); });
    });

    var ab = document.getElementById("approve-button");
    if (ab) ab.addEventListener("click", async function () {
      var msg = document.getElementById("approve-msg");
      var id = ab.getAttribute("data-id");
      ab.disabled = true;
      try {
        say(msg, "Preparing…");
        var b = await post("/ui/approve/" + encodeURIComponent(id) + "/begin", {});
        say(msg, "Touch your security key to approve " + b.digest + "…");
        var cred = await navigator.credentials.get({ publicKey: {
          challenge: unb64u(b.challenge), rpId: b.rp_id, userVerification: "required", timeout: 120000,
          allowCredentials: b.credential_ids.map(function (c) { return { type: "public-key", id: unb64u(c) }; })
        }});
        var res = await post("/ui/approve/" + encodeURIComponent(id) + "/finish", { pending_id: b.pending_id, assertion: assertionJSON(cred) });
        say(msg, res.message);
      } catch (err) {
        say(msg, "Not approved: " + err.message, true);
        ab.disabled = false;
      }
    });

    // After an OIDC sign-in: continue with a new same-site navigation, so the SameSite=Strict session cookie is sent.
    // On the step-up page of an OIDC user: go on to the provider's fresh sign-in (prompt=login, max_age=300; N334, N335).
    var cont = document.getElementById("continue");
    if (cont && cont.getAttribute("data-auto") === "1") window.location.replace(cont.getAttribute("href"));

    document.querySelectorAll("form[data-confirm]").forEach(function (f) {
      f.addEventListener("submit", function (e) {
        if (!window.confirm(f.getAttribute("data-confirm"))) e.preventDefault();
      });
    });
  });
})();
