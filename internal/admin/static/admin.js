(() => {
  "use strict";

  const b64urlToBuf = (value) => {
    const s = String(value).replace(/-/g, "+").replace(/_/g, "/");
    const padded = s + "=".repeat((4 - (s.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  };

  const bufToB64url = (buffer) => {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const csrfToken = () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  };

  const postJSON = async (url, body) => {
    const headers = { "X-CSRF-Token": csrfToken() };
    const init = {
      method: "POST",
      credentials: "same-origin",
      headers,
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const res = await fetch(url, init);
    let data = null;
    try {
      data = await res.json();
    } catch (_) {
      data = null;
    }
    if (!res.ok) {
      const message = data && data.error ? data.error : "リクエストに失敗しました (" + res.status + ")";
      throw new Error(message);
    }
    return data;
  };

  const prepareCreationOptions = (creation) => {
    const pk = creation.publicKey;
    const out = {
      ...pk,
      challenge: b64urlToBuf(pk.challenge),
      user: { ...pk.user, id: b64urlToBuf(pk.user.id) },
    };
    if (pk.excludeCredentials) {
      out.excludeCredentials = pk.excludeCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
    }
    return out;
  };

  const prepareRequestOptions = (assertion) => {
    const pk = assertion.publicKey;
    const out = { ...pk, challenge: b64urlToBuf(pk.challenge) };
    if (pk.allowCredentials) {
      out.allowCredentials = pk.allowCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
    }
    return out;
  };

  const credentialToJSON = (cred) => {
    const response = {
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      attestationObject: bufToB64url(cred.response.attestationObject),
    };
    if (typeof cred.response.getTransports === "function") {
      response.transports = cred.response.getTransports();
    }
    const out = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response,
      clientExtensionResults:
        typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
    };
    if (cred.authenticatorAttachment) {
      out.authenticatorAttachment = cred.authenticatorAttachment;
    }
    return out;
  };

  const assertionToJSON = (cred) => {
    const response = {
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      authenticatorData: bufToB64url(cred.response.authenticatorData),
      signature: bufToB64url(cred.response.signature),
    };
    if (cred.response.userHandle) {
      response.userHandle = bufToB64url(cred.response.userHandle);
    }
    return {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response,
      clientExtensionResults:
        typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
    };
  };

  const errorMessage = (err, fallback) => {
    if (err && typeof err.message === "string" && err.message !== "") {
      return err.message;
    }
    return fallback;
  };

  const loginButton = document.getElementById("passkey-login-btn");
  if (loginButton) {
    loginButton.addEventListener("click", async () => {
      const status = document.getElementById("passkey-login-status");
      loginButton.disabled = true;
      if (status) status.textContent = "パスキーの操作を待っています。";
      try {
        if (!window.PublicKeyCredential || !navigator.credentials) {
          throw new Error("このブラウザはパスキーに対応していません。");
        }
        const begin = await postJSON("/admin/passkey/login/begin");
        const cred = await navigator.credentials.get({ publicKey: prepareRequestOptions(begin) });
        const done = await postJSON("/admin/passkey/login/finish", assertionToJSON(cred));
        window.location.assign((done && done.redirect) || "/admin/");
      } catch (err) {
        if (status) status.textContent = errorMessage(err, "パスキー認証に失敗しました。");
        loginButton.disabled = false;
      }
    });
  }

  const registerButton = document.getElementById("passkey-register-btn");
  if (registerButton) {
    registerButton.addEventListener("click", async () => {
      const status = document.getElementById("passkey-register-status");
      const nameInput = document.getElementById("passkey-name");
      const name = ((nameInput && nameInput.value) || "").trim() || "Passkey";
      registerButton.disabled = true;
      if (status) status.textContent = "パスキーの作成を待っています。";
      try {
        if (!window.PublicKeyCredential || !navigator.credentials) {
          throw new Error("このブラウザはパスキーに対応していません。");
        }
        const begin = await postJSON("/admin/passkeys/register/begin");
        const cred = await navigator.credentials.create({ publicKey: prepareCreationOptions(begin) });
        const done = await postJSON(
          "/admin/passkeys/register/finish?name=" + encodeURIComponent(name),
          credentialToJSON(cred)
        );
        window.location.assign((done && done.redirect) || "/admin/passkeys");
      } catch (err) {
        if (status) status.textContent = errorMessage(err, "パスキーの登録に失敗しました。");
        registerButton.disabled = false;
      }
    });
  }

  const addRuleButton = document.getElementById("add-rule-btn");
  const rulesContainer = document.getElementById("rules-container");
  const ruleTemplate = document.getElementById("rule-row-template");
  if (addRuleButton && rulesContainer) {
    addRuleButton.addEventListener("click", () => {
      if (ruleTemplate) {
        rulesContainer.appendChild(ruleTemplate.content.cloneNode(true));
      }
    });
    rulesContainer.addEventListener("click", (event) => {
      const target = event.target;
      if (target instanceof Element && target.classList.contains("remove-rule")) {
        const row = target.closest(".rule-row");
        if (row) row.remove();
      }
    });
  }

  const copyButtons = document.querySelectorAll("[data-copy-target]");
  copyButtons.forEach((button) => {
    button.addEventListener("click", async () => {
      const target = document.getElementById(button.dataset.copyTarget || "");
      const status = document.getElementById("copy-status");
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent.trim());
        if (status) status.textContent = "コピーしました。";
      } catch (_) {
        if (status) status.textContent = "コピーできませんでした。手動で選択してください。";
      }
    });
  });
})();
