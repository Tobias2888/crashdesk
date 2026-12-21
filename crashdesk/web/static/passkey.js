// Passkeys: buttons with data-passkey="login" | "register" | "confirm". Everything the server sends is checked there.
"use strict";

(function () {
  const csrf = document.querySelector('meta[name="csrf"]').content;

  function toBytes(text) {
    const base64 = text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4);
    return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
  }

  function toText(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function post(url, body) {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Accept: "application/json" },
      body: JSON.stringify(body || {}),
    });
    const data = await response.json().catch(() => ({}));
    if (data.redirect && data.error === "confirm") {
      window.location.href = data.redirect;
      throw new Error("");
    }
    if (!response.ok) throw new Error(data.error || "Something went wrong");
    return data;
  }

  function described(list) {
    return (list || []).map((item) => Object.assign({}, item, { id: toBytes(item.id) }));
  }

  async function register(button) {
    const nameField = document.getElementById(button.dataset.name);
    const name = nameField ? nameField.value.trim() : "";
    if (!name) throw new Error("Give the passkey a name first");
    const options = await post("/account/passkeys/options");
    options.challenge = toBytes(options.challenge);
    options.user.id = toBytes(options.user.id);
    options.excludeCredentials = described(options.excludeCredentials);
    const credential = await navigator.credentials.create({ publicKey: options });
    const response = credential.response;
    return post("/account/passkeys", {
      name: name,
      credential: {
        id: credential.id,
        rawId: toText(credential.rawId),
        type: credential.type,
        authenticatorAttachment: credential.authenticatorAttachment,
        clientExtensionResults: credential.getClientExtensionResults(),
        response: {
          clientDataJSON: toText(response.clientDataJSON),
          attestationObject: toText(response.attestationObject),
          transports: response.getTransports ? response.getTransports() : [],
        },
      },
    });
  }

  async function authenticate(button) {
    const options = await post(button.dataset.options);
    options.challenge = toBytes(options.challenge);
    options.allowCredentials = described(options.allowCredentials);
    const credential = await navigator.credentials.get({ publicKey: options });
    const response = credential.response;
    return post(button.dataset.submit, {
      next: button.dataset.next || "/",
      credential: {
        id: credential.id,
        rawId: toText(credential.rawId),
        type: credential.type,
        authenticatorAttachment: credential.authenticatorAttachment,
        clientExtensionResults: credential.getClientExtensionResults(),
        response: {
          clientDataJSON: toText(response.clientDataJSON),
          authenticatorData: toText(response.authenticatorData),
          signature: toText(response.signature),
          userHandle: response.userHandle ? toText(response.userHandle) : null,
        },
      },
    });
  }

  for (const button of document.querySelectorAll("[data-passkey]")) {
    if (!window.PublicKeyCredential) {
      button.disabled = true;
      button.title = "This browser does not support passkeys";
      continue;
    }
    button.addEventListener("click", async (event) => {
      event.preventDefault();
      const output = document.getElementById(button.dataset.error || "passkey-error");
      if (output) output.textContent = "";
      button.disabled = true;
      try {
        const result = button.dataset.passkey === "register" ? await register(button) : await authenticate(button);
        window.location.href = result.redirect || "/";
      } catch (error) {
        if (output && error.message) {
          output.textContent = error.name === "NotAllowedError" ? "Cancelled or timed out." : error.message;
        }
        button.disabled = false;
      }
    });
  }
})();
