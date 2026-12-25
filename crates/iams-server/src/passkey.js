(function () {
  "use strict";
  var form = document.getElementById("passkey");
  if (!form || !window.PublicKeyCredential || !navigator.credentials) return;
  var button = document.getElementById("passkey-button");
  var problem = document.getElementById("passkey-problem");
  var options = JSON.parse(form.dataset.options);

  function toBytes(s) {
    var raw = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(raw, function (c) { return c.charCodeAt(0); });
  }
  function toText(buffer) {
    var raw = "";
    new Uint8Array(buffer || []).forEach(function (b) { raw += String.fromCharCode(b); });
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function credentials(ids) {
    return ids.map(function (id) { return { type: "public-key", id: toBytes(id) }; });
  }
  function signIn() {
    return navigator.credentials.get({ publicKey: {
      challenge: toBytes(options.challenge),
      rpId: options.rpId,
      allowCredentials: credentials(options.allowCredentials),
      userVerification: "required",
      timeout: 120000
    } }).then(function (c) {
      form.elements.credential_id.value = toText(c.rawId);
      form.elements.client_data.value = toText(c.response.clientDataJSON);
      form.elements.authenticator_data.value = toText(c.response.authenticatorData);
      form.elements.signature.value = toText(c.response.signature);
      form.elements.user_handle.value = toText(c.response.userHandle);
    });
  }
  function register() {
    return navigator.credentials.create({ publicKey: {
      challenge: toBytes(options.challenge),
      rp: { id: options.rpId, name: options.rpName },
      user: {
        id: toBytes(options.userId),
        name: options.userName,
        displayName: options.userDisplayName
      },
      pubKeyCredParams: options.algorithms.map(function (alg) {
        return { type: "public-key", alg: alg };
      }),
      excludeCredentials: credentials(options.excludeCredentials),
      authenticatorSelection: {
        residentKey: "required",
        requireResidentKey: true,
        userVerification: "required"
      },
      attestation: "none",
      timeout: 120000
    } }).then(function (c) {
      form.elements.client_data.value = toText(c.response.clientDataJSON);
      form.elements.attestation_object.value = toText(c.response.attestationObject);
    });
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    button.disabled = true;
    problem.hidden = true;
    (options.userId ? register() : signIn()).then(function () {
      form.submit();
    }, function (e) {
      problem.textContent = e && e.name === "InvalidStateError"
        ? "This device already has a passkey for your account."
        : "The passkey request was cancelled or timed out. Try again.";
      problem.hidden = false;
      button.disabled = false;
    });
  });
  form.hidden = false;
  var unsupported = document.getElementById("passkey-unsupported");
  if (unsupported) unsupported.hidden = true;
})();
