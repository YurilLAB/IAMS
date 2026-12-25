(function () {
  "use strict";
  var form = document.getElementById("passkey");
  if (!form || !window.PublicKeyCredential || !navigator.credentials) return;
  var button = document.getElementById("passkey-button");
  var problem = document.getElementById("passkey-problem");
  var options = JSON.parse(form.dataset.options);
  var registering = Boolean(options.userId);
  var fields = form.elements;
  // Time to find a phone and scan a QR code with it.
  var TIMEOUT = 300000;
  // The request behind the keyboard's passkey suggestion, if there is one.
  var suggestion = null;

  function toBytes(s) {
    var raw = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(raw, function (c) { return c.charCodeAt(0); });
  }
  function toText(buffer) {
    var raw = "";
    new Uint8Array(buffer || []).forEach(function (b) { raw += String.fromCharCode(b); });
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function credentials(list) {
    return list.map(function (c) {
      var out = { type: "public-key", id: toBytes(c.id) };
      if (c.transports) out.transports = c.transports;
      return out;
    });
  }
  function signIn(request) {
    request.publicKey = {
      challenge: toBytes(options.challenge),
      rpId: options.rpId,
      allowCredentials: credentials(options.allowCredentials),
      userVerification: "required",
      timeout: TIMEOUT
    };
    return navigator.credentials.get(request).then(function (c) {
      fields.credential_id.value = toText(c.rawId);
      fields.client_data.value = toText(c.response.clientDataJSON);
      fields.authenticator_data.value = toText(c.response.authenticatorData);
      fields.signature.value = toText(c.response.signature);
      fields.user_handle.value = toText(c.response.userHandle);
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
      timeout: TIMEOUT
    } }).then(function (c) {
      var r = c.response;
      fields.client_data.value = toText(r.clientDataJSON);
      fields.attestation_object.value = toText(r.attestationObject);
      fields.transports.value = r.getTransports ? r.getTransports().join(",") : "";
      if (c.authenticatorAttachment === "cross-platform" && fields.name.value === deviceName()) {
        fields.name.value = "Phone or security key";
      }
    });
  }
  // A label people recognise later, in a list or an alert.
  function deviceName() {
    var ua = navigator.userAgent;
    // iPads say they are Macs, but no Mac has a touch screen.
    var mac = navigator.maxTouchPoints > 1 ? "iPad" : "Mac";
    var known = [["iPhone", "iPhone"], ["iPad", "iPad"], ["Android", "Android device"],
      ["CrOS", "Chromebook"], ["Macintosh", mac], ["Windows", "Windows PC"], ["Linux", "Linux PC"]];
    for (var i = 0; i < known.length; i++) {
      if (ua.indexOf(known[i][0]) !== -1) return known[i][1];
    }
    return "My passkey";
  }
  function explain(e) {
    switch (e && e.name) {
      case "InvalidStateError":
        return "This device already has a passkey for your account.";
      case "NotSupportedError":
      case "ConstraintError":
        return "This device can't hold a passkey yet. Turn on a screen lock (PIN, fingerprint " +
          "or face) in its settings, or use another device.";
      case "SecurityError":
        return "Passkeys don't work at this address. Check that it is the right one.";
      default:
        return "The passkey request was cancelled or timed out. Try again.";
    }
  }
  // Let the keyboard on phones (and the username field elsewhere) suggest the
  // passkey, so that signing in takes one tap.
  function suggest() {
    var P = window.PublicKeyCredential;
    if (registering || options.allowCredentials.length || !P.isConditionalMediationAvailable ||
      !window.AbortController) return;
    P.isConditionalMediationAvailable().then(function (available) {
      if (!available || button.disabled) return;
      suggestion = new AbortController();
      signIn({ mediation: "conditional", signal: suggestion.signal }).then(function () {
        form.submit();
      }, function () { /* Replaced by the button, or not wanted. */ });
    }, function () {});
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    button.disabled = true;
    problem.hidden = true;
    // Only one request can be active. The new one has to start in this very
    // handler: phones insist on a tap.
    if (suggestion) suggestion.abort();
    suggestion = null;
    (registering ? register() : signIn({})).then(function () {
      form.submit();
    }, function (e) {
      problem.textContent = explain(e);
      problem.hidden = false;
      button.disabled = false;
      suggest();
    });
  });
  // Phones bring pages back as they were left, with the button disabled.
  window.addEventListener("pageshow", function (event) {
    if (event.persisted) button.disabled = false;
  });
  if (registering) fields.name.value = deviceName();
  form.hidden = false;
  var unsupported = document.getElementById("passkey-unsupported");
  if (unsupported) unsupported.hidden = true;
  suggest();
})();
