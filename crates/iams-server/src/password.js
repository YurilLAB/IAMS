(function () {
  "use strict";
  // Encrypts what is typed into password fields for the key keeper (RFC 9180),
  // so that nothing on the way there can read it: no proxy that ends TLS, no
  // log, and not the web server. Without this, the forms work as they are.
  var subtle = window.crypto && window.crypto.subtle;
  if (!subtle || !window.TextEncoder) return;
  var KEM = join("KEM", [0, 16]), SUITE = join("HPKE", [0, 16, 0, 1, 0, 2]);
  var CURVE = { name: "ECDH", namedCurve: "P-256" };
  // For HMAC the same as no key at all, which some browsers refuse.
  var NONE = new Uint8Array(32);
  // Whatever is typed is filled up to a multiple of this, so that the length
  // says nothing.
  var BLOCK = 256;

  function join() {
    var parts = Array.prototype.map.call(arguments, function (p) {
      return typeof p === "string" ? new TextEncoder().encode(p) : new Uint8Array(p);
    });
    var out = new Uint8Array(parts.reduce(function (n, p) { return n + p.length; }, 0));
    parts.reduce(function (at, p) { out.set(p, at); return at + p.length; }, 0);
    return out;
  }
  function toBytes(s) {
    var raw = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(raw, function (c) { return c.charCodeAt(0); });
  }
  function toText(bytes) {
    var raw = "";
    bytes.forEach(function (b) { raw += String.fromCharCode(b); });
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  async function hmac(key, data) {
    var how = { name: "HMAC", hash: "SHA-256" };
    return subtle.sign("HMAC", await subtle.importKey("raw", key, how, false, ["sign"]), data);
  }
  function extract(suite, salt, label, input) {
    return hmac(salt, join("HPKE-v1", suite, label, input));
  }
  async function expand(suite, key, label, info, length) {
    var data = join([0, length], "HPKE-v1", suite, label, info, [1]);
    return (await hmac(key, data)).slice(0, length);
  }
  async function seal(to, info, aad, text) {
    var pair = await subtle.generateKey(CURVE, false, ["deriveBits"]);
    var from = await subtle.exportKey("raw", pair.publicKey);
    var theirs = await subtle.importKey("raw", to, CURVE, false, []);
    var shared = await subtle.deriveBits({ name: "ECDH", public: theirs }, pair.privateKey, 256);
    shared = await extract(KEM, NONE, "eae_prk", shared);
    shared = await expand(KEM, shared, "shared_secret", join(from, to), 32);
    var context = join([0], await extract(SUITE, NONE, "psk_id_hash", ""),
      await extract(SUITE, NONE, "info_hash", info));
    var secret = await extract(SUITE, shared, "secret", "");
    var key = await expand(SUITE, secret, "key", context, 32);
    var how = {
      name: "AES-GCM",
      iv: await expand(SUITE, secret, "base_nonce", context, 12),
      additionalData: join(aad)
    };
    key = await subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
    return join(from, await subtle.encrypt(how, key, text));
  }

  Array.prototype.forEach.call(document.querySelectorAll("form[data-key]"), function (form) {
    var fields = Array.prototype.slice.call(form.querySelectorAll("input[type=password]"));
    var names = fields.map(function (f) { return f.name; });
    var sealed = form.elements.sealed;
    var busy = false;

    async function encrypt() {
      var typed = {};
      fields.forEach(function (f, i) { typed[names[i]] = f.value; });
      var text = join(JSON.stringify(typed));
      var room = new Uint8Array(BLOCK - text.length % BLOCK).fill(32);
      sealed.value = toText(await seal(toBytes(form.dataset.key), "iams/typed-password/v1",
        form.dataset.for, join(text, room)));
      // Without a name, a field stays behind. It keeps its value, so that the
      // browser can offer to save it.
      fields.forEach(function (f) { f.removeAttribute("name"); });
    }
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (busy) return;
      busy = true;
      function send() { form.submit(); }
      encrypt().then(send, send);
    });
    // Browsers bring pages back as they were left.
    window.addEventListener("pageshow", function (event) {
      if (!event.persisted) return;
      busy = false;
      sealed.value = "";
      fields.forEach(function (f, i) { f.name = names[i]; });
    });
  });
})();
