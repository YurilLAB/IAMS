(function () {
  "use strict";
  // The administrator console. Everything it can do is what the admin API does for
  // whoever has signed in, and nothing here decides anything.
  //
  // - What the API says gets onto the page as text, never as markup. The browser is
  //   told to refuse anything else (Trusted Types).
  // - Tokens are tied to a key that the browser keeps for this address and doesn't
  //   give away, not even to this script (RFC 9449). A copy of a token is no use.
  // - There is one token for each area, for ten minutes, and none to renew it with.
  // - Along with each change, the page signs what it has shown: whose name, which
  //   role, which address. If something on the way there makes another change of it,
  //   the key keeper refuses.
  const settings = JSON.parse(document.body.dataset.settings);

  const AREAS = {
    users: {
      scope: "iams:admin:users",
      name: "People",
      about: "Look people up, create accounts, switch them off and on, and change e-mail addresses.",
    },
    recovery: {
      scope: "iams:admin:recovery",
      name: "Sign-in help",
      about: "Take somebody's passkeys and codes away, so that they can set up new ones.",
    },
    roles: {
      scope: "iams:admin:roles",
      name: "Roles",
      about: "Say who may do what.",
    },
    clients: {
      scope: "iams:admin:clients",
      name: "Applications",
      about: "Register the applications that people sign in to.",
    },
  };

  // ---- small tools -------------------------------------------------------

  const b64 = (bytes) =>
    btoa(String.fromCharCode(...new Uint8Array(bytes)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  const utf8 = (text) => new TextEncoder().encode(text);
  const random = () => b64(crypto.getRandomValues(new Uint8Array(32)));
  const sha256 = async (text) => b64(await crypto.subtle.digest("SHA-256", utf8(text)));

  /** An element: `h("p.note", {hidden: true}, "text", child)`. */
  function h(name, props, ...children) {
    const [tag, ...classes] = name.split(".");
    const node = document.createElement(tag);
    if (classes.length) node.className = classes.join(" ");
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    // Strings become text, whatever is in them.
    node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
    return node;
  }

  const link = (to, text, look) => h("a" + (look || ""), { href: "#/" + to }, text);
  const when = (at) =>
    new Date(at * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const day = (at) => new Date(at * 1000).toLocaleDateString(undefined, { dateStyle: "medium" });
  const lines = (text) =>
    text
      .split(/[\n,]/)
      .map((l) => l.trim())
      .filter(Boolean);

  // ---- what is kept in this tab ------------------------------------------

  const kept = {
    get(name) {
      try {
        return JSON.parse(sessionStorage.getItem("iams." + name)) || {};
      } catch {
        return {};
      }
    },
    set(name, value) {
      sessionStorage.setItem("iams." + name, JSON.stringify(value));
    },
  };

  /** Seconds that the clock of the server is ahead of ours. */
  let ahead = Number(kept.get("clock").ahead) || 0;
  const now = () => Math.floor(Date.now() / 1000) + ahead;

  /** Whether the clock was wrong enough for that to be the problem. */
  function correctClock(res) {
    const theirs = Date.parse(res.headers.get("date") || "") / 1000;
    if (!theirs || Math.abs(theirs - now()) < 15) return false;
    ahead = Math.round(theirs - Date.now() / 1000);
    kept.set("clock", { ahead });
    return true;
  }

  function tokenFor(area) {
    const token = kept.get("tokens")[area];
    return token && token.until > now() + 5 ? token : null;
  }

  function forget(area) {
    const tokens = kept.get("tokens");
    delete tokens[area];
    kept.set("tokens", tokens);
  }

  // ---- the key -----------------------------------------------------------

  const answer = (request) =>
    new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });

  let keyPromise = null;
  function key() {
    keyPromise = keyPromise || loadKey();
    return keyPromise;
  }

  async function loadKey() {
    const opening = indexedDB.open("iams-console", 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore("keys");
    const db = await answer(opening);
    const store = (mode) => db.transaction("keys", mode).objectStore("keys");
    let pair = await answer(store("readonly").get("own"));
    if (!pair) {
      const kind = { name: "ECDSA", namedCurve: "P-256" };
      // `false`: nobody can take the private part out of the browser.
      const made = await crypto.subtle.generateKey(kind, false, ["sign"]);
      const adding = store("readwrite").add(made, "own");
      // Another tab may have been faster.
      pair = await answer(adding).then(
        () => made,
        () => answer(store("readonly").get("own")),
      );
    }
    const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return { sign: pair.privateKey, jwk: { kty, crv, x, y } };
  }

  /** What everybody calls that key (RFC 7638). */
  const nameOf = ({ crv, kty, x, y }) => sha256(JSON.stringify({ crv, kty, x, y }));

  /** The signed note that goes with a request. */
  async function proof(method, url, token, change) {
    const { sign, jwk } = await key();
    const part = (value) => b64(utf8(JSON.stringify(value)));
    const claims = { jti: random(), htm: method, htu: url, iat: now() };
    if (token) claims.ath = await sha256(token);
    if (change) claims.iams_change = change;
    const text = part({ typ: "dpop+jwt", alg: "ES256", jwk }) + "." + part(claims);
    const how = { name: "ECDSA", hash: "SHA-256" };
    return text + "." + b64(await crypto.subtle.sign(how, sign, utf8(text)));
  }

  // ---- signing in --------------------------------------------------------

  /** Leave for the sign-in page. We come back to `hash`, with what was typed there. */
  async function signIn(area, hash, draft) {
    const flow = { area, hash, draft, state: random(), nonce: random(), verifier: random() };
    await key();
    kept.set("flow", flow);
    const ask = new URLSearchParams({
      response_type: "code",
      client_id: settings.client,
      redirect_uri: settings.here,
      scope: "openid profile " + AREAS[area].scope,
      state: flow.state,
      nonce: flow.nonce,
      code_challenge: await sha256(flow.verifier),
      code_challenge_method: "S256",
    });
    location.assign(settings.issuer + "/authorize?" + ask);
  }

  let draft = null;
  let greeting = null;

  /** Whoever comes from the sign-in page has a code in the address. */
  async function comeBack() {
    const said = new URLSearchParams(location.search);
    if (!said.has("state") && !said.has("code") && !said.has("error")) return;
    const flow = kept.get("flow");
    kept.set("flow", {});
    // Out of the address bar and the history, before anything else.
    const back = flow.hash && flow.hash.startsWith("#/") ? flow.hash : "#/people";
    history.replaceState(null, "", location.pathname + back);
    if (!flow.state || said.get("state") !== flow.state || said.get("iss") !== settings.issuer) {
      greeting = "This sign-in was not started here, or it was some time ago. Sign in again.";
      return;
    }
    draft = flow.draft ? { hash: back, values: flow.draft } : null;
    if (said.has("error")) {
      greeting = "You are not signed in: " + (said.get("error_description") || said.get("error"));
      return;
    }
    const url = settings.issuer + "/token";
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: settings.client,
      redirect_uri: settings.here,
      code: said.get("code"),
      code_verifier: flow.verifier,
    });
    const ask = async () => send("POST", url, { DPoP: await proof("POST", url) }, body);
    let res = await ask();
    if (!res.ok && correctClock(res)) res = await ask();
    const told = await res.json().catch(() => ({}));
    if (told.error === "browser_not_confirmed") {
      // The link in the message opens another tab, so this isn't for one tab alone. It
      // is worth nothing without the key and that link.
      const mine = { waiting: told.waiting, area: flow.area, hash: back };
      mine.until = now() + Number(told.expires_in);
      mine.key = await nameOf((await key()).jwk);
      localStorage.setItem(WAITING, JSON.stringify(mine));
      greeting =
        "Almost there: this browser is new to the console. Your administrator account has an e-mail " +
        "with a link. Open it in this browser within 30 minutes. You only do this once.";
      return;
    }
    if (!res.ok) {
      greeting = "The sign-in did not work: " + (told.error_description || told.error || res.status);
      return;
    }
    accept(told, flow.area, flow.nonce);
  }

  const WAITING = "iams.waiting." + settings.client;

  /** The address is that of the link in the message, see above. */
  async function confirm() {
    const code = /^#confirm=([\w-]+)$/.exec(location.hash);
    if (!code) return;
    history.replaceState(null, "", location.pathname + "#/people");
    let mine = null;
    try {
      mine = JSON.parse(localStorage.getItem(WAITING));
    } catch {
      // Somebody else's.
    }
    const own = await nameOf((await key()).jwk);
    if (!mine || mine.key !== own || mine.until <= now()) {
      greeting =
        "The link only works in the browser that has signed in, once and for 30 minutes. Open it there, " +
        "or sign in again. If you haven't signed in anywhere, somebody else has: use the other link in " +
        "that message.";
      return;
    }
    // The code itself stays here. What goes out is good for this key alone.
    const hmac = { name: "HMAC", hash: "SHA-256" };
    const secret = await crypto.subtle.importKey("raw", utf8(code[1]), hmac, false, ["sign"]);
    const answer = await crypto.subtle.sign("HMAC", secret, utf8("iams/confirmed-key/v1." + own));
    const url = settings.issuer + "/token";
    const body = new URLSearchParams({
      grant_type: "urn:iams:confirm-browser",
      client_id: settings.client,
      waiting: mine.waiting,
      answer: b64(answer),
    });
    const res = await send("POST", url, { DPoP: await proof("POST", url) }, body);
    const told = await res.json().catch(() => ({}));
    if (!res.ok) {
      greeting = "This did not work: " + (told.error_description || told.error || res.status) + ".";
      return;
    }
    localStorage.removeItem(WAITING);
    if (accept(told, mine.area)) {
      history.replaceState(null, "", location.pathname + mine.hash);
      greeting = "This browser is confirmed. You can close the other tab.";
    }
  }

  /** Keep what has come for us. `nonce` is what we have asked for it with, in this tab. */
  function accept(told, area, nonce) {
    const claims = JSON.parse(
      new TextDecoder().decode(
        Uint8Array.from(atob(told.id_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")), (c) =>
          c.charCodeAt(0),
        ),
      ),
    );
    const isOurs = nonce === undefined || claims.nonce === nonce;
    if (!isOurs || String(told.token_type).toLowerCase() !== "dpop") {
      greeting = "The answer to the sign-in was not for this page. Sign in again.";
      return false;
    }
    const person = claims.preferred_username || claims.sub;
    const tokens = kept.get("tokens");
    // Nobody works with the rights of two people at once.
    for (const [name, token] of Object.entries(tokens)) {
      if (token.person !== person) delete tokens[name];
    }
    const until = now() + Number(told.expires_in);
    tokens[area] = { token: told.access_token, until, person };
    kept.set("tokens", tokens);
    return true;
  }

  // ---- the API -----------------------------------------------------------

  /** Something that a person can read. */
  class Problem extends Error {}
  /** The area has to be opened first, or again. */
  class SignInFirst extends Error {
    constructor(area, why) {
      super(why || "");
      this.area = area;
    }
  }

  async function send(method, url, headers, body) {
    try {
      return await fetch(url, {
        method,
        headers,
        body,
        mode: "cors",
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
      });
    } catch {
      throw new Problem("IAMS doesn't answer. Is the connection working?");
    }
  }

  /** Ask the API for something. `change` is what the page has shown about it. */
  async function call(area, method, path, body, change) {
    const own = tokenFor(area);
    if (!own) throw new SignInFirst(area);
    const url = settings.api + "/admin/v1/" + path;
    const at = url.split("?")[0];
    const ask = async () => {
      const headers = {
        Authorization: "DPoP " + own.token,
        DPoP: await proof(method, at, own.token, change),
      };
      if (body !== undefined) headers["Content-Type"] = "application/json";
      return send(method, url, headers, body === undefined ? undefined : JSON.stringify(body));
    };
    let res = await ask();
    if (res.status === 401 && correctClock(res)) res = await ask();
    const told = await res.json().catch(() => ({}));
    if (res.ok) return told;
    if (res.status === 401) {
      forget(area);
      throw new SignInFirst(area, "This sign-in is no longer good.");
    }
    if (told.error === "login_required") {
      forget(area);
      throw new SignInFirst(area, "It is some time ago that you signed in, and changes need a new sign-in.");
    }
    if (told.error === "mfa_required" || told.error === "passkey_required") {
      forget(area);
      throw new SignInFirst(area, "That was not enough: " + told.message + ".");
    }
    const text = told.message || "IAMS has answered with error " + res.status;
    throw new Problem(text.charAt(0).toUpperCase() + text.slice(1) + ".");
  }

  const id = encodeURIComponent;

  // ---- pieces of a page --------------------------------------------------

  const badge = (text, look) => h("span.badge" + (look ? "." + look : ""), null, text);

  function problem(text) {
    return h("p.err", { role: "alert" }, text);
  }

  /** What somebody sees who hasn't opened this area. */
  function gate(area, why, values) {
    const { name, about } = AREAS[area];
    const button = h("button", { type: "button" }, "Sign in to open it");
    button.addEventListener("click", () => {
      button.disabled = true;
      signIn(area, location.hash, values).catch((e) => {
        button.disabled = false;
        box.append(problem("That did not work: " + e.message));
      });
    });
    const box = h(
      "section.card.gate",
      null,
      h("h2", null, name),
      why ? h("p", null, why) : null,
      h("p", null, about),
      button,
      h(
        "p.note",
        null,
        "Each area takes a sign-in of its own and closes after ten minutes. So whoever gets hold of one " +
          "doesn't have the others.",
      ),
    );
    return box;
  }

  let fields = 0;
  /** A field with its label. `kind` is text, email, number, area, check or choice. */
  function field(kind, name, label, more) {
    const { hint, options, ...props } = more || {};
    const own = "f" + ++fields;
    const note = hint ? h("span.hint", { id: own + "-hint" }, hint) : null;
    const all = { id: own, name, "aria-describedby": hint ? own + "-hint" : null, ...props };
    const plain = { autocomplete: "off", autocapitalize: "none", spellcheck: "false" };
    let input;
    if (kind === "area") input = h("textarea", { rows: 3, ...plain, ...all });
    else if (kind === "choice") {
      const each = options.map(([value, text]) => h("option", { value }, text));
      input = h("select", all, each);
    } else if (kind === "check") {
      input = h("input", { type: "checkbox", ...all });
      return h("label.check", { for: own }, input, h("span", null, label, note));
    } else input = h("input", { type: kind, ...plain, ...all });
    return h("div.field", null, h("label", { for: own }, label), input, note);
  }

  /**
   * Something to be done. `go` gets what was typed, does it, and returns what to show
   * instead, or where to go.
   */
  function form({ title, text, content, button, danger, back, go }) {
    const submit = h("button" + (danger ? ".stop" : ""), { type: "submit" }, button);
    const trouble = h("div", { "aria-live": "assertive" });
    const whole = h(
      "form.card",
      { novalidate: true },
      h("h2", { tabindex: "-1" }, title),
      (text || []).map((t) => h("p", null, t)),
      content || [],
      trouble,
      h("div.buttons", null, submit, back ? link(back, "Cancel", ".button.alt") : null),
    );
    const typed = () => {
      const values = {};
      for (const input of whole.elements) {
        if (input.name) values[input.name] = input.type === "checkbox" ? input.checked : input.value;
      }
      return values;
    };
    if (draft && draft.hash === location.hash) {
      for (const input of whole.elements) {
        const value = draft.values[input.name];
        if (value === undefined) continue;
        if (input.type === "checkbox") input.checked = value;
        else input.value = value;
      }
      draft = null;
    }
    whole.addEventListener("submit", async (event) => {
      event.preventDefault();
      trouble.replaceChildren();
      for (const input of whole.elements) {
        if (input.required && !input.value.trim()) {
          trouble.append(problem("Something is missing here: " + input.labels[0].textContent + "."));
          input.focus();
          return;
        }
      }
      submit.disabled = true;
      const values = typed();
      try {
        const next = await go(values);
        if (typeof next === "string") {
          if (location.hash === "#/" + next) show();
          else location.hash = "#/" + next;
        } else whole.replaceWith(next);
        next.focus && next.focus();
      } catch (e) {
        submit.disabled = false;
        if (e instanceof SignInFirst) whole.replaceWith(gate(e.area, e.message, values));
        else trouble.append(problem(e.message));
      }
    });
    return whole;
  }

  const done = (title, text, more) =>
    h(
      "section.card.good",
      { role: "status", tabindex: "-1" },
      h("h2", null, title),
      (text || []).map((t) => h("p", null, t)),
      more || [],
    );

  /** It may take somebody else to say yes. */
  function result(told, title, text, to) {
    const back = h("p", null, link(to, "Go on"));
    if (!told.approval_required) return done(title, text, back);
    const asked = told.request.for_operators;
    if (asked) {
      const all = [
        "Nothing has changed yet: " + many(asked) + " have to approve it. It waits under Requests until " +
          when(told.request.expires_at) + ", or until something else about the account changes. You find this text there, too.",
      ];
      return done("Asked for approval", all, [forOperators(asked), h("div.buttons", null, link("requests", "Requests", ".button.alt"))]);
    }
    const waits = [
      "Nothing has changed yet: another administrator has to approve it. It waits under Requests until " +
        when(told.request.expires_at) +
        ", or until something else about the account changes.",
      told.approvers === 0
        ? "At the moment, nobody else can. Another administrator needs the same permissions as you."
        : told.approvers === 1
          ? "One other administrator can. They got an e-mail."
          : told.approvers + " other administrators can. They got an e-mail.",
    ];
    return done("Asked for approval", waits, back);
  }

  const many = (asked) => asked.needed + " of the operators (" + asked.operators.join(", ") + ")";

  /** What operators approve on computers of their own. */
  const forOperators = (asked) => [
    h(
      "p",
      null,
      "Send this to the operators, and tell them on the phone or in person why. They see in plain words what it is " +
        "about, and approve it with ",
      h("code", null, "iams operator approve"),
      ":",
    ),
    toCopy(asked.request),
  ];

  /** A text that belongs somewhere else, with a button that copies it. */
  function toCopy(value, ...more) {
    const shown = h("output.secret", null, value);
    const copy = h("button.alt", { type: "button" }, "Copy");
    copy.addEventListener("click", () =>
      navigator.clipboard.writeText(value).then(
        () => (copy.textContent = "Copied"),
        () => getSelection().selectAllChildren(shown),
      ),
    );
    return [shown, h("div.buttons", null, copy, more)];
  }

  function facts(all) {
    const shown = all.filter(([, value]) => value !== null && value !== undefined && value !== "");
    return h(
      "dl",
      null,
      shown.map(([name, value]) => [h("dt", null, name), h("dd", null, value)]),
    );
  }

  // ---- people ------------------------------------------------------------

  function marks(user) {
    const all = [];
    if (user.status === "disabled") all.push(badge("disabled", "bad"));
    if (user.status === "unused") all.push(badge("switched off: nobody used it", "bad"));
    if (user.administrator) all.push(badge("administrator", "strong"));
    if (user.held_back_at) all.push(badge("held back during an attack", "bad"));
    if (user.locked) all.push(badge("paused", "warn"));
    if (user.for_emergencies) all.push(badge("for emergencies"));
    if (!user.mfa_enabled) all.push(badge("password only", "warn"));
    return all;
  }

  async function people(_, query) {
    const search = query.get("search") || "";
    const box = h("input", {
      type: "search",
      name: "search",
      value: search,
      "aria-label": "Name or e-mail address",
      placeholder: "Name or e-mail address",
      autocomplete: "off",
      autocapitalize: "none",
      spellcheck: "false",
      maxlength: 200,
    });
    const list = h("ul.list");
    const more = h("p");
    const load = async (after) => {
      const ask = new URLSearchParams({ search, limit: 50 });
      if (after) ask.set("after", after);
      const found = await call("users", "GET", "users?" + ask);
      list.append(
        ...found.users.map((user) =>
          h(
            "li",
            null,
            h(
              "a",
              { href: "#/people/" + id(user.id) },
              h("strong", null, user.username),
              h("span.sub", null, [user.display_name, user.email].filter(Boolean).join(" · ")),
            ),
            h("span.marks", null, marks(user)),
          ),
        ),
      );
      more.replaceChildren();
      if (found.more_after) {
        const button = h("button.alt", { type: "button" }, "Show more");
        button.addEventListener("click", () => {
          button.disabled = true;
          load(found.more_after).catch(failed);
        });
        more.append(button);
      } else if (!list.children.length) {
        more.append(search ? "Nobody with “" + search + "”." : "There is nobody yet.");
      }
    };
    const failed = (e) =>
      e instanceof SignInFirst
        ? more.replaceChildren(gate(e.area, e.message))
        : more.replaceChildren(problem(e.message));
    await load(null);
    const looking = h("form.search", { role: "search" }, box, h("button", { type: "submit" }, "Search"));
    looking.addEventListener("submit", (event) => {
      event.preventDefault();
      const words = box.value.trim();
      location.hash = "#/people" + (words ? "?" + new URLSearchParams({ search: words }) : "");
    });
    return [
      h("div.head", null, h("h1", { tabindex: "-1" }, "People"), link("people/new", "New account", ".button")),
      looking,
      list,
      more,
    ];
  }

  function newPerson() {
    return [
      h("h1", { tabindex: "-1" }, "New account"),
      form({
        title: "Who is it for?",
        text: ["IAMS sends them a link by e-mail. With that, they choose a password nobody else knows."],
        content: [
          field("text", "username", "Username", {
            required: true,
            maxlength: 64,
            hint: "a-z, 0-9, dots, dashes, underscores and @. It can't be changed later.",
          }),
          field("email", "email", "E-mail address", { maxlength: 254 }),
          field("text", "name", "What people read", { maxlength: 128, autocapitalize: "words" }),
          field("check", "emergencies", "For emergencies", {
            hint: "The account stays on however long nobody uses it.",
          }),
          field("check", "decoy", "A decoy", {
            hint: "Nobody is going to use it. If somebody tries to sign in with it, there is an alarm.",
          }),
        ],
        button: "Create the account",
        back: "people",
        async go(typed) {
          const user = typed.username.trim().toLowerCase();
          const [email, name] = [typed.email.trim(), typed.name.trim()];
          const body = { username: user, for_emergencies: typed.emergencies, decoy: typed.decoy };
          const change = { user, for_emergencies: typed.emergencies, decoy: typed.decoy };
          if (email) body.email = change.email = email;
          if (name) body.display_name = change.name = name;
          const made = await call("users", "POST", "users", body, change);
          const mail = made.invited
            ? "An e-mail with a link is on its way to " + email + "."
            : "No e-mail was sent, so nobody can use this account yet.";
          const on = h("p", null, link("people/" + id(made.id), "Go on to the account"));
          return done("There is an account for " + made.username, [mail], on);
        },
      }),
    ];
  }

  /** What can be done about an account. The first one of each is the area. */
  const DEEDS = {
    disable: (user) => ({
      title: "Disable " + user.username + "?",
      text: [
        "They are signed out everywhere at once and can't sign in any more. You can enable the account again.",
      ],
      button: "Disable the account",
      danger: true,
      async go() {
        await call("users", "POST", "users/" + id(user.id) + "/disable", undefined, { user: user.username });
        return done(user.username + " is disabled", [], h("p", null, link("people/" + id(user.id), "Go on")));
      },
    }),
    enable: (user) => ({
      title: "Enable " + user.username + "?",
      text: [
        "They can sign in again. Somebody who has left asks for this as well: ask on a number that you already had.",
      ],
      button: "Enable the account",
      async go() {
        const to = "people/" + id(user.id);
        const told = await call("users", "POST", "users/" + id(user.id) + "/enable", undefined, {
          user: user.username,
        });
        return result(told, user.username + " is enabled", [], to);
      },
    }),
    unlock: (user) => ({
      title: "End the pause for " + user.username + "?",
      text: ["After wrong passwords or codes, IAMS waits before it checks another one. This ends that."],
      button: "End the pause",
      async go() {
        await call("users", "POST", "users/" + id(user.id) + "/unlock", undefined, { user: user.username });
        return done(user.username + " can try again", [], h("p", null, link("people/" + id(user.id), "Go on")));
      },
    }),
    invite: (user) => ({
      title: "Send " + user.username + " another link?",
      text: [
        "It goes to " + (user.email || "nobody, because there is no address") + ". Earlier ones stop working.",
      ],
      button: "Send it",
      async go() {
        await call("users", "POST", "users/" + id(user.id) + "/invite", undefined, { user: user.username });
        return done("It is on its way", [], h("p", null, link("people/" + id(user.id), "Go on")));
      },
    }),
    email: (user) => ({
      title: "Another e-mail address for " + user.username,
      text: [
        "Codes and warnings go there from now on. The owner is told at the old address" +
          (user.email ? " (" + user.email + ")." : ", if there is one."),
      ],
      content: [field("email", "email", "New address", { required: true, maxlength: 254 })],
      button: "Change the address",
      async go(typed) {
        const email = typed.email.trim();
        const change = { user: user.username, email };
        const told = await call("users", "PUT", "users/" + id(user.id) + "/email", { email }, change);
        const text = ["Mail goes to " + email + " now."];
        return result(told, "The address has changed", text, "people/" + id(user.id));
      },
    }),
    emergencies: (user) => {
      const on = !user.for_emergencies;
      return {
        title: on ? "Keep " + user.username + " for emergencies?" : "No longer keep " + user.username + "?",
        text: [
          on
            ? "The account stays on however long nobody uses it. Keep its password and passkey in a safe."
            : "From now on it is switched off like any other when nobody uses it.",
        ],
        button: on ? "Keep it" : "No longer keep it",
        async go() {
          const change = { user: user.username, for_emergencies: on };
          const path = "users/" + id(user.id) + "/for-emergencies";
          await call("users", "PUT", path, { for_emergencies: on }, change);
          return "people/" + id(user.id);
        },
      };
    },
    reset: (user) => ({
      area: "recovery",
      title: "Take away how " + user.username + " signs in?",
      text: [
        "All passkeys, codes from an app and recovery codes of this account stop working, and it is signed out " +
          "everywhere. After that, the password alone is enough until something new is set up.",
        "This is what attackers ring up for, with a voice that sounds right. Call back on a number that you " +
          "already had.",
      ],
      button: "Take them away",
      danger: true,
      async go() {
        const path = "users/" + id(user.id) + "/mfa/reset";
        const told = await call("recovery", "POST", path, undefined, { user: user.username });
        return result(told, "They are gone", [user.username + " can set up new ones."], "people/" + id(user.id));
      },
    }),
    role: async (user) => {
      const roles = await call("roles", "GET", "roles");
      const free = roles.filter((r) => !user.roles.includes(r.id));
      return {
        area: "roles",
        title: "Give " + user.username + " a role",
        text: free.length ? [] : ["There is no other role to give."],
        content: free.length
          ? [
              field("choice", "role", "Role", {
                options: free.map((r) => [r.name, r.name + (r.description ? ": " + r.description : "")]),
              }),
              field("choice", "hours", "For how long", {
                hint: "Rights that nobody needs any more are there for a thief, too.",
                options: [
                  ["1", "An hour"],
                  ["4", "4 hours"],
                  ["8", "8 hours"],
                  ["24", "A day"],
                  ["168", "A week"],
                  ["720", "30 days"],
                  ["", "For good"],
                ],
              }),
            ]
          : [],
        button: "Give the role",
        async go({ role, hours }) {
          const [body, change] = [{ role }, { user: user.username, role }];
          if (hours) body.hours = change.hours = Number(hours);
          const told = await call("roles", "POST", "users/" + id(user.id) + "/roles", body, change);
          const text = [hours ? "It ends by itself." : "It stays until somebody takes it away."];
          return result(told, user.username + " has the role " + role, text, "people/" + id(user.id));
        },
      };
    },
    take: (user, role) => {
      const name = (user.role_names || {})[role] || role;
      return {
        area: "roles",
        title: "Take the role " + name + " away from " + user.username + "?",
        text: ["They can't use it any more from this moment on, also where they are signed in."],
        button: "Take it away",
        danger: true,
        async go() {
          const change = { user: user.username, role: name };
          await call("roles", "DELETE", "users/" + id(user.id) + "/roles/" + id(name), undefined, change);
          return "people/" + id(user.id);
        },
      };
    },
  };

  async function person([who, deed, about]) {
    const user = await call("users", "GET", "users/" + id(who));
    const to = (what, text, look) => link("people/" + id(user.id) + "/" + what, text, look || ".button.alt");
    const roles = user.roles.map((role) => {
      const end = (user.role_ends || {})[role];
      return h(
        "li",
        null,
        h("span", null, (user.role_names || {})[role] || role, end ? " until " + when(end) : ""),
        to("take/" + id(role), "Take away", ".small"),
      );
    });
    const ways = [
      user.passkeys ? user.passkeys + (user.passkeys === 1 ? " passkey" : " passkeys") : null,
      user.mfa_enabled && !user.passkeys ? "a code from an app" : null,
      user.recovery_codes_remaining ? user.recovery_codes_remaining + " recovery codes" : null,
    ].filter(Boolean);
    const { provisioned_by: by } = user;
    const page = [
      h("p.crumb", null, link("people", "People")),
      h("div.head", null, h("h1", { tabindex: "-1" }, user.username), h("span.marks", null, marks(user))),
    ];
    if (deed && Object.prototype.hasOwnProperty.call(DEEDS, deed)) {
      const what = { back: "people/" + id(user.id), ...(await DEEDS[deed](user, about)) };
      if (what.area && !tokenFor(what.area)) throw new SignInFirst(what.area);
      return [...page, form(what)];
    }
    return [
      ...page,
      h(
        "section.card",
        null,
        facts([
          ["Name", user.display_name],
          ["E-mail address", user.email || "none, so no warnings and no codes"],
          ["Signs in with", ways.length ? ways.join(", ") : "a password only"],
          ["Last used", user.last_used_at ? day(user.last_used_at) : "not that IAMS knows of"],
          ["Created", day(user.created_at)],
          [
            "Held back",
            user.held_back_at &&
              "since " + when(user.held_back_at) + ": somebody had the password during an attack. End the pause " +
                "once you have spoken to the owner.",
          ],
          ["Looked after by", by && by.source + (by.has_left ? ", which says that this person has left" : "")],
        ]),
        h(
          "div.buttons",
          null,
          user.status === "active"
            ? to("disable", "Disable", ".button.stop")
            : to("enable", "Enable", ".button"),
          user.locked || user.held_back_at ? to("unlock", "End the pause") : null,
          user.last_used_at ? null : to("invite", "Send another link"),
          to("email", "Change address"),
          to("reset", "Reset sign-in"),
          to("emergencies", user.for_emergencies ? "Not for emergencies" : "Keep for emergencies"),
        ),
      ),
      h(
        "section.card",
        null,
        h("h2", null, "Roles"),
        roles.length ? h("ul.rows", null, roles) : h("p", null, "None: this account can only use applications."),
        h("div.buttons", null, to("role", "Give a role")),
      ),
    ];
  }

  // ---- roles -------------------------------------------------------------

  async function roles() {
    const all = await call("roles", "GET", "roles");
    return [
      h("div.head", null, h("h1", { tabindex: "-1" }, "Roles"), link("roles/new", "New role", ".button")),
      h(
        "ul.list",
        null,
        all.map((role) =>
          h(
            "li",
            null,
            h("div", null, h("strong", null, role.name), h("span.sub", null, role.description || "")),
            h("span.marks", null, role.permissions.map((p) => badge(p, p.startsWith("iams:") || p === "*" ? "strong" : ""))),
          ),
        ),
      ),
      h("p.note", null, "A role that begins with iams: opens something in IAMS itself. Give those for hours, not for good."),
    ];
  }

  function newRole() {
    return [
      h("h1", { tabindex: "-1" }, "New role"),
      form({
        title: "What may it do?",
        content: [
          field("text", "name", "Name", { required: true, maxlength: 64, hint: "a-z, 0-9 and dashes" }),
          field("text", "description", "In words", { maxlength: 128, autocapitalize: "sentences" }),
          field("area", "permissions", "Permissions", {
            required: true,
            hint: "One in a line, such as wiki:pages:write. An asterisk at the end stands for everything below it.",
          }),
        ],
        button: "Create the role",
        back: "roles",
        async go(typed) {
          const [role, permissions] = [typed.name.trim().toLowerCase(), lines(typed.permissions)];
          const body = { name: role, permissions };
          if (typed.description.trim()) body.description = typed.description.trim();
          await call("roles", "POST", "roles", body, { role, permissions });
          return "roles";
        },
      }),
    ];
  }

  // ---- applications ------------------------------------------------------

  const KINDS = {
    none: "in the browser or on people's own computers, without a secret",
    client_secret_basic: "on a server, with a secret",
    private_key_jwt: "on a server, with a key",
  };
  const runs = (app) =>
    app.saml ? "on a server, and only knows SAML" : KINDS[app.token_endpoint_auth_method] || app.token_endpoint_auth_method;

  async function apps() {
    const all = await call("clients", "GET", "clients");
    return [
      h("div.head", null, h("h1", { tabindex: "-1" }, "Applications"), link("apps/new", "New application", ".button")),
      h(
        "ul.list",
        null,
        all.map((app) =>
          h(
            "li",
            null,
            h(
              "a",
              { href: "#/apps/" + id(app.client_id) },
              h("strong", null, app.name),
              h("span.sub", null, app.client_id),
            ),
            h(
              "span.marks",
              null,
              app.saml ? badge("SAML") : null,
              app.scopes.some((s) => s.startsWith("iams:")) ? badge("can use IAMS itself", "strong") : null,
            ),
          ),
        ),
      ),
    ];
  }

  /** The only time that anybody sees it. */
  function secret(name, clientId, value) {
    return [
      facts([["Client ID", clientId]]),
      h("p", null, "This is the secret of " + name + ". Nobody can look it up later, so put it where it belongs now:"),
      toCopy(value, link("apps/" + id(clientId), "Go on", ".button.alt")),
    ];
  }

  // What an application that only knows SAML learns about people, as a person writes it.
  const FACTS = {
    id: "an ID that always stays the same",
    username: "the username",
    email: "the e-mail address",
  };

  function written(attributes) {
    const each = ([name, fact]) => {
      if (typeof fact === "string") return name + " = " + fact;
      if ("text" in fact) return name + ' = "' + fact.text + '"';
      return Object.entries(fact.by_role).map(([role, text]) => name + " = " + role + ": " + text);
    };
    return Object.entries(attributes || {}).flatMap(each).join("\n");
  }

  function attributes(text) {
    const all = Object.create(null);
    const each = text.split("\n").map((l) => l.trim());
    for (const line of each.filter(Boolean)) {
      const [, name, value] = /^(.+?)\s+=\s+(.+)$/.exec(line) || [];
      const [, fixed] = /^"(.*)"$/.exec(value) || [];
      const [, role, given] = /^([^\s:]+):\s+(.+)$/.exec(value) || [];
      const had = all[name];
      if (role && (!had || had.by_role)) {
        all[name] = had || { by_role: Object.create(null) };
        all[name].by_role[role] = given;
      } else if (!had && fixed !== undefined) all[name] = { text: fixed };
      else if (!had && ["id", "username", "email", "name", "roles"].includes(value)) all[name] = value;
      else throw new Problem("IAMS can't make sense of this line: " + line);
    }
    return all;
  }

  const samlFields = () => [
    field("text", "entity", "Its entity ID", {
      required: true,
      maxlength: 1024,
      hint: "The application says what that is. It is often an address.",
    }),
    field("choice", "called", "What it knows people by", {
      options: Object.entries(FACTS).map(([value, text]) => [value, text[0].toUpperCase() + text.slice(1)]),
      hint: "Usernames and e-mail addresses can change, or go to somebody else. The ID can't.",
    }),
    field("area", "attributes", "What else it learns", {
      hint:
        "One in a line: mail = email, groups = roles, level = \"2\". There are id, username, email, name, " +
        "roles and any text in quotes. Something for whoever has a role: access = accounting: full",
    }),
    field("check", "starts", "People can start here", {
      hint: "Only if the application insists on it. Others can then send people into an account that isn't theirs.",
    }),
  ];

  const samlOf = (typed) => ({
    entity_id: typed.entity.trim(),
    name: typed.called,
    attributes: attributes(typed.attributes),
    starts_here: typed.starts,
  });

  function newSamlApp() {
    return [
      h("p.crumb", null, link("apps/new", "New application")),
      h("h1", { tabindex: "-1" }, "New application that only knows SAML"),
      form({
        title: "What do people sign in to?",
        text: ["If it also knows OpenID Connect, take that: IAMS can do more for it."],
        content: [
          field("text", "name", "Name", {
            required: true,
            maxlength: 128,
            autocapitalize: "words",
            hint: "People read it on the sign-in page.",
          }),
          field("area", "redirect", "Addresses that take the answer", {
            required: true,
            hint: "One in a line. The application calls it the ACS URL or reply URL.",
          }),
          samlFields(),
          field("check", "own", "People sign in for this one, whatever else they have open", {
            hint: "For example the payroll.",
          }),
        ],
        button: "Register it",
        back: "apps",
        async go(typed) {
          const what = {
            name: typed.name.trim(),
            redirect_uris: lines(typed.redirect),
            scopes: ["openid"],
            own_sign_in: typed.own,
            saml: samlOf(typed),
          };
          const made = await call("clients", "POST", "clients", what, what);
          return "apps/" + id(made.client_id) + "/saml";
        },
      }),
    ];
  }

  /** What has to be typed into the application. */
  async function samlApp(app) {
    const told = await call("clients", "GET", "clients/" + id(app.client_id) + "/saml");
    return h(
      "section.card",
      null,
      h("h2", null, "Put this into " + app.name),
      h("p", null, "Many applications take the address of the metadata, and get the rest from there."),
      facts([
        ["Metadata", told.metadata],
        ["Entity ID of IAMS", told.entity_id],
        ["Address to sign in at", told.sso],
      ]),
      h("p", null, "The certificate that answers are signed with:"),
      toCopy(told.certificate.trim(), link("apps/" + id(app.client_id) + "/certificate", "Change the certificate", ".button.alt")),
    );
  }

  function newApp() {
    return [
      h("h1", { tabindex: "-1" }, "New application"),
      h("p", null, link("apps/new-saml", "It only knows SAML")),
      form({
        title: "What do people sign in to?",
        content: [
          field("text", "name", "Name", {
            required: true,
            maxlength: 128,
            autocapitalize: "words",
            hint: "People read it on the sign-in page.",
          }),
          field("choice", "kind", "Where it runs", {
            options: [
              ["server", "On a server, which can keep a secret"],
              ["public", "In the browser, on phones or on people's computers"],
            ],
          }),
          field("area", "redirect", "Addresses to come back to", {
            required: true,
            hint: "One in a line, exactly as the application says them, such as https://wiki.example.com/callback",
          }),
          field("text", "scopes", "What it can ask for", {
            value: "openid profile email",
            hint: "Add offline_access if it needs to work while nobody is there.",
          }),
          field("check", "own", "People sign in for this one, whatever else they have open", {
            hint: "For example the payroll.",
          }),
        ],
        button: "Register it",
        back: "apps",
        async go(typed) {
          const what = {
            name: typed.name.trim(),
            public: typed.kind === "public",
            redirect_uris: lines(typed.redirect),
            scopes: typed.scopes.split(/[\s,]+/).filter(Boolean),
            own_sign_in: typed.own,
          };
          const made = await call("clients", "POST", "clients", what, what);
          const title = what.name + " is registered";
          return made.client_secret
            ? done(title, [], secret(what.name, made.client_id, made.client_secret))
            : done(title, [], [facts([["Client ID", made.client_id]]), h("p", null, link("apps/" + id(made.client_id), "Go on"))]);
        },
      }),
    ];
  }

  const APP_DEEDS = {
    secret: (app) => ({
      title: "Another secret for " + app.name + "?",
      text: ["The current one stops working at once. " + app.name + " needs the new one before anybody can sign in again."],
      button: "Make a new secret",
      danger: true,
      async go() {
        const path = "clients/" + id(app.client_id) + "/rotate-secret";
        const made = await call("clients", "POST", path, undefined, { name: app.name });
        return done("The secret has changed", [], secret(app.name, app.client_id, made.client_secret));
      },
    }),
    networks: (app) => ({
      title: "Where " + app.name + " is",
      text: ["Its secret or key is only good there. Without any, it is good everywhere, also for a thief."],
      content: [
        field("area", "networks", "Networks", {
          hint: "One in a line, such as 203.0.113.7 or 203.0.113.0/24",
        }),
      ],
      start: { networks: app.networks.join("\n") },
      button: "Save",
      async go(typed) {
        const what = { networks: lines(typed.networks) };
        const path = "clients/" + id(app.client_id) + "/networks";
        await call("clients", "PUT", path, what, { name: app.name, ...what });
        return "apps/" + id(app.client_id);
      },
    }),
    signout: (app) => ({
      title: "Tell " + app.name + " when somebody is signed out",
      text: ["IAMS sends a signed message there. The address has to be on the same server as those to come back to."],
      content: [field("text", "uri", "Address", { hint: "Empty: it isn't told.", maxlength: 2000 })],
      start: { uri: app.backchannel_logout_uri || "" },
      button: "Save",
      async go(typed) {
        const uri = typed.uri.trim();
        const change = { name: app.name, backchannel_logout_uri: uri };
        const path = "clients/" + id(app.client_id) + "/backchannel-logout-uri";
        await call("clients", "PUT", path, { uri: uri || null }, change);
        return "apps/" + id(app.client_id);
      },
    }),
    back: (app) => ({
      title: "Where people go after signing out of " + app.name,
      content: [field("area", "uris", "Addresses", { hint: "One in a line. Empty: they stay at IAMS." })],
      start: { uris: app.post_logout_redirect_uris.join("\n") },
      button: "Save",
      async go(typed) {
        const uris = lines(typed.uris);
        const change = { name: app.name, post_logout_redirect_uris: uris };
        const path = "clients/" + id(app.client_id) + "/post-logout-redirect-uris";
        await call("clients", "PUT", path, { uris }, change);
        return "apps/" + id(app.client_id);
      },
    }),
    answers: (app) => ({
      title: "What " + app.name + " learns about people",
      text: ["This takes the place of all that was there. Whoever signs in from now on is known by it."],
      content: samlFields(),
      start: {
        entity: app.saml.entity_id,
        called: app.saml.name,
        attributes: written(app.saml.attributes),
        starts: Boolean(app.saml.starts_here),
      },
      button: "Save",
      async go(typed) {
        const saml = { ...samlOf(typed), certificate: app.saml.certificate };
        await call("clients", "PUT", "clients/" + id(app.client_id) + "/saml", saml, { name: app.name, saml });
        return "apps/" + id(app.client_id);
      },
    }),
    certificate: async (app) => {
      const told = await call("clients", "GET", "clients/" + id(app.client_id) + "/saml");
      return {
        title: "Another certificate for " + app.name + "?",
        text: [
          "First put the next one into the application, next to the current one. Many can have two. If this one " +
            "can't, nobody gets in between your change there and this one here.",
          "From then on, IAMS signs with the next one, and what somebody else may have of the current one is worth nothing.",
        ],
        content: toCopy(told.next_certificate.trim()),
        button: "It has it. Sign with the next one",
        async go() {
          const saml = { ...app.saml, certificate: app.saml.certificate + 1 };
          await call("clients", "PUT", "clients/" + id(app.client_id) + "/saml", saml, { name: app.name, saml });
          return "apps/" + id(app.client_id) + "/saml";
        },
      };
    },
    own: (app) => ({
      title: app.own_sign_in ? "Open " + app.name + " without another sign-in?" : "A sign-in of its own for " + app.name + "?",
      text: [
        app.own_sign_in
          ? "Whoever has signed in to another application gets into this one as well, if IAMS is set up like that."
          : "People have to sign in for it, whatever else they have open.",
      ],
      button: app.own_sign_in ? "Open it for them" : "Have them sign in",
      async go() {
        const required = !app.own_sign_in;
        const path = "clients/" + id(app.client_id) + "/own-sign-in";
        await call("clients", "PUT", path, { required }, { name: app.name, own_sign_in: required });
        return "apps/" + id(app.client_id);
      },
    }),
  };

  async function app([which, deed]) {
    const all = await call("clients", "GET", "clients");
    const app = all.find((a) => a.client_id === which);
    if (!app) throw new Problem("There is no such application.");
    const to = (what, text) => link("apps/" + id(app.client_id) + "/" + what, text, ".button.alt");
    const page = [h("p.crumb", null, link("apps", "Applications")), h("h1", { tabindex: "-1" }, app.name)];
    if (app.saml && deed === "saml") {
      return [...page, await samlApp(app), h("p", null, link("apps/" + id(app.client_id), "Go on"))];
    }
    const fits = app.saml ? ["answers", "certificate", "own"] : ["secret", "networks", "signout", "back", "own"];
    if (fits.includes(deed)) {
      const what = { back: "apps/" + id(app.client_id), ...(await APP_DEEDS[deed](app)) };
      if (what.start && !(draft && draft.hash === location.hash)) {
        draft = { hash: location.hash, values: what.start };
      }
      return [...page, form(what)];
    }
    const each = (all) => (all.length ? h("ul.plain", null, all.map((a) => h("li", null, a))) : null);
    const saml = app.saml && {
      learns: each(written(app.saml.attributes).split("\n").filter(Boolean)) || "nothing else",
      ...app.saml,
    };
    return [
      ...page,
      h(
        "section.card",
        null,
        facts([
          ["Client ID", app.client_id],
          ["Runs", runs(app)],
          [saml ? "Takes the answer at" : "Comes back to", each(app.redirect_uris)],
          ["Its entity ID", saml && saml.entity_id],
          ["Knows people by", saml && FACTS[saml.name]],
          ["Learns as well", saml && saml.learns],
          ["People can start here", saml && (saml.starts_here ? "yes" : "no")],
          ["Certificate", saml && "no. " + saml.certificate],
          ["Can ask for", saml ? null : app.scopes.join(", ")],
          ["Good in", app.public || saml ? null : each(app.networks) || "every network"],
          ["Hears of sign-outs at", app.backchannel_logout_uri],
          ["After signing out", each(app.post_logout_redirect_uris)],
          ["Another sign-in", app.own_sign_in ? "opens it, too: no. People sign in for this one" : "opens it, too, if IAMS is set up like that"],
          ["Registered", day(app.created_at)],
        ]),
        h(
          "div.buttons",
          null,
          app.token_endpoint_auth_method === "client_secret_basic" ? to("secret", "New secret") : null,
          saml ? to("saml", "What to put into it") : null,
          saml ? to("answers", "What it learns") : null,
          app.public || saml ? null : to("networks", "Networks"),
          saml ? null : to("signout", "Tell it about sign-outs"),
          saml ? null : to("back", "After signing out"),
          to("own", app.own_sign_in ? "No sign-in of its own" : "A sign-in of its own"),
        ),
      ),
    ];
  }

  // ---- requests ----------------------------------------------------------

  /** What the page signs is what it shows, and not what somebody else says about it. */
  async function told(request, roleNames) {
    const user = request.username;
    const change = { change: request.type, user };
    switch (request.type) {
      case "mfa_reset":
        return [change, "Take away how " + user + " signs in: all passkeys, codes and recovery codes"];
      case "enable":
        return [change, "Enable the account " + user];
      case "email":
        change.email = request.email;
        return [change, "Send the mail of " + user + " to " + request.email];
      case "role": {
        change.role = (await roleNames())[request.role] || "";
        if (request.until) change.until = request.until;
        const end = request.until ? " until " + when(request.until) : " for good";
        return [change, "Give " + user + " the role " + change.role + end];
      }
      default:
        return [change, "Something that this console doesn't know: " + request.type];
    }
  }

  async function requests() {
    const page = [
      h("h1", { tabindex: "-1" }, "Requests"),
      h(
        "p",
        null,
        "Some changes take two administrators, or operators on computers of their own. Before you approve one, ask " +
          "the person it is about, on a number that you already had.",
      ),
    ];
    for (const area of ["users", "recovery", "roles"]) {
      const { name } = AREAS[area];
      const part = h("section.card", null, h("h2", null, name));
      page.push(part);
      if (!tokenFor(area)) {
        const button = h("button.alt", { type: "button" }, "Sign in to see them");
        button.addEventListener("click", () => signIn(area, location.hash).catch(() => show()));
        part.append(h("div.buttons", null, button));
        continue;
      }
      let names = null;
      const roleNames = async () => {
        names = names || (await call("roles", "GET", "roles"));
        return Object.fromEntries(names.map((r) => [r.id, r.name]));
      };
      const all = await call(area, "GET", "approvals");
      if (!all.length) part.append(h("p", null, "Nothing is waiting."));
      for (const request of all) {
        const [change, words] = await told(request, roleNames);
        const box = h("div.request", null, h("p", null, h("strong", null, words)));
        const trouble = h("div", { "aria-live": "assertive" });
        const asked = request.for_operators;
        const theirs = asked && field("area", "approvals", "What the operators have sent back", {
          hint: "All of it at once, from " + many(asked) + ".",
        });
        const decide = (what, text, look) => {
          const button = h("button" + look, { type: "button" }, text);
          button.addEventListener("click", async () => {
            const sent = what === "approve" && asked && {
              approvals: theirs.querySelector("textarea").value.match(/iams_approval_[\w-]+/g) || [],
            };
            for (const b of box.querySelectorAll("button")) b.disabled = true;
            try {
              await call(area, "POST", "approvals/" + id(request.id) + "/" + what, sent || undefined, change);
              const said = what === "approve" ? "Approved, and done." : request.yours ? "Withdrawn." : "Refused.";
              box.replaceChildren(h("p", { role: "status" }, words + ". " + said));
            } catch (e) {
              for (const b of box.querySelectorAll("button")) b.disabled = false;
              if (e instanceof SignInFirst) box.replaceChildren(gate(e.area, e.message));
              else trouble.replaceChildren(problem(e.message));
            }
          });
          return button;
        };
        box.append(
          h("p.note", null, "Asked for by " + (request.yours ? "you" : request.asked_by) + ", " + when(request.asked_at) + ". The request ends " + when(request.expires_at) + "."),
          ...(asked ? [...forOperators(asked), theirs].flat() : []),
          trouble,
          h(
            "div.buttons",
            null,
            asked ? decide("approve", "Hand in", "") : request.yours ? null : decide("approve", "Approve", ""),
            decide("refuse", request.yours ? "Withdraw" : "Refuse", ".alt"),
          ),
        );
        part.append(box);
      }
    }
    return page;
  }

  // ---- the page ----------------------------------------------------------

  const PAGES = {
    people: ["users", (rest, query) => (rest[0] === "new" ? newPerson() : rest[0] ? person(rest) : people(rest, query))],
    roles: ["roles", (rest) => (rest[0] === "new" ? newRole() : roles())],
    apps: ["clients", (rest) => (rest[0] === "new" ? newApp() : rest[0] === "new-saml" ? newSamlApp() : rest[0] ? app(rest) : apps())],
    requests: [null, () => requests()],
  };

  const main = h("main", { id: "main" });
  const nav = h("nav", { "aria-label": "Areas" });
  const who = h("div.who");

  function frame(current) {
    const tokens = Object.entries(kept.get("tokens")).filter(([area]) => tokenFor(area));
    const tabs = [
      ["people", "People", "users"],
      ["roles", "Roles", "roles"],
      ["apps", "Applications", "clients"],
      ["requests", "Requests", null],
    ];
    nav.replaceChildren(
      ...tabs.map(([to, text, area]) => {
        const open = area && tokenFor(area);
        const minutes = open && Math.max(1, Math.round((open.until - now()) / 60));
        const title = open ? "open for " + minutes + " more min" : area ? "takes a sign-in" : null;
        return h(
          "a",
          { href: "#/" + to, title, "aria-current": to === current ? "page" : null },
          text,
          open ? h("span.open", null, h("span.aloud", null, ", open for"), " " + minutes + " min") : null,
        );
      }),
    );
    who.replaceChildren();
    if (tokens.length) {
      const out = h("button.link", { type: "button" }, "Sign out");
      out.addEventListener("click", () => {
        kept.set("tokens", {});
        greeting = "You are signed out of the console.";
        if (location.hash === "#/people") show();
        else location.hash = "#/people";
      });
      who.append(h("span", null, tokens[0][1].person), out);
    }
  }

  let turn = 0;
  let shown = null;
  async function show() {
    const mine = ++turn;
    const [path, words] = location.hash.replace(/^#\/?/, "").split("?");
    const [name, ...rest] = path.split("/").map((p) => {
      try {
        return decodeURIComponent(p);
      } catch {
        return "";
      }
    });
    const known = Object.prototype.hasOwnProperty.call(PAGES, name);
    if (!known) {
      location.replace("#/people");
      return;
    }
    const [area, page] = PAGES[name];
    frame(name);
    main.setAttribute("aria-busy", "true");
    const said = greeting;
    greeting = null;
    let content;
    try {
      if (area && !tokenFor(area)) throw new SignInFirst(area);
      content = await page(rest, new URLSearchParams(words || ""));
    } catch (e) {
      content = e instanceof SignInFirst ? [gate(e.area, e.message)] : [problem(e.message || String(e))];
    }
    // Somebody has gone on to something else in the meantime.
    if (mine !== turn) return;
    frame(name);
    main.replaceChildren(...(said ? [h("p.said", { role: "status" }, said)] : []), ...content);
    main.removeAttribute("aria-busy");
    // Whoever can't see that the page has changed hears it. Not at the start.
    if (shown !== null && shown !== location.hash) {
      const head = main.querySelector("form h2, h1, h2");
      if (head) head.focus();
      scrollTo(0, 0);
    }
    shown = location.hash;
  }

  async function start() {
    const header = h("header", null, h("div.brand", null, h("strong", null, "IAMS"), h("span", null, settings.tenant)), nav, who);
    document.body.append(header, main);
    if (!window.isSecureContext || !window.crypto || !crypto.subtle || !window.indexedDB) {
      main.append(problem("The console needs an https:// address, and a browser that is up to date."));
      return;
    }
    try {
      await comeBack();
      await confirm();
    } catch (e) {
      greeting = "The sign-in did not work: " + e.message;
    }
    addEventListener("hashchange", async () => {
      await confirm().catch((e) => {
        greeting = "This did not work: " + e.message;
      });
      await show();
    });
    await show();
    // The minutes that are left.
    setInterval(() => {
      // Not under the fingers of somebody who goes through them with the keyboard.
      if (nav.contains(document.activeElement) || who.contains(document.activeElement)) return;
      const [name] = location.hash.replace(/^#\/?/, "").split(/[/?]/);
      frame(name);
    }, 20000);
  }

  start();
})();
