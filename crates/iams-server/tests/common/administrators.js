// Two administrators at the real console, run by Node.js in place of their browsers: just
// enough of a page for `page.js`. Everything it sends is genuine, so the key keeper says
// whether what the page signs is what it asks for.
"use strict";
const { console: address, issuer, password, operators } = JSON.parse(require("fs").readFileSync(0));
const { webcrypto } = require("crypto");
const { execFileSync } = require("child_process");

class Element {
  constructor(tag) {
    Object.assign(this, { tag, className: "", nodes: [], parent: null, on: {}, attributes: {} });
    Object.assign(this, { name: "", type: "", checked: false, disabled: false, typed: undefined });
  }
  setAttribute(name, value) {
    this.attributes[name] = value;
    if (["name", "type", "id"].includes(name)) this[name] = value;
    if (name === "value") this.typed = value;
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  get required() {
    return "required" in this.attributes;
  }
  get value() {
    if (this.typed !== undefined) return this.typed;
    return this.tag === "select" ? this.nodes[0].typed : "";
  }
  set value(value) {
    this.typed = value;
  }
  addEventListener(name, f) {
    (this.on[name] ||= []).push(f);
  }
  dispatch(name) {
    const event = { preventDefault() {} };
    for (const f of this.on[name] || []) f(event);
  }
  append(...nodes) {
    for (const node of nodes) {
      const child = node instanceof Element ? node : String(node);
      if (child instanceof Element) child.parent = this;
      this.nodes.push(child);
    }
  }
  replaceChildren(...nodes) {
    this.nodes = [];
    this.append(...nodes);
  }
  replaceWith(node) {
    node.parent = this.parent;
    this.parent.nodes[this.parent.nodes.indexOf(this)] = node;
  }
  get children() {
    return this.nodes.filter((n) => n instanceof Element);
  }
  *inside() {
    for (const child of this.children) {
      yield child;
      yield* child.inside();
    }
  }
  all(tag, text) {
    const is = (e) => e.tag === tag && (text === undefined || e.textContent === text);
    return [...this.inside()].filter(is);
  }
  get elements() {
    return [...this.inside()].filter((e) => /^(input|select|textarea|button)$/.test(e.tag));
  }
  get labels() {
    const root = (e) => (e.parent ? root(e.parent) : e);
    return root(this).all("label").filter((l) => l.attributes.for === this.id);
  }
  querySelector(tags) {
    const each = tags.split(",").map((tag) => this.all(tag.trim())[0]);
    return each.find(Boolean);
  }
  querySelectorAll(tag) {
    return this.all(tag);
  }
  contains() {
    return false;
  }
  focus() {}
  get textContent() {
    return this.nodes.map((n) => (n instanceof Element ? n.textContent : n)).join("");
  }
  set textContent(text) {
    this.nodes = [text];
  }
}

/** One key and one value, as the page uses it. */
class Database {
  constructor() {
    this.kept = {};
  }
  open() {
    const later = (result) => {
      const request = { result };
      setImmediate(() => request.onsuccess());
      return request;
    };
    const store = {
      get: (name) => later(this.kept[name]),
      add: (value, name) => later((this.kept[name] = value)),
    };
    const db = { createObjectStore() {}, transaction: () => ({ objectStore: () => store }) };
    const request = { result: db };
    setImmediate(() => (request.onupgradeneeded(), request.onsuccess()));
    return request;
  }
}

async function until(what, ready) {
  for (let i = 0; i < 3000; i++) {
    const found = ready();
    if (found) return found;
    await new Promise((r) => setTimeout(r, 5));
  }
  throw new Error("no " + what);
}

class Administrator {
  constructor(name) {
    Object.assign(this, { name, session: {}, database: new Database(), late: 0, changes: 0 });
  }

  /** What the page sends. */
  async fetch(url, options) {
    const { method, headers, credentials, redirect } = options;
    const sent = `${method} ${url}`;
    if (credentials !== "omit" || redirect !== "error") throw new Error(sent);
    const claims = JSON.parse(Buffer.from(headers.DPoP.split(".")[1], "base64url"));
    if (claims.htu !== url.split("?")[0]) throw new Error(sent + ": " + claims.htu);
    if (url.includes("/admin/v1/")) {
      if (!headers.Authorization.startsWith("DPoP ")) throw new Error(sent);
      // Whoever is on the way could make something else of it.
      if (method !== "GET" && !claims.iams_change) throw new Error(sent + ": not signed");
      this.changes += method !== "GET";
    }
    return fetch(url, options);
  }

  /** Go to an address of the console, with a new page. */
  async load(address) {
    const url = new URL(address);
    const html = await (await fetch(url)).text();
    const unescape = (s) => s.replace(/&quot;/g, '"').replace(/&amp;/g, "&");
    const settings = unescape(/data-settings="([^"]*)"/.exec(html)[1]);
    const script = /<script>([^]*)<\/script>/.exec(html)[1];
    const body = Object.assign(new Element("body"), { dataset: { settings } });
    const document = { body, createElement: (tag) => new Element(tag), activeElement: body };
    const changed = [];
    this.body = body;
    this.left = null;
    this.location = {
      pathname: url.pathname,
      search: url.search,
      at: url.hash,
      get hash() {
        return this.at;
      },
      set hash(hash) {
        this.at = hash;
        setImmediate(() => changed.forEach((f) => f()));
      },
      replace(hash) {
        this.hash = hash;
      },
      assign: (to) => (this.left = String(to)),
    };
    const history = {
      replaceState: (_, __, to) => Object.assign(this.location, { search: "", at: to.slice(to.indexOf("#")) }),
    };
    const session = this.session;
    const sessionStorage = {
      getItem: (name) => session[name] ?? null,
      setItem: (name, value) => (session[name] = value),
    };
    const window = { isSecureContext: true, crypto: webcrypto, indexedDB: this.database };
    const late = this.late;
    class Clock extends Date {
      static now() {
        return Date.now() - late;
      }
    }
    const given = {
      Date: Clock,
      fetch: (...what) => this.fetch(...what),
      document,
      location: this.location,
      history,
      sessionStorage,
      indexedDB: this.database,
      window,
      crypto: webcrypto,
      addEventListener: (_, f) => changed.push(f),
      setInterval() {},
      scrollTo() {},
      navigator: {},
    };
    new Function(...Object.keys(given), script)(...Object.values(given));
    await this.idle();
  }

  get main() {
    return this.body.all("main")[0];
  }

  /** Until the page has nothing more to do. */
  async idle() {
    await new Promise((r) => setTimeout(r, 5));
    const heading = () => this.main && this.main.nodes.length && !("aria-busy" in this.main.attributes);
    await until("page", heading);
  }

  async go(hash) {
    this.location.hash = hash;
    await this.idle();
    if (this.main.all("button", "Sign in to open it").length) await this.signIn("Sign in to open it");
  }

  /** Type the password, as on the page of IAMS, and come back. */
  async signIn(button, within = this.main, altered = (url) => url) {
    within.all("button", button)[0].dispatch("click");
    const to = await until("sign-in", () => this.left);
    const page = await fetch(to, { redirect: "manual" });
    const cookies = page.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
    const pending = /name="pending" value="([^"]*)"/.exec(await page.text())[1];
    const body = new URLSearchParams({ pending, username: this.name, password });
    const headers = { cookie: cookies };
    const back = await fetch(issuer + "/login", { method: "POST", headers, body, redirect: "manual" });
    if (back.status !== 303) throw new Error(await back.text());
    const next = new URL(back.headers.get("location"));
    altered(next.searchParams);
    await this.load(next);
    if (/code=|state=/.test(this.location.search + this.location.hash)) throw new Error("still there");
  }

  tokens() {
    return JSON.parse(this.session["iams.tokens"] || "{}");
  }

  /** Fill in the form on the page and press its button. Returns what the page says then. */
  async submit(values = {}) {
    const form = this.main.all("form").find((f) => !f.className.includes("search"));
    if (!form) throw new Error("no form: " + this.main.textContent);
    for (const [name, value] of Object.entries(values)) {
      const field = form.elements.find((e) => e.name === name);
      if (typeof value === "boolean") field.checked = value;
      else field.value = value;
    }
    const before = this.location.hash;
    form.dispatch("submit");
    const troubled = () => this.main.all("p").find((p) => p.attributes.role === "alert");
    await until("answer", () => {
      const done = !this.main.all("form").includes(form) || this.location.hash !== before;
      return done || troubled();
    });
    await this.idle();
    if (troubled()) throw new Error(before + ": " + troubled().textContent);
    return this.main.textContent;
  }

  async deed(hash, values, expected) {
    await this.go(hash);
    const said = await this.submit(values);
    if (!said.includes(expected)) throw new Error(`${hash}: ${said}`);
    return said;
  }
}

/** Helen makes an administrator of Alice, which takes people with keys of their own. */
async function withOperators() {
  const helen = new Administrator("helen");
  await helen.load(address + "/acme");
  await helen.go("#/people");
  const page = helen.main.textContent;
  if (!operators.approved) {
    // She has the role, and nothing else.
    if (page.includes("alice") || !page.includes("operators haven't approved")) throw new Error(page);
    return { page };
  }
  const alice = helen.main.all("a").find((a) => a.textContent.includes("alice")).attributes.href;
  const role = { role: "iam-admin", hours: "8" };
  const said = await helen.deed(alice + "/role", role, "3 of the operators (");
  if (!said.includes("iams operator approve")) throw new Error(said);
  const asked = helen.main.all("output")[0].textContent;
  await helen.go("#/requests");
  const part = helen.main.all("section").find((s) => s.all("h2", "Roles").length);
  if (part.all("button", "Approve").length) throw new Error("an administrator can approve it");
  const text = part.all("output")[0].textContent;
  if (text !== asked || !part.textContent.includes("alice")) throw new Error(part.textContent);

  // Each of them on a computer of their own.
  const approve = (key) => {
    const input = text + "\nyes\n";
    return execFileSync(operators.program, ["operator", "approve", "--key", key], { input, stdio: "pipe" });
  };
  const all = operators.keys.map((key) => "Here it is:\n " + approve(key).toString() + "\nBye");
  const handIn = async (sent) => {
    part.all("textarea")[0].value = sent.join("\n");
    part.all("button", "Hand in")[0].dispatch("click");
    const done = () => part.all("button", "Hand in").every((b) => !b.disabled);
    await until("answer", done);
    return part.textContent;
  };
  for (const [sent, expected] of [
    [[], "0 of 3 operators"],
    [["nothing of the kind"], "0 of 3 operators"],
    [all.slice(0, 2), "2 of 3 operators"],
    [all.slice(0, 3), "Approved, and done."],
  ]) {
    const says = await handIn(sent);
    if (!says.includes(expected)) throw new Error(says);
  }
  return { request: text };
}

(async () => {
  if (operators) {
    console.log(JSON.stringify(await withOperators()));
    process.exit(0);
  }
  const helen = new Administrator("helen");
  const greg = new Administrator("greg");
  await helen.load(address + "/acme");
  if (helen.main.textContent.includes("alice")) throw new Error("open before the sign-in");
  await helen.go("#/people");
  const link = (who, text) => {
    const found = who.main.all("a").find((a) => a.textContent.includes(text));
    if (!found) throw new Error(`no ${text}: ${who.main.textContent}`);
    return found.attributes.href;
  };
  const alice = link(helen, "alice");
  const person = { username: " Bob ", email: "bob@acme.example", name: "Bob O'Hara", emergencies: true };
  await helen.deed("#/people/new", person, "There is an account for bob");
  await helen.deed("#/people/new", { username: "trap", decoy: true }, "There is an account for trap");
  await helen.go("#/people?search=o'hara");
  const bob = link(helen, "bob");

  // Typed while the sign-in ran out.
  const tokens = helen.tokens();
  tokens.users.until = 1;
  await helen.go("#/people/new");
  helen.session["iams.tokens"] = JSON.stringify(tokens);
  const form = helen.main.all("form")[0];
  const typed = () => helen.main.all("form")[0].elements;
  form.elements[0].value = "carol";
  form.elements.find((e) => e.name === "decoy").checked = true;
  form.dispatch("submit");
  await until("gate", () => helen.main.all("button", "Sign in to open it").length);
  await helen.signIn("Sign in to open it");
  if (typed()[0].value !== "carol" || !typed().find((e) => e.name === "decoy").checked) throw new Error("lost");

  // Accounts.
  await helen.deed(bob + "/emergencies", {}, "Keep for emergencies");
  await helen.deed(bob + "/emergencies", {}, "Not for emergencies");
  await helen.deed(bob + "/unlock", {}, "can try again");
  await helen.deed(bob + "/invite", {}, "It is on its way");
  await helen.deed(alice + "/disable", {}, "alice is disabled");
  await helen.deed(alice + "/enable", {}, "another administrator has to approve");

  // What Greg says yes to is what he sees.
  const approve = async (area, expected) => {
    await greg.go("#/requests");
    const part = () => greg.main.all("section").find((s) => s.all("h2", area).length);
    if (part().all("button", "Sign in to see them").length) await greg.signIn("Sign in to see them", part());
    const request = part();
    if (!request.textContent.includes(expected)) throw new Error(request.textContent);
    request.all("button", "Approve")[0].dispatch("click");
    await until("approval", () => /Approved, and done|alert/.test(request.textContent));
  };
  // Somebody sends Greg here with a sign-in that isn't his, or not from here.
  greg.late = 3600e3;
  await greg.load(address + "/acme#/people");
  const altered = [
    (said) => said.set("state", "x"),
    (said) => said.set("iss", "https://evil.example"),
    (said) => said.delete("iss"),
    (said) => said.set("code", "x"),
    () => {
      const flow = JSON.parse(greg.session["iams.flow"]);
      greg.session["iams.flow"] = JSON.stringify({ ...flow, nonce: "x" });
    },
    () => delete greg.session["iams.flow"],
  ];
  for (const [n, alter] of altered.entries()) {
    await greg.signIn("Sign in to open it", greg.main, alter);
    if (Object.keys(greg.tokens()).length) throw new Error("signed in after all: " + n);
  }
  // His clock is an hour late. And nobody works with the rights of two people at once.
  greg.session["iams.tokens"] = JSON.stringify({ roles: { ...helen.tokens().users } });
  await greg.go("#/people");
  if (Object.keys(greg.tokens()).join() !== "users") throw new Error("two people");
  await greg.load(address + "/acme#/requests");
  await approve("People", "Enable the account alice");
  await helen.deed(alice + "/email", { email: " alice@new.example " }, "another administrator");
  await approve("People", "Send the mail of alice to alice@new.example");

  // Roles.
  const role = { name: "Editor", description: "Writes", permissions: "docs:read, docs:write\ndocs:*" };
  await helen.deed("#/roles/new", role, "editor");
  await helen.deed(alice + "/role", { role: "editor", hours: "8" }, "another administrator");
  await approve("Roles", "Give alice the role editor until");
  await helen.go(alice);
  await helen.deed(link(helen, "Take away"), {}, "None: this account");
  await helen.deed(alice + "/role", { role: "editor", hours: "" }, "another administrator");
  await approve("Roles", "Give alice the role editor for good");

  // One that Helen takes back.
  await helen.deed(alice + "/role", { role: "reader", hours: "1" }, "another administrator");
  await helen.go("#/requests");
  if (helen.main.all("button", "Approve").length) throw new Error("Helen can approve it herself");
  helen.main.all("button", "Withdraw")[0].dispatch("click");
  await until("withdrawal", () => helen.main.textContent.includes("Withdrawn."));

  // Applications.
  const shop = {
    name: "Shop",
    redirect: "https://shop.example/cb\nhttps://shop.example/back",
    scopes: "openid, email",
    own: true,
  };
  const secret = await helen.deed("#/apps/new", shop, "This is the secret of Shop");
  await helen.deed("#/apps/new", { ...shop, name: "App", kind: "public" }, "App is registered");
  await helen.go("#/apps");
  const its = link(helen, "Shop");
  await helen.deed(its + "/networks", { networks: "203.0.113.7\n10.0.0.0/8" }, "10.0.0.0/8");
  await helen.deed(its + "/signout", { uri: "https://shop.example/out" }, "https://shop.example/out");
  await helen.deed(its + "/signout", { uri: "" }, "Shop");
  await helen.deed(its + "/back", { uris: "https://shop.example/bye" }, "https://shop.example/bye");
  await helen.deed(its + "/own", {}, "A sign-in of its own");
  const another = await helen.deed(its + "/secret", {}, "This is the secret of Shop");
  if (secret === another) throw new Error("the same secret");
  // Taking somebody's ways to sign in away has an area of its own.
  await helen.deed(alice + "/reset", {}, "alice can set up new ones");
  const areas = Object.keys(helen.tokens());
  helen.body.all("button", "Sign out")[0].dispatch("click");
  await helen.idle();
  if (Object.keys(helen.tokens()).length) throw new Error("still signed in");
  console.log(JSON.stringify({ areas, changes: helen.changes + greg.changes }));
  process.exit(0);
})().catch((e) => {
  console.error(e.stack);
  process.exit(1);
});
