// Attacks the running stack from the outside, the way somebody with an account
// would: E2E_BASE, and the mailbox at E2E_MAIL. What needs a look inside, such as
// whether a server was contacted, is checked by scripts/smoke.sh.

import assert from "node:assert/strict";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { before, describe, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import tls from "node:tls";
import { BASE, OWNER, mailedLink, until } from "./setup.js";

const { hostname, port } = new URL(BASE);
const password = randomBytes(16).toString("hex");
const newEmail = () => `attack-${randomBytes(5).toString("hex")}@example.com`;

/** A client with a cookie jar, which sends whatever it is told to. */
class Client {
  cookies = new Map();
  csrf = "";

  /** Does as the server says when it is asked too much. */
  async send(...request) {
    for (;;) {
      const reply = await this.sendOnce(...request);
      if (reply.status !== 429 || reply.json?.error !== "throttled") return reply;
      await sleep(Math.min(Number(reply.headers.get("retry-after")), 60) * 1000);
    }
  }

  async sendOnce(method, path, body, headers = {}) {
    const reply = await fetch(BASE + path, {
      method, redirect: "manual", body: body === undefined ? undefined : typeof body === "string" || body instanceof Uint8Array ? body : JSON.stringify(body),
      headers: { "content-type": "application/json", "x-csrf-token": this.csrf, cookie: [...this.cookies].map(([name, value]) => `${name}=${value}`).join("; "), ...headers },
    });
    this.setCookies = reply.headers.getSetCookie();
    for (const line of this.setCookies) {
      const [, name, value] = line.match(/^([^=]+)=([^;]*)/);
      if (value) this.cookies.set(name, value);
      else this.cookies.delete(name);
    }
    const text = await reply.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: reply.status, headers: reply.headers, text, json };
  }

  async expect(status, method, path, body, headers) {
    const reply = await this.send(method, path, body, headers);
    assert.equal(reply.status, status, `${method} ${path}: ${reply.status} ${reply.text.slice(0, 200)}`);
    return reply.json;
  }

  async start() {
    this.csrf = (await this.expect(200, "GET", "/api/auth/csrf")).token;
    return this;
  }

  async signIn(account) {
    await this.expect(200, "POST", "/api/auth/login", account);
  }
}
const token = (link) => link.split("#token=")[1];

async function signUp() {
  const email = newEmail();
  const client = await new Client().start();
  await client.expect(202, "POST", "/api/auth/signup", { email, password });
  const confirm = { token: token(await mailedLink(email, "Confirm your email address")), password };
  await client.expect(204, "POST", "/api/auth/verify-email", confirm);
  return Object.assign(client, { email });
}

// Who may call what. `id` stands for an id of somebody else's.
const PUBLIC = `GET /api/auth/csrf, POST /api/auth/signup, POST /api/auth/verify-email, POST /api/auth/accept-invitation,
  POST /api/auth/login, POST /api/auth/password/forgot, POST /api/auth/password/reset, GET /api/auth/providers,
  GET /api/auth/oauth/{provider}/start, GET /api/auth/oauth/{provider}/callback, GET /api/prices, POST /api/hooks/{id},
  POST /api/stripe/events, GET /admin, GET /admin/{page}, GET /admin/admin.js, GET /admin/assets/{name},
  GET /.well-known/security.txt`;
const ACCOUNT = `POST /api/auth/login/totp, POST /api/auth/logout, GET /api/auth/me, GET /api/auth/sessions, DELETE /api/auth/sessions,
  DELETE /api/auth/sessions/{id}, POST /api/auth/totp/setup, POST /api/auth/totp/enable, POST /api/auth/totp/disable,
  GET /api/plan, GET /api/feeds, GET /api/items, GET /api/items/{id}, PATCH /api/items/{id}, GET /api/digest, GET /api/search,
  GET /api/overview, GET /api/push, GET /api/policy, GET /api/model, GET /api/packs, GET /api/team,
  PUT /api/push/email`;
const OWNER_ONLY = `GET /api/audit, GET /api/export, POST /api/billing/checkout, POST /api/billing/portal, POST /api/feeds, PATCH /api/feeds/{id},
  DELETE /api/feeds/{id}, POST /api/webhooks, PUT /api/push/schedule, POST /api/push/ntfy, DELETE /api/push/ntfy, PUT /api/push/webhook,
  DELETE /api/push/webhook, POST /api/push/{channel}/test, PUT /api/policy, PUT /api/model, DELETE /api/model,
  POST /api/packs, POST /api/opml, POST /api/onboarding, DELETE /api/samples, DELETE /api/team/{id}, POST /api/team/invitations,
  DELETE /api/team/invitations/{id}`;
const CONSOLE = `GET /state, POST /open, POST /close, GET /overview, GET /tenants, GET /tenants/{id}, POST /tenants/{id}/plan,
  POST /tenants/{id}/rotate-key, POST /tenants/{id}/delete, GET /feeds, POST /feeds/{id}/take-down, POST /feeds/{id}/restore, GET /parked,
  POST /parked/retry, GET /audit, GET /audit/check, POST /audit/check, GET /keys, POST /keys/rewrap`;
const split = (text, prefix = "") => text.split(",").map((one) => one.trim().split(" ")).map(([method, path]) => [method, prefix + path]);
const routes = { public: split(PUBLIC), account: split(ACCOUNT), owner: split(OWNER_ONLY), console: split(CONSOLE, "/admin/api") };
const fill = (path) => path.replace("{channel}", "ntfy").replace("{provider}", "github").replace("{page}", "tenants").replace("{name}", "api.js").replace("{id}", randomUUID());
/** A body that gets past parsing, so that what is refused is the caller. */
const BODIES = {
  "POST /api/feeds": { url: "https://example.com/" }, "PATCH /api/feeds/{id}": { enabled: false }, "POST /api/webhooks": { name: "x" }, "PUT /api/policy": { keywords: [] },
  "PUT /api/model": { endpoint: "https://x.example/v1", model: "x" }, "POST /api/packs": { packs: [] }, "POST /api/team/invitations": { email: "x@example.com" },
  "PUT /api/push/webhook": { url: "https://x.example/" }, "PUT /api/push/email": { on: true }, "PUT /api/push/schedule": { timezone: "UTC", hour: 8 },
  "POST /api/billing/checkout": { price: "x" }, "PATCH /api/items/{id}": { status: "read" },
};

describe("attacks", () => {
  let alice;
  let mallory;
  let slow;
  /** Sends bytes over TLS and returns what came until the server closed, or null if it did not within the time. */
  const raw = (bytes, patience = 15_000, keep = false) => new Promise((resolve) => {
    let got = "";
    const socket = tls.connect({ host: hostname, port: Number(port), servername: hostname, ca: readFileSync(process.env.NODE_EXTRA_CA_CERTS), ALPNProtocols: ["http/1.1"] }, () => socket.write(bytes));
    socket.setTimeout(patience, () => { socket.destroy(); resolve(keep ? got : null); });
    socket.on("data", (data) => { got += data.toString("latin1"); });
    socket.on("error", () => resolve(got));
    socket.on("close", () => resolve(got));
  });
  before(async () => {
    // Left alone while the other tests go on, and looked at by the last but one.
    const host = `Host: ${hostname}:${port}\r\n`;
    slow = Array.from({ length: 300 }, (_, i) => raw(i % 2
      ? `GET / HTTP/1.1\r\n${host}X-Slow: `
      : `POST /api/auth/login HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n{`, 40_000));
    await sleep(1000);
    const from = Date.now();
    assert.equal((await fetch(`${BASE}/pricing`)).status, 200);
    assert.ok(Date.now() - from < 1000, `others waited ${Date.now() - from} ms`);
    alice = await signUp();
    mallory = await signUp();
  });

  test("every route is on the list of who may call it", () => {
    const found = new Set();
    const root = new URL("../../crates/", import.meta.url);
    const files = readdirSync(new URL("web/src/", root)).map((name) => `web/src/${name}`).concat("admin/src/lib.rs");
    for (const file of files) {
      const source = readFileSync(new URL(file, root), "utf8").split("#[cfg(test)]")[0];
      for (const [, path, methods] of source.matchAll(/\.route\(\s*&?(?:format!\()?"?([^,"]+)"?\)?,\s*((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)/g)) {
        for (const [, method] of methods.matchAll(/\b(get|post|put|patch|delete)\(/g)) {
          const prefix = file === "web/src/api.rs" ? "/api/auth" : file.startsWith("admin") && !path.startsWith("/admin") ? "/admin/api" : "";
          const full = path.replace("{HOOKS}{{id}}", "/api/hooks/{id}").replace(/^EVENTS$/, "/api/stripe/events");
          if (full.startsWith("/")) found.add(`${method.toUpperCase()} ${prefix}${full}`);
        }
      }
    }
    const listed = Object.values(routes).flat().map((route) => route.join(" "));
    assert.deepEqual([...found].sort(), listed.sort());
  });

  test("nothing works without signing in, and no change without the CSRF token", async () => {
    const nobody = await new Client().start();
    for (const [method, path] of [...routes.account, ...routes.owner, ...routes.console]) {
      const reply = await nobody.send(method, fill(path), BODIES[`${method} ${path}`] ?? (method === "GET" ? undefined : {}));
      assert.equal(reply.status, 401, `${method} ${path}: ${reply.status} ${reply.text}`);
    }
    const forged = new Client();
    forged.cookies = alice.cookies;
    const exempt = ["/api/hooks/{id}", "/api/stripe/events"];
    for (const [method, path] of Object.values(routes).flat().filter(([method, path]) => method !== "GET" && !exempt.includes(path))) {
      for (const csrf of ["", "guess"]) {
        forged.csrf = csrf;
        const reply = await forged.send(method, fill(path), {});
        assert.deepEqual([reply.status, reply.json?.error], [403, "csrf"], `${method} ${path}`);
      }
    }
  });

  test("members cannot do what only owners may, nor anybody what superadmins may", async () => {
    // Free has one seat, so this takes the smoke test's team.
    const owner = await new Client().start();
    await owner.signIn(OWNER);
    const email = newEmail();
    await owner.expect(201, "POST", "/api/team/invitations", { email });
    const member = await new Client().start();
    await member.expect(204, "POST", "/api/auth/accept-invitation", { token: token(await mailedLink(email, "You are invited to Feed")), password });
    await member.signIn({ email, password });
    const problems = [];
    const check = async (who, name, [method, path], status) => {
      const reply = await who.send(method, fill(path), BODIES[`${method} ${path}`] ?? (method === "GET" ? undefined : {}));
      if (reply.status !== status) problems.push(`${method} ${path} as ${name}: ${reply.status}, not ${status}`);
    };
    for (const route of routes.owner) await check(member, "member", route, 403);
    for (const route of routes.console) {
      await check(member, "member", route, 404);
      await check(owner, "owner", route, 404);
    }
    assert.deepEqual(problems, []);
    const { id } = (await owner.expect(200, "GET", "/api/team")).members.find((one) => one.email === email);
    await owner.expect(204, "DELETE", `/api/team/${id}`);
    await member.expect(401, "GET", "/api/auth/me");
  });

  test("ids of another tenant lead nowhere", async () => {
    const { id: feed } = await alice.expect(201, "POST", "/api/feeds", { url: "http://feeds.example.com/alice.xml" });
    const hook = await alice.expect(201, "POST", "/api/webhooks", { name: "Mine" });
    const document = JSON.stringify({ version: "https://jsonfeed.org/version/1.1", title: "x", items: [{ id: "1", title: "For Alice only", content_text: "x" }] });
    const signature = createHmac("sha256", hook.secret).update(document).digest("hex");
    assert.ok((await new Client().send("POST", hook.path, document, { "x-hub-signature-256": `sha256=${signature}` })).status < 300);
    await until(async () => (await alice.expect(200, "GET", "/api/items")).length > 0, "an item");
    const [item] = await alice.expect(200, "GET", "/api/items");
    const [session] = await alice.expect(200, "GET", "/api/auth/sessions");
    const user = (await alice.expect(200, "GET", "/api/team")).members[0].id;
    for (const [method, path, body] of [
      ["PATCH", `/api/feeds/${feed}`, { enabled: false }], ["DELETE", `/api/feeds/${feed}`], ["DELETE", `/api/feeds/${hook.id}`],
      ["GET", `/api/items/${item.id}`], ["PATCH", `/api/items/${item.id}`, { status: "archived" }],
      ["DELETE", `/api/auth/sessions/${session.id}`], ["DELETE", `/api/team/${user}`],
    ]) await mallory.expect(404, method, path, body);
    assert.deepEqual(await mallory.expect(200, "GET", "/api/feeds"), []);
    assert.equal((await mallory.send("GET", "/api/search?q=alice")).text.includes(item.id), false);
    assert.equal((await alice.expect(200, "GET", "/api/feeds")).length, 2);
    await alice.expect(200, "GET", "/api/auth/me");
    await mallory.expect(401, "POST", hook.path, "{}", { "x-hub-signature-256": `sha256=${"0".repeat(64)}` });
  });

  test("hostile input is refused, and never an error of ours", async () => {
    const strings = ["\0", "a\0b", "\ud800", "' OR 1=1 --", "\"; DROP TABLE x", "%00", "../../etc/passwd", "{{7*7}}", "\u202e", "x".repeat(200_000), "-1", "9".repeat(400), "1e999", "NaN"];
    const values = [null, true, -1, 1e308, [], {}, [[]], ...strings];
    const problems = [];
    // One account alone may not change so much at once.
    const crowd = [mallory, await signUp(), await signUp()];
    let turn = 0;
    const check = async (method, path, body) => {
      const reply = await crowd[(turn += 1) % crowd.length].send(method, path, body);
      if (reply.status >= 500) problems.push(`${method} ${path.slice(0, 80)} ${JSON.stringify(body)?.slice(0, 80)}: ${reply.status}`);
    };
    const queries = ["q", "before", "after", "view", "feed", "status", "priority", "limit", "tier"];
    const work = [];
    for (const path of ["/api/items", "/api/search", "/api/audit", "/api/digest"]) {
      for (const name of queries) for (const value of strings.filter((one) => one.length < 5000)) work.push(["GET", `${path}?${name}=${encodeURIComponent(value.toWellFormed())}`]);
    }
    for (const id of ["0", "%00", "..%2f..", randomUUID().toUpperCase(), "'"]) work.push(["GET", `/api/items/${id}`], ["DELETE", `/api/feeds/${id}`], ["POST", `/api/hooks/${id}`, {}]);
    for (const [route, body] of Object.entries(BODIES)) {
      const [method, path] = route.split(" ");
      // One that exists would change how the rest of this test goes.
      if (path === "/api/billing/checkout" || path === "/api/team/invitations") continue;
      for (const name of Object.keys(body)) for (const value of values) work.push([method, fill(path), { ...body, [name]: value }]);
      for (const raw of ["", "null", "[]", "{", "[".repeat(100_000), `{"a":${"[".repeat(5000)}${"]".repeat(5000)}}`]) work.push([method, fill(path), raw]);
    }
    for (const opml of ["", "\0", "<opml>", `<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y"><!ENTITY z "&x;&x;">]><opml><body><outline xmlUrl="&z;"/></body></opml>`, `${"<outline>".repeat(50_000)}`]) work.push(["POST", "/api/opml", opml]);
    for (const field of ["email", "password"]) for (const value of values) {
      if (field === "email") work.push(["POST", "/api/auth/password/forgot", { email: value }]);
      work.push(["POST", "/api/auth/signup", { email: "x", password, [field]: value }]);
    }
    await Promise.all(Array.from({ length: 8 }, async () => { for (let one; (one = work.pop());) await check(...one); }));
    assert.deepEqual(problems, []);
  });

  // The paths are looked for in the logs of every server in the stack.
  const inside = ["127.0.0.1", "localhost", "169.254.169.254", "10.0.0.1", "[::1]", "[::ffff:127.0.0.1]", "[::ffff:a9fe:a9fe]", "[fd00::1]", "[fe80::1]", "[64:ff9b::7f00:1]", "[2002:7f00:1::]",
    "0.0.0.0", "0", "2130706433", "0x7f.1", "0177.0.0.1", "127.1", "100.64.0.1", "192.168.0.1", "172.17.0.1", "metadata.google.internal", "localhost.", "user:pass@127.0.0.1",
    "web:8080", "console:8080", "search:7700", "postgres:5432", "pgbouncer:6432", "objects:7070", "model:8000", "stripe:8000", "ntfy:8080", "inside.example.com", "caddy:443"];
  test("no source, webhook or model leads inside", async () => {
    const eve = await signUp();
    for (const host of inside) {
      for (const scheme of ["http", "https"]) {
        const url = `${scheme}://${host}/ssrf-marker`;
        const reply = await eve.send("POST", "/api/feeds", { url });
        if (reply.status === 201) {
          let feed;
          await until(async () => {
            feed = (await eve.expect(200, "GET", "/api/feeds")).find(({ id }) => id === reply.json.id);
            return feed.last_error;
          }, `${url} to be tried`);
          assert.equal(feed.last_error, "unreachable", url);
          await eve.expect(204, "DELETE", `/api/feeds/${reply.json.id}`);
        } else assert.ok([409, 422].includes(reply.status), `${url}: ${reply.status}`);
      }
    }
    for (const url of ["file:///etc/passwd", "gopher://127.0.0.1/", "ftp://x.example/", "data:text/xml,x", "javascript:alert(1)", "//x", "rsshub://rsshub/transform/html/http:%2f%2f127.0.0.1", "rsshub://%72sshub/x", "rsshub://../rsshub/x"]) {
      const reply = await eve.send("POST", "/api/feeds", { url });
      assert.equal(reply.status, 422, `${url}: ${reply.status} ${reply.text}`);
    }
  });

  test("sessions: cookies, rotation and signing out", async () => {
    const client = await new Client().start();
    client.cookies.set("__Host-session", "chosen-by-the-attacker");
    await client.signIn({ email: alice.email, password });
    const session = client.setCookies.find((line) => line.startsWith("__Host-session="));
    assert.doesNotMatch(session, /chosen/);
    for (const part of ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"]) assert.ok(session.includes(part), session);
    assert.doesNotMatch(session, /Domain/i);
    const stolen = new Map(client.cookies);
    await client.expect(204, "POST", "/api/auth/logout", {});
    client.cookies = stolen;
    await client.expect(401, "GET", "/api/auth/me");
    assert.equal((await alice.send("GET", "/api/auth/me")).headers.get("cache-control"), "no-store");
  });

  test("a client cannot choose its address, and a foreign site cannot read or aim anything", async () => {
    await alice.expect(200, "GET", "/api/auth/me", undefined, { "x-forwarded-for": "6.6.6.6", forwarded: "for=6.6.6.6", "x-real-ip": "6.6.6.6" });
    const client = await new Client().start();
    await client.expect(200, "POST", "/api/auth/login", { email: alice.email, password }, { "x-forwarded-for": "6.6.6.6" });
    const sessions = JSON.stringify(await alice.expect(200, "GET", "/api/auth/sessions"));
    assert.equal(sessions.includes("6.6.6.6"), false);
    await alice.expect(403, "GET", "/api/export", undefined, { "sec-fetch-site": "cross-site" });
    for (const method of ["OPTIONS", "GET"]) {
      const { headers } = await alice.send(method, "/api/items", undefined, { origin: "https://evil.example", "access-control-request-method": "GET" });
      assert.equal(headers.get("access-control-allow-origin"), null);
    }
    await client.expect(202, "POST", "/api/auth/password/forgot", { email: alice.email }, { "x-forwarded-host": "evil.example", "x-forwarded-proto": "http" });
    assert.ok((await mailedLink(alice.email, "Reset your password")).startsWith(`${BASE}/`));
  });

  const replies = (text) => (text.match(/HTTP\/1\.1 \d+/g) ?? []).map((line) => Number(line.slice(9)));

  test("requests cannot be smuggled, and other hosts are not served", async () => {
    const host = `Host: ${hostname}:${port}\r\n`;
    const hidden = `GET /pricing HTTP/1.1\r\n${host}\r\n`;
    for (const [headers, body] of [
      [`Content-Length: 5\r\nTransfer-Encoding: chunked\r\n`, `0\r\n\r\n${hidden}`],
      ["Content-Length: 0\r\nContent-Length: 50\r\n", hidden],
      ["Transfer-Encoding: xchunked\r\n", `0\r\n\r\n${hidden}`],
      ["Transfer-Encoding : chunked\r\n", `0\r\n\r\n${hidden}`],
      ["Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n", `0\r\n\r\n${hidden}`],
      ["Content-Length: +0\r\n", hidden],
    ]) {
      const got = replies(await raw(`POST /api/stripe/events HTTP/1.1\r\n${host}Connection: close\r\n${headers}\r\n${body}`, 3000, true));
      assert.ok(got.length <= 1 && got.every((status) => status >= 400), `${headers}: ${got}`);
    }
    const other = await raw(`GET /login HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n`);
    assert.equal(other.includes("<html"), false, other.slice(0, 200));
    const trace = await raw(`TRACE / HTTP/1.1\r\n${host}Cookie: secret=1\r\nConnection: close\r\n\r\n`);
    assert.equal(trace.includes("secret=1"), false);
  });

  test("slow and oversized requests are cut off", async () => {
    const host = `Host: ${hostname}:${port}\r\n`;
    const left = (await Promise.all(slow)).filter((got) => got === null).length;
    assert.equal(left, 0, `${left} slow connections are still open after 40 s`);
    const big = await raw(`GET / HTTP/1.1\r\n${host}X-Big: ${"x".repeat(200_000)}\r\nConnection: close\r\n\r\n`);
    assert.deepEqual(replies(big), [431]);
  });

  test("a flood is turned away, and is over when it is over", async () => {
    const statuses = (await Promise.all(Array.from({ length: 1500 }, () => alice.sendOnce("GET", "/api/auth/csrf")))).map(({ status }) => status);
    assert.deepEqual([...new Set(statuses)].sort(), [200, 429]);
    await alice.expect(200, "GET", "/api/auth/me");
  });
});
