// What the tests share: a browser that trusts exactly the stack's certificate,
// the mailbox, and a way to have items delivered.

import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { chromium } from "playwright-core";

const need = (name) => process.env[name] ?? assert.fail(`${name} is not set; run scripts/smoke.sh`);
export const BASE = need("E2E_BASE");
export const OWNER = { email: need("E2E_EMAIL"), password: need("E2E_PASSWORD") };
const MAIL = need("E2E_MAIL");

export async function launch() {
  return chromium.launch({
    ...(process.env.E2E_BROWSER ? { executablePath: process.env.E2E_BROWSER } : { channel: "chrome" }),
    args: [`--ignore-certificate-errors-spki-list=${need("E2E_SPKI")}`, "--no-proxy-server"],
  });
}

/** A fresh browser profile. `problems` collects what must not happen. */
export async function visitor(browser, options) {
  const context = await browser.newContext({ baseURL: BASE, ...options });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const problems = [];
  page.on("pageerror", (error) => problems.push(String(error)));
  page.on("console", (message) => {
    // Refused requests are logged, too. The tests provoke some.
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) problems.push(message.text());
  });
  page.on("dialog", (dialog) => { problems.push(`dialog: ${dialog.message()}`); dialog.dismiss(); });
  return { context, page, problems };
}

/** RFC 6238 with the defaults that every authenticator app has. */
export function totp(secret, at = Date.now()) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret.replaceAll(/[\s=]/g, "")].map((char) => alphabet.indexOf(char).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => Number.parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac.at(-1) & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

export async function signIn(page, { email, password }) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

/** The link in the newest mail to an address. */
export async function mailedLink(address, subject) {
  for (let i = 0; i < 40; i += 1) {
    const { messages } = await (await fetch(`${MAIL}/api/v1/messages`)).json();
    const found = messages.find((mail) => mail.Subject === subject && mail.To.some((to) => to.Address === address));
    if (found) {
      const { Text } = await (await fetch(`${MAIL}/api/v1/message/${found.ID}`)).json();
      return Text.match(/https:\S+#token=\S+/)[0];
    }
    await sleep(500);
  }
  return assert.fail(`no mail "${subject}"`);
}

/** Calls the API with the session of a page. */
export async function call(page, method, path, body) {
  const reply = await page.evaluate(async ([method, path, body]) => {
    const { token } = await (await fetch("/api/auth/csrf")).json();
    const reply = await fetch(path, {
      method, body: body && JSON.stringify(body),
      headers: { "x-csrf-token": token, "content-type": "application/json" },
    });
    return { status: reply.status, body: await reply.json().catch(() => null) };
  }, [method, path, body]);
  assert.ok(reply.status < 300, `${method} ${path}: ${reply.status} ${JSON.stringify(reply.body)}`);
  return reply.body;
}

let hook;
/** Without a view, the inbox and the archive. */
const everything = (page) => call(page, "GET", "/api/items");

/** The item with this title, as the server has it. */
export const saved = async (page, title) => (await everything(page)).find((item) => item.title === title);

/** Has items delivered, the first one newest, and waits until they are sorted. */
export async function deliver(page, items) {
  hook ??= await call(page, "POST", "/api/webhooks", { name: "e2e" });
  const document = JSON.stringify({
    version: "https://jsonfeed.org/version/1.1",
    title: "e2e",
    items: items.map((item, index) => ({
      id: randomUUID(),
      date_published: new Date(Date.now() - 1000 * index).toISOString(),
      ...item,
    })),
  });
  const signature = createHmac("sha256", hook.secret).update(document).digest("hex");
  const reply = await page.context().request.post(hook.path, {
    data: Buffer.from(document),
    headers: { "x-hub-signature-256": `sha256=${signature}` },
  });
  assert.ok(reply.ok(), `webhook: ${reply.status()}`);
  await until(async () => {
    const found = await everything(page);
    return items.every(({ title }) => found.some((item) => item.title === title && item.state === "classified"));
  }, "the items to be classified");
}

export async function until(condition, what) {
  for (let i = 0; i < 60; i += 1) {
    if (await condition()) return;
    await sleep(250);
  }
  assert.fail(`waited in vain for ${what}`);
}

/** Puts these items, and no others, into the inbox, as if they were new. */
export async function restore(page, titles) {
  for (const item of await everything(page)) {
    const status = titles.includes(item.title) ? "unread" : "archived";
    await call(page, "PATCH", `/api/items/${item.id}`, { status, priority: null });
  }
}
