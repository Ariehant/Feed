// Accounts, the team, sources and settings. The owner's workspace is on the
// Team plan.

import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { after, before, describe, test } from "node:test";
import { OWNER, call, launch, mailedLink, signIn, until, visitor } from "./setup.js";

const password = randomBytes(16).toString("hex");

/** RFC 6238 with the defaults that every authenticator app has. */
function totp(secret, at = Date.now()) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret.replaceAll(/[\s=]/g, "")].map((char) => alphabet.indexOf(char).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => Number.parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac.at(-1) & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

describe("accounts and settings", () => {
  let browser;
  const all = [];
  const open = async (options) => {
    const one = await visitor(browser, options);
    all.push(one);
    return one.page;
  };
  before(async () => { browser = await launch(); });
  after(() => browser.close());

  test("sign up, confirm, sign in, add a source, sign out", async () => {
    const page = await open();
    const email = `new-${randomBytes(4).toString("hex")}@example.com`;
    await page.goto("/");
    await page.getByRole("link", { name: "Create an account" }).click();
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("New password").fill("short");
    await page.getByRole("button", { name: "Create account" }).click();
    assert.equal(page.url().endsWith("/signup"), true, "the browser asks for a longer one");
    await page.getByLabel("New password").fill(password);
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByRole("heading", { name: "Confirm your address" }).waitFor();
    await page.goto(await mailedLink(email, "Confirm your email address"));
    await page.getByRole("heading", { name: "Address confirmed" }).waitFor();
    assert.equal(new URL(page.url()).hash, "", "the token leaves the address bar");

    await signIn(page, { email, password: "not the password" });
    await page.getByRole("alert").getByText("Wrong email or password").waitFor();
    await signIn(page, { email, password });
    await page.getByRole("heading", { name: "Nothing to look at" }).waitFor();

    await page.getByRole("link", { name: "Add a source" }).click();
    await page.getByLabel("Address").fill("http://feeds.example.com/feed.xml");
    await page.getByRole("button", { name: "Add feed" }).click();
    await page.getByRole("heading", { name: "http://feeds.example.com/feed.xml" }).or(page.getByRole("heading", { name: "Smoke" })).waitFor();
    await page.getByRole("link", { name: "Inbox" }).click();
    await page.locator(".item", { hasText: "Smoke advisory" }).waitFor({ timeout: 20_000 });

    await page.getByRole("link", { name: "Billing" }).click();
    await page.getByText("1 of 3").waitFor();
    // Back from paying, but nobody confirmed it.
    await page.getByRole("button", { name: "Order Team for" }).click();
    await page.getByText("Thank you. Your plan changes as soon as").waitFor();
    await page.getByRole("heading", { name: "Free plan" }).waitFor();
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    await page.goto("/app/sources");
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
  });

  test("invite a member, who sees the team's sources but cannot change them", async () => {
    const page = await open();
    const email = `member-${randomBytes(4).toString("hex")}@example.com`;
    await signIn(page, OWNER);
    await page.getByRole("link", { name: "Team" }).click();
    await page.getByLabel("Email").fill(email);
    await page.getByRole("button", { name: "Invite" }).click();
    await page.getByRole("row", { name: email }).getByText("Invited").waitFor();

    const member = await open();
    await member.goto(await mailedLink(email, "You are invited to Feed"));
    await member.getByLabel("New password").fill(password);
    await member.getByRole("button", { name: "Set password" }).click();
    await member.getByRole("link", { name: "Sign in" }).click();
    await signIn(member, { email, password });
    await member.getByRole("link", { name: "Sources" }).click();
    await member.locator(".source").first().waitFor();
    assert.equal(await member.locator("main button, main input").count(), 0);
    await member.getByRole("link", { name: "Team" }).click();
    await member.getByRole("row", { name: email }).waitFor();
    assert.equal(await member.getByLabel("Email").count(), 0);

    // A second factor, from setting it up to signing in with it.
    await member.getByRole("link", { name: "Settings" }).click();
    await member.getByRole("button", { name: "Set up" }).click();
    await member.getByRole("img", { name: "QR code" }).waitFor();
    const secret = await member.locator(".secret code").textContent();
    await member.getByLabel("Code", { exact: true }).fill("000000");
    await member.getByRole("button", { name: "Turn on" }).click();
    await member.getByText("Wrong code").waitFor();
    await member.getByLabel("Code", { exact: true }).fill(totp(secret));
    await member.getByRole("button", { name: "Turn on" }).click();
    const recovery = await member.locator(".codes code").first().textContent();
    await member.getByRole("button", { name: "I stored them" }).click();
    await member.getByText("On. Signing in takes").waitFor();
    await member.getByRole("button", { name: "Sign out" }).click();
    await member.getByRole("heading", { name: "Sign in" }).waitFor();
    await signIn(member, { email, password });
    await member.getByRole("heading", { name: "Second factor" }).waitFor();
    await member.getByLabel("Code", { exact: true }).fill(recovery);
    await member.getByRole("button", { name: "Continue" }).click();
    await member.waitForURL("/app");

    await page.getByRole("link", { name: "Billing" }).click();
    await page.getByRole("link", { name: "Team" }).click();
    await page.getByRole("row", { name: email }).getByRole("button", { name: "Remove" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("row", { name: email }).getByRole("button", { name: "Remove" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Remove" }).click();
    await page.getByRole("row", { name: email }).waitFor({ state: "detached" });
    await member.getByRole("link", { name: "Sources" }).click();
    await member.getByRole("heading", { name: "Sign in" }).waitFor();
  });

  test("sources, health, policy, model and sessions", async () => {
    const page = await open();
    await signIn(page, OWNER);
    await page.waitForURL("/app");
    await page.getByRole("link", { name: "Sources" }).click();
    const smoke = page.locator(".source", { hasText: "feeds.example.com" });
    await smoke.getByRole("button", { name: "Pause" }).click();
    await smoke.getByText("Paused").waitFor();
    await smoke.getByRole("button", { name: "Resume" }).click();
    await smoke.getByRole("button", { name: "Pause" }).waitFor();
    await smoke.getByRole("combobox").selectOption("60");
    await until(async () => (await call(page, "GET", "/api/feeds")).some((feed) => feed.poll_minutes === 60), "the interval to be saved");

    await page.getByRole("link", { name: "Health" }).click();
    await page.getByText("The server could not be reached").first().waitFor();

    await page.getByRole("link", { name: "Policies" }).click();
    await page.getByLabel("One per line").fill("nf_tables\nopenssh\n");
    await page.getByRole("button", { name: "Save" }).click();
    await until(async () => (await call(page, "GET", "/api/policy")).keywords.length === 2, "the policy to be saved");
    await call(page, "PUT", "/api/policy", { keywords: [] });

    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByLabel("Endpoint").fill("https://llm.example.com/v1");
    await page.getByLabel("Model", { exact: true }).fill("some-model");
    await page.getByLabel("API key").fill("sk-not-a-real-key");
    await page.getByRole("button", { name: "Use this model" }).click();
    await page.getByText("Items are classified by some-model").waitFor();
    assert.equal(await page.getByLabel("API key").inputValue(), "");
    assert.equal((await page.content()).includes("sk-not-a-real-key"), false);
    await page.getByRole("button", { name: "Back to the shared model" }).click();
    await page.getByText("by the shared model.").waitFor();

    await page.getByRole("link", { name: "Sessions" }).click();
    await page.getByText("This one").waitFor();
    await page.getByRole("heading", { name: "Chrome on Linux" }).first().waitFor();
  });

  test("prices, and managing a subscription", async () => {
    const page = await open({ locale: "en-GB" });
    await page.goto("/pricing");
    await page.getByRole("row", { name: "Price" }).getByText("€9 a month, plus tax").waitFor();
    await page.getByRole("row", { name: "Price" }).getByText("€499 a year, plus tax").waitFor();
    await signIn(page, OWNER);
    await page.getByRole("link", { name: "Billing" }).click();
    await page.getByRole("heading", { name: "Team plan" }).waitFor();
    await page.getByText("Renews on 1 January 2100").waitFor();
    await page.getByRole("button", { name: "Pay, change or cancel" }).click();
    await page.waitForURL("/app/billing?changed");
    await page.getByText("Renews on").waitFor();
  });

  test("addresses that do not exist", async () => {
    const page = await open();
    const reply = await page.goto("/nothing");
    assert.equal(reply.status(), 404);
    await page.getByRole("heading", { name: "There is no such page" }).waitFor();
  });

  test("nothing broke the content security policy or threw an error", () => {
    assert.deepEqual(all.flatMap(({ problems }) => problems), []);
  });
});
