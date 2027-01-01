// Accounts, the team, sources and settings. The owner's workspace is on the
// Team plan.

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { after, before, describe, test } from "node:test";
import { OWNER, call, launch, mailedLink, signIn, totp, until, visitor } from "./setup.js";

const password = randomBytes(16).toString("hex");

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

  test("sign up, confirm, sign in, follow the introduction, sign out", async () => {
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
    assert.equal(new URL(page.url()).hash, "", "the token leaves the address bar");
    await page.getByLabel("Password").fill("not the password");
    await page.getByRole("button", { name: "Finish" }).click();
    await page.getByRole("alert").getByText("Wrong email or password").waitFor();
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Finish" }).click();

    // Packs need the internet, so this one brings a list.
    await page.getByRole("heading", { name: "What do you follow?" }).waitFor();
    assert.equal(await page.getByRole("checkbox").count(), 5);
    await page.getByText("I have a list").click();
    const list = (text) => page.getByLabel("OPML file").setInputFiles({ name: "feeds.opml", mimeType: "text/x-opml", buffer: Buffer.from(text) });
    await list("no list");
    await page.getByRole("button", { name: "Import" }).click();
    await page.getByText("This is not an OPML file").waitFor();
    await list(`<opml version="2.0"><body>
      <outline text="Smoke" xmlUrl="http://feeds.example.com/feed.xml"/><outline text="Mine" xmlUrl="file:///etc/passwd"/>
    </body></opml>`);
    await page.getByRole("button", { name: "Import" }).click();
    await page.getByText("1 source added. 1 address cannot be used.").waitFor();

    await page.getByRole("heading", { name: "Hear of what is urgent" }).waitFor();
    await page.getByRole("button", { name: "Set up" }).click();
    await page.getByRole("img", { name: "QR code" }).waitFor();
    const topic = await page.locator(".secret code").textContent();
    await page.getByRole("button", { name: "Send a test" }).click();
    await page.getByText("Sent. It should be there now.").waitFor({ timeout: 25_000 });
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByText("P1 items are pushed at once").waitFor();
    await page.getByRole("button", { name: "Open the inbox" }).click();
    await page.locator(".item", { hasText: /Sample:|Smoke advisory/ }).first().waitFor();
    await page.goto("/app");
    await page.locator(".item", { hasText: "Smoke advisory" }).waitFor({ timeout: 20_000 });
    if (await page.getByText("These are samples").isVisible()) await page.getByRole("button", { name: "Remove them" }).click();
    await page.locator(".item", { hasText: "Sample:" }).waitFor({ state: "detached" });

    await page.getByRole("link", { name: "Notifications" }).click();
    await page.getByText("On. Last message").waitFor();
    assert.equal((await page.content()).includes(topic), false, "a topic is shown only once");
    await page.getByText("Included in Pro and Team").waitFor();

    await page.getByRole("link", { name: "Sources" }).click();
    await page.getByLabel("Address").fill("http://inside.example.com/feed.xml");
    await page.getByRole("button", { name: "Add feed" }).click();
    await page.getByRole("heading", { name: "http://inside.example.com/feed.xml" }).waitFor();

    await page.getByRole("link", { name: "Billing" }).click();
    await page.getByText("2 of 3").waitFor();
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
    await member.getByLabel("Your password").fill(password);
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

  test("notifications by webhook and email", async () => {
    const page = await open({ timezoneId: "Asia/Kolkata" });
    await signIn(page, OWNER);
    await page.waitForURL("/app");
    await page.getByRole("link", { name: "Notifications" }).click();
    const hook = page.locator(".card", { hasText: "To a webhook" });
    await hook.getByLabel("address").fill("http://hooks.example.com/feed");
    await hook.getByRole("button", { name: "Use this address" }).click();
    await hook.getByText("Use a public https address").waitFor();
    await hook.getByLabel("address").fill("https://hooks.example.com/feed");
    await hook.getByRole("button", { name: "Use this address" }).click();
    const ready = page.locator(".card", { hasText: "Webhook ready" });
    assert.match(await ready.locator(".secret code").textContent(), /^\S{32,}$/);
    await ready.getByRole("button", { name: "Send a test" }).click();
    await ready.getByText("Not sent. The server could not be reached").waitFor({ timeout: 25_000 });
    await ready.getByRole("link", { name: "Done" }).click();
    await hook.getByRole("button", { name: "Turn off" }).click();
    await hook.getByRole("button", { name: "Use this address" }).waitFor();

    const mail = page.locator(".card", { hasText: "By email" });
    await mail.getByRole("button", { name: "Turn on" }).click();
    await mail.getByText(`On, to ${OWNER.email}`).waitFor();
    await mail.getByRole("button", { name: "Turn off" }).click();
    await mail.getByText("Off for").waitFor();

    const digests = page.locator(".card", { hasText: "Digests" });
    await digests.getByLabel("Hour").selectOption("18:00");
    await digests.getByLabel("Time zone").selectOption("Asia/Calcutta"); // what Chrome calls it
    await digests.getByRole("button", { name: "Save" }).click();
    await until(async () => (await call(page, "GET", "/api/push")).schedule.hour === 18, "the schedule to be saved");
    assert.equal((await call(page, "GET", "/api/push")).schedule.time_zone, "Asia/Kolkata");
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

  test("the audit log and the export", async () => {
    const page = await open();
    await signIn(page, OWNER);
    await page.getByRole("link", { name: "Audit log" }).click();
    const entry = page.getByRole("row", { name: "Own model set" }).first();
    await entry.getByText("host llm.example.com").waitFor();
    await entry.getByText(OWNER.email).waitFor();
    const rows = await page.getByRole("row").count();
    if (rows > 100) {
      await page.getByRole("button", { name: "Older" }).click();
      await until(async () => await page.getByRole("row").count() > rows, "older entries");
    }
    await page.getByRole("link", { name: "Settings" }).click();
    const download = page.waitForEvent("download");
    await page.getByRole("link", { name: "Download" }).click();
    const file = await download;
    assert.equal(file.suggestedFilename(), "feed-export.json");
    const all = JSON.parse(await readFile(await file.path(), "utf8"));
    assert.ok(all.people.some(({ email }) => email === OWNER.email));
    assert.ok(all.items.some(({ title }) => title === "Smoke advisory"));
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
