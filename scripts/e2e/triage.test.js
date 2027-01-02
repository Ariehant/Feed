// The inbox: keys, optimistic changes, hostile content, search.

import assert from "node:assert/strict";
import { randomInt } from "node:crypto";
import { after, before, beforeEach, describe, test } from "node:test";
import { OWNER, call, deliver, launch, restore, saved as savedAs, signIn, until, visitor } from "./setup.js";

// So that runs do not meet the items of earlier ones.
const RUN = randomInt(10_000, 99_999);
const ITEMS = [
  { title: `Heap overflow ${RUN} in the kernel packet filter`, url: `https://one.example.com/${RUN}`, content_text: `A local user becomes root. Tracked as CVE-2026-${RUN}.` },
  { title: `Ransomware crew ${RUN} leaks a hospital archive`, url: `https://two.example.com/${RUN}`, content_text: "Patients were told on Monday by letter." },
  { title: `Fuzzing baseband firmware ${RUN} with emulated radios`, url: `https://three.example.com/${RUN}`, content_text: "Twelve modems, forty crashes and one thesis." },
];
const TITLES = ITEMS.map((item) => item.title);

describe("triage", () => {
  let browser;
  let page;
  let context;
  let problems;
  const rows = () => page.locator(".item");
  const titles = () => page.locator(".item h2").allTextContents();
  const selected = () => page.locator(".item[aria-current] h2").textContent();
  const chip = (title) => page.locator(".item", { hasText: title }).locator(".chip").textContent();
  const press = async (...keys) => { for (const key of keys) await page.keyboard.press(key); };
  const saved = (title) => savedAs(page, title);

  before(async () => {
    browser = await launch();
    ({ context, page, problems } = await visitor(browser, { permissions: ["clipboard-read", "clipboard-write"] }));
    await signIn(page, OWNER);
    await page.waitForURL("/app");
    await deliver(page, ITEMS);
  });
  after(() => browser.close());
  beforeEach(async () => {
    await page.unrouteAll();
    await restore(page, TITLES);
    await page.goto("/app");
    await rows().nth(2).waitFor();
  });

  test("j and k move, Enter reads, and reading marks as read", async () => {
    assert.deepEqual(await titles(), TITLES);
    await press("j");
    assert.equal(await selected(), TITLES[0]);
    await press("j", "j", "j");
    assert.equal(await selected(), TITLES[2]);
    await press("k");
    assert.equal(await selected(), TITLES[1]);
    assert.equal((await saved(TITLES[1])).status, "unread", "passing by is not reading");
    await press("Enter");
    await page.locator(".pane .body", { hasText: "by letter" }).waitFor();
    await until(async () => (await saved(TITLES[1])).status === "read", "the item to be read");
    await press("r");
    await until(async () => (await saved(TITLES[1])).status === "unread", "the item to be unread");
  });

  test("1 to 4 set the priority, a archives, u undoes", async () => {
    await press("j", "2");
    assert.equal(await chip(TITLES[0]), "P2");
    await until(async () => (await saved(TITLES[0])).priority === 2, "P2 to be saved");
    await page.getByText("The policy says P1").waitFor();
    await press("1");
    await until(async () => (await saved(TITLES[0])).suggested_priority === null, "the policy's priority");

    await press("4");
    assert.deepEqual(await titles(), TITLES.slice(1), "P4 leaves the inbox");
    assert.equal(await selected(), TITLES[1], "the next one is selected");
    await press("a");
    assert.deepEqual(await titles(), [TITLES[2]]);
    await until(async () => (await saved(TITLES[1])).status === "archived", "the archive");
    await press("u", "u");
    assert.deepEqual(await titles(), TITLES, "everything is back in its place");
    await until(async () => (await saved(TITLES[0])).priority === 1, "undo to be saved");
    assert.equal((await saved(TITLES[1])).status, "unread");

    await press("a");
    await until(async () => (await saved(TITLES[0])).status === "archived", "the archive");
    await page.goto("/app/archive");
    await rows().first().waitFor();
    assert.equal((await titles())[0], TITLES[0]);
    await press("j", "a");
    await until(async () => (await saved(TITLES[0])).status === "read", "the item to come back");
  });

  test("o opens the original without a way back, c copies the link", async () => {
    await press("j", "c");
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), ITEMS[0].url);
    await context.route("https://one.example.com/**", (route) => route.fulfill({ contentType: "text/html", body: "<h1>original</h1>" }));
    const opened = context.waitForEvent("page");
    await press("o");
    const original = await opened;
    await original.waitForLoadState();
    assert.equal(original.url(), ITEMS[0].url);
    assert.deepEqual(await original.evaluate(() => [window.opener, document.referrer]), [null, ""]);
    await original.close();
    await until(async () => (await saved(TITLES[0])).status === "read", "the item to be read");
  });

  test("the link of a notification opens its item", async () => {
    const { id } = await saved(TITLES[2]);
    await page.goto(`/app/item?id=${id}`);
    await page.locator(".pane .body", { hasText: "forty crashes" }).waitFor();
    assert.deepEqual(await titles(), [TITLES[2]]);
    await until(async () => (await saved(TITLES[2])).status === "read", "the item to be read");
    await page.goto("/app/item?id=00000000-0000-0000-0000-000000000000");
    await page.getByText("It no longer exists").waitFor();
  });

  test("a change shows before the server answers", async () => {
    let answer;
    const held = new Promise((resolve) => { answer = resolve; });
    await page.route("**/api/items/*", async (route) => {
      if (route.request().method() === "PATCH") await held;
      await route.continue();
    });
    await press("j", "3");
    assert.equal(await chip(TITLES[0]), "P3");
    await press("a");
    assert.deepEqual(await titles(), TITLES.slice(1));
    assert.deepEqual([(await saved(TITLES[0])).status, (await saved(TITLES[0])).priority], ["unread", 1], "nothing is saved yet");
    answer();
    await until(async () => (await saved(TITLES[0])).status === "archived", "the archive");
    assert.equal((await saved(TITLES[0])).priority, 3, "both changes arrive, in order");
  });

  test("a change that fails is taken back", async () => {
    for (const refuse of [(route) => route.fulfill({ status: 500, json: { error: "internal" } }), (route) => route.abort()]) {
      await page.route("**/api/items/*", (route) => route.request().method() === "PATCH" ? refuse(route) : route.continue());
      await press("j", "a");
      await page.locator("#toast", { hasText: "Not saved" }).waitFor();
      assert.deepEqual(await titles(), TITLES);
      await page.unrouteAll();
      await page.reload();
      await rows().nth(2).waitFor();
    }
    // One of two: the one that worked stays.
    let count = 0;
    await page.route("**/api/items/*", (route) => {
      if (route.request().method() === "PATCH" && (count += 1) === 2) return route.fulfill({ status: 500, json: { error: "internal" } });
      return route.continue();
    });
    await press("j", "2", "a");
    await page.locator("#toast", { hasText: "Not saved" }).waitFor();
    await rows().nth(2).waitFor();
    assert.deepEqual(await titles(), TITLES);
    assert.equal(await chip(TITLES[0]), "P2");
  });

  test("keys do nothing while typing or with a modifier", async () => {
    await press("j", "Control+a", "Alt+1");
    await press("/");
    await page.waitForURL("/app/search");
    await page.keyboard.type("jarc 1234?");
    assert.equal(await page.getByRole("searchbox").inputValue(), "jarc 1234?");
    assert.deepEqual((await call(page, "GET", "/api/items?view=inbox")).map((item) => [item.title, item.status, item.priority]), TITLES.map((title) => [title, "unread", 1]));
    await press("Escape", "?");
    await page.getByRole("dialog", { name: "Keys" }).waitFor();
    await press("Escape");
    assert.equal(await page.getByRole("dialog").count(), 0);
  });

  test("new items are announced, and appear when asked for", async () => {
    const router = `Router backdoor ${RUN} found by accident`;
    await page.clock.install();
    await page.reload();
    await rows().nth(2).waitFor();
    await deliver(page, [{ title: router, content_text: "The password was the serial number, reversed." }]);
    assert.equal(await rows().count(), 3, "the list does not jump");
    await page.clock.runFor(31_000);
    await page.getByRole("button", { name: "1 new" }).click();
    await rows().nth(3).waitFor();
    assert.equal((await titles())[0], router);
  });

  test("hostile content stays text", async () => {
    const hostile = {
      title: `${RUN} <img src=x onerror="document.title='owned'"> "><script>alert(1)</script>`,
      url: "javascript:alert(document.cookie)",
      content_html: `<p>before ${RUN}</p><script>alert(2)</script><a href="javascript:alert(3)">click</a><iframe src="https://evil.example"></iframe><p style="position:fixed">after</p>`,
    };
    await call(page, "PUT", "/api/policy", { keywords: ["constructor", "__proto__"] });
    await deliver(page, [{ title: `Marker ${RUN} for the hostile item`, content_text: "Unlike anything else in here: marzipan." }, hostile]);
    await page.reload();
    await page.locator(".item", { hasText: `${RUN} <img` }).click();
    await page.locator(".pane .body", { hasText: `before ${RUN}` }).waitFor();
    assert.match(await page.locator(".pane .body").textContent(), /click.*after/s);
    assert.equal(await page.locator("#app img, #app script, #app iframe, #app [style], #app a[href^=javascript]").count(), 0);
    assert.notEqual(await page.title(), "owned");
    await call(page, "PUT", "/api/policy", { keywords: [] });
  });

  test("search finds an item by its CVE, and only by all of it", async () => {
    await page.goto("/app/search");
    const search = async (words) => {
      await page.getByRole("searchbox").fill(words);
      await press("Enter");
      await page.waitForFunction((title) => document.title === title, `Search: ${words} · Feed`);
      await page.locator(".item, .empty h2").first().waitFor();
      return titles();
    };
    await until(async () => (await search(`CVE-2026-${RUN}`)).includes(TITLES[0]), "the item to be indexed");
    assert.deepEqual(await search(`CVE-2026-${RUN + 1}`), []);
    assert.deepEqual(new Set(await search(`baseband ${RUN} modems`)), new Set([TITLES[2]]));
  });

  test("on a phone, the item covers the list and there is a way back", async () => {
    await page.setViewportSize({ width: 360, height: 700 });
    try {
      for (const path of ["/app", "/app/digest", "/app/search", "/app/sources", "/app/health", "/app/policies", "/app/settings", "/app/billing", "/app/team", "/app/sessions", "/", "/pricing", "/docs", "/terms", "/privacy", "/dpa", "/security"]) {
        await page.goto(path);
        await page.waitForLoadState("networkidle");
        const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
        assert.equal(wide, 0, `${path} scrolls sideways`);
      }
      await page.goto("/app");
      await rows().first().click();
      await page.locator(".pane .body").waitFor();
      assert.equal(await rows().first().isVisible(), false);
      await page.getByRole("button", { name: "Back to the list" }).click();
      assert.equal(await rows().first().isVisible(), true);
      await page.getByRole("button", { name: "Menu" }).click();
      await page.getByRole("link", { name: "Health" }).click();
      await page.getByRole("heading", { name: "Health" }).waitFor();
      assert.equal(await page.getByRole("link", { name: "Policies" }).isVisible(), false, "the menu closes");
    } finally {
      await page.setViewportSize({ width: 1280, height: 720 });
    }
  });

  test("nothing broke the content security policy or threw an error", () => {
    assert.deepEqual(problems, []);
  });
});
