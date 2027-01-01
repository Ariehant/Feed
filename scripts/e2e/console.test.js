// The operator's console. E2E_EMAIL is a superadmin without a second factor.

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, before, describe, test } from "node:test";
import { OWNER, call, launch, mailedLink, signIn, totp, visitor } from "./setup.js";

const password = randomBytes(16).toString("hex");
const email = `leaving-${randomBytes(4).toString("hex")}@example.com`;

describe("the console", () => {
  let browser;
  let page;
  let secret;
  const all = [];
  const open = async (options) => {
    const one = await visitor(browser, options);
    all.push(one);
    return one.page;
  };
  before(async () => {
    browser = await launch();
    page = await open();
  });
  after(() => browser.close());
  const go = (name) => page.getByRole("navigation").getByRole("link", { name, exact: true }).click();

  test("somebody signs up, adds a source, and sees it taken down later", async () => {
    const other = await open();
    await other.goto("/signup");
    await other.getByLabel("Email").fill(email);
    await other.getByLabel("New password").fill(password);
    await other.getByRole("button", { name: "Create account" }).click();
    await other.goto(await mailedLink(email, "Confirm your email address"));
    await signIn(other, { email, password });
    await other.waitForURL("/app/welcome");
    await call(other, "POST", "/api/feeds", { url: "http://feeds.example.com/feed.xml" });
    const reply = await other.goto("/admin");
    assert.equal(reply.status(), 200, "the smoke test allows its own address");
    await other.getByText("It no longer exists, or you may not see it.").waitFor();
  });

  test("it opens only with a second factor and a fresh code", async () => {
    await page.goto("/admin");
    await page.getByRole("link", { name: "Sign in" }).click();
    await signIn(page, OWNER);
    await page.getByRole("button", { name: "Set up" }).waitFor();
    await page.goto("/admin");
    await page.getByRole("heading", { name: "Second factor needed" }).waitFor();
    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByRole("button", { name: "Set up" }).click();
    secret = await page.locator(".secret code").textContent();
    const code = totp(secret);
    await page.getByLabel("Code", { exact: true }).fill(code);
    await page.getByRole("button", { name: "Turn on" }).click();
    await page.getByRole("button", { name: "I stored them" }).click();

    await page.goto("/admin");
    await page.getByLabel("Code").fill(code);
    await page.getByRole("button", { name: "Open" }).click();
    await page.getByRole("alert").getByText("Wrong code").waitFor();
    // Clocks may be half a minute off.
    await page.getByLabel("Code").fill(totp(secret, Date.now() + 30_000));
    await page.getByRole("button", { name: "Open" }).click();
    await page.getByRole("heading", { name: "Overview" }).waitFor();
  });

  test("a tenant gets a plan and a new key", async () => {
    await go("Tenants");
    await page.getByLabel("Email address or tenant id").fill(email);
    await page.getByRole("button", { name: "Show" }).click();
    await page.getByRole("link", { name: email }).click();
    await page.getByRole("combobox", { name: "Plan" }).selectOption("team");
    await page.getByRole("button", { name: "Set" }).click();
    await page.getByText("Team set by hand").waitFor();
    await page.getByText(/^1 of \d+$/).first().waitFor();
    await page.getByRole("button", { name: "Replace the key" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Replace" }).click();
    await page.getByText("Version 2, from").waitFor();
    const other = all[1].page;
    await other.goto("/app/billing");
    await other.getByText("We gave you Team.").waitFor();
  });

  test("a feed is taken down", async () => {
    await go("Feeds");
    await page.getByRole("searchbox").fill("feeds.example.com");
    await page.getByLabel("State").selectOption("healthy");
    await page.getByRole("button", { name: "Show" }).click();
    const row = page.getByRole("row", { name: "http://feeds.example.com/feed.xml" });
    await row.getByRole("button", { name: "Take down" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Why").fill("Asked by its owner");
    await dialog.getByRole("button", { name: "Take down" }).click();
    await page.getByText("Nothing found.").waitFor();
    await page.getByLabel("State").selectOption("taken_down");
    await page.getByRole("button", { name: "Show" }).click();
    await row.getByText("Asked by its owner").waitFor();
    const other = all[1].page;
    await other.goto("/app/sources");
    await other.getByText("We had to take this source down.").waitFor();
  });

  test("a tenant is deleted", async () => {
    await go("Tenants");
    await page.getByLabel("Email address or tenant id").fill(email);
    await page.getByRole("button", { name: "Show" }).click();
    await page.getByRole("link", { name: email }).click();
    const sure = page.getByLabel("To delete this tenant, type");
    await sure.fill("somebody@example.com");
    await page.getByRole("button", { name: "Delete for good" }).click();
    await page.getByText("That is not the address of the owner.").waitFor();
    await sure.fill(email);
    await page.getByRole("button", { name: "Delete for good" }).click();
    await page.getByRole("heading", { name: "Tenants" }).waitFor();
    const other = all[1].page;
    await signIn(other, { email, password });
    await other.getByRole("alert").getByText("Wrong email or password").waitFor();
  });

  test("all of it is in the log, which is as it was written", async () => {
    await go("Audit log");
    await page.getByRole("link", { name: "Only the operator's" }).click();
    for (const name of ["Console opened", "Plan set", "Tenant's data key replaced", "Feed taken down", "Tenant deleted"]) {
      await page.getByRole("row", { name }).getByText(OWNER.email).first().waitFor();
    }
    await page.getByRole("button", { name: "Check all entries" }).click();
    await page.getByText("entries are as they were written").waitFor();
    await go("Keys");
    await page.getByText("All data keys are under the newest.").waitFor();
    await page.getByRole("button", { name: "Re-wrap all data keys" }).click();
    await page.getByText("0 keys re-wrapped").waitFor();
    await go("Parked items");
    await page.getByRole("heading", { name: "Nothing is parked" }).waitFor();
  });

  test("it can be locked", async () => {
    await page.getByRole("button", { name: "Lock" }).click();
    await page.getByLabel("Code").waitFor();
    await page.goto("/admin/keys");
    await page.getByLabel("Code").waitFor();
  });

  test("nothing broke the content security policy or threw an error", () => {
    assert.deepEqual(all.flatMap(({ problems }) => problems), []);
  });
});
