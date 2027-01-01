// The operator's console. Shares its building blocks with the app, but all of it
// comes from the console's own process.

import { api as call } from "./assets/api.js";
import { auditTable } from "./assets/audit.js";
import { ago, button, confirm, field, form, h, number, replace, toast } from "./assets/dom.js";

const MESSAGES = {
  not_found: "It no longer exists, or you may not see it.",
  conflict: "Something changed in the meantime. Load the page again.",
  running: "This is running already.",
  reason: "Say why, in up to 500 characters.",
  plan: "There is no such plan.",
  confirmation: "That is not the address of the owner.",
  has_superadmin: "A superadmin belongs to this tenant. Take the role away first, with feed-admin revoke-superadmin.",
  no_billing: "This tenant is a customer at Stripe, but the console has no Stripe key to end that.",
  billing_unavailable: "Stripe did not answer or refused, so nothing was deleted. The console's log says why.",
};
const NOBODY = "00000000-0000-0000-0000-000000000000";
const STATES = { down: "Down", degraded: "Last try failed", pending: "Not fetched yet", healthy: "Working", unused: "Nobody has it running", taken_down: "Taken down" };
const PAGES = {
  "/admin": ["Overview", overview],
  "/admin/tenants": ["Tenants", tenants],
  "/admin/feeds": ["Feeds", feeds],
  "/admin/parked": ["Parked items", parked],
  "/admin/audit": ["Audit log", audit],
  "/admin/keys": ["Keys", keys],
  "/admin/tenant": [null, tenant],
};

const root = document.getElementById("app");
let me = null;
let frame = null;
let visit = 0;
let closing;

async function api(method, path, body) {
  try {
    return await call(method, `/admin/api${path}`, body);
  } catch (error) {
    error.message = MESSAGES[error.code] ?? error.message;
    throw error;
  }
}
const get = (path) => api("GET", path);

// Moving around ----------------------------------------------------------------

function go(path) {
  history.pushState(null, "", path);
  return show();
}

async function show() {
  const mine = ++visit;
  const { pathname, search } = location;
  const [name, page] = PAGES[pathname] ?? PAGES["/admin"];
  try {
    me = await get("/state");
    clearTimeout(closing);
    // What is on the screen goes when the hour is over, not only what comes next.
    if (me.open_until) closing = setTimeout(show, Math.max(new Date(me.open_until) - Date.now(), 0) + 1000);
    if (!me.open_until) return alone("Console", unlock());
    const node = await page(new URLSearchParams(search));
    if (mine !== visit) return;
    frame ??= buildFrame();
    frame.update(pathname);
    document.title = `${name ?? "Tenant"} · Feed console`;
    replace(frame.main, h("h1", {}, name ?? "Tenant"), node);
    frame.main.scrollTop = 0;
    if (!frame.main.contains(document.activeElement)) frame.main.focus({ preventScroll: true });
  } catch (error) {
    if (mine !== visit) return;
    if (error.code === "not_signed_in") return alone("Sign in first", h("p", {}, "The console is for superadmins who are signed in."), link("/login", "Sign in"));
    if (error.code === "totp_enrolment_required") return alone("Second factor needed", h("p", {}, "Set up a second factor for your account first."), link("/app/settings", "Settings"));
    if (error.code === "locked") return show();
    const problem = [h("p", {}, error.message), button("Try again", show)];
    if (frame) replace(frame.main, h("div", { class: "empty" }, h("h2", {}, "This did not load"), problem));
    else alone("This did not load", problem);
    if (!error.code) console.error(error);
  }
}

const link = (href, text) => h("a", { class: "button primary", href, "data-external": "" }, text);

function alone(title, ...content) {
  frame = null;
  document.title = `${title} · Feed console`;
  replace(root, h("main", { class: "account" }, h("p", { class: "brand" }, "Feed console"), h("section", { class: "card" }, h("h1", {}, title), content)));
  root.querySelector("input")?.focus();
}

function unlock() {
  return form(async (values) => {
    await api("POST", "/open", { code: values.code.trim() });
    await show();
  },
  h("p", {}, `Signed in as ${me.email}. Enter a code from your app to open the console for an hour.`),
  field({ label: "Code", name: "code", autocomplete: "one-time-code", inputmode: "numeric", required: true, hint: "Each code works once, so the one you signed in with does not work here." }),
  h("button", { class: "primary" }, "Open"));
}

function buildFrame() {
  const main = h("main", { class: "narrow", tabindex: -1 });
  const links = Object.entries(PAGES).filter(([, [name]]) => name).map(([path, [name]]) => h("a", { href: path }, name));
  const toggle = h("button", { type: "button", class: "menu", "aria-expanded": "false", "aria-controls": "nav" }, "Menu");
  const side = h("header", { class: "side" }, h("a", { class: "brand", href: "/admin" }, "Feed console"), toggle,
    h("div", { id: "nav" }, h("nav", { "aria-label": "Main" }, links),
      h("div", { class: "who" }, h("span", { title: me.email }, me.email),
        button("Lock", async () => { await api("POST", "/close", {}); await show(); }), h("a", { class: "button", href: "/app", "data-external": "" }, "App"))));
  const open = (on) => { side.classList.toggle("open", on); toggle.setAttribute("aria-expanded", String(on)); };
  toggle.addEventListener("click", () => open(!side.classList.contains("open")));
  replace(root, side, h("div", { class: "content" }, main));
  return {
    main,
    update(path) {
      open(false);
      for (const one of links) {
        if (one.pathname === (path === "/admin/tenant" ? "/admin/tenants" : path)) one.setAttribute("aria-current", "page");
        else one.removeAttribute("aria-current");
      }
    },
  };
}

document.addEventListener("click", (event) => {
  const target = event.target.closest?.("a[href]");
  if (!target || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  if (target.dataset.external !== undefined || target.origin !== location.origin || !PAGES[target.pathname]) return;
  event.preventDefault();
  go(target.pathname + target.search);
});
window.addEventListener("popstate", show);

// Parts ------------------------------------------------------------------------

const figure = (value, label, kind) => h("div", { class: `figure ${value > 0 ? kind ?? "" : ""}` }, h("strong", {}, number(value)), h("span", {}, label));
const query = (values) => {
  const wanted = new URLSearchParams(Object.entries(values).filter(([, value]) => value));
  return wanted.size ? `?${wanted}` : "";
};
const planName = (plan) => plan[0].toUpperCase() + plan.slice(1);
const plan = (one) => [planName(one.plan), one.plan_fixed && h("span", { class: "quiet" }, " set by hand"), one.status !== "active" && h("span", { class: "badge degraded" }, ` ${one.status.replace("_", " ")}`)];
const table = (names, rows) => h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, names.map((name) => h("th", { scope: "col" }, name)))), rows));

/** A list that goes on: `load(last)` fetches up to `size` rows after `last`. */
async function longTable(names, size, load, row) {
  const rows = h("tbody");
  const foot = h("div", { class: "foot" });
  const more = async (last) => {
    const found = await load(last);
    rows.append(...found.map(row));
    replace(foot, found.length === size ? button("More", () => more(found.at(-1))) : !rows.children.length && h("p", { class: "quiet" }, "Nothing found."));
  };
  await more();
  return [table(names, rows), foot];
}

/** Puts what is searched for into the address, so that it can be linked to. */
function filter(path, ...fields) {
  const node = h("form", { class: "row", role: "search" }, fields, h("button", {}, "Show"));
  node.addEventListener("submit", (event) => {
    event.preventDefault();
    go(path + query(Object.fromEntries(new FormData(node))));
  });
  return node;
}
const box = (label, name, value, props) => h("input", { type: "search", "aria-label": label, placeholder: label, name, value, class: "filter", ...props });
const choice = (label, name, value, options) => h("select", { "aria-label": label, name }, options.map(([key, text]) => h("option", { value: key, selected: key === value }, text)));

async function after(action, done) {
  await action;
  toast(done);
  await show();
}

// Pages ------------------------------------------------------------------------

async function overview() {
  const now = await get("/overview");
  const state = (name) => now.feeds[name] ?? 0;
  return [
    h("h2", {}, "Tenants"),
    h("div", { class: "figures" }, figure(now.tenants, "tenants"), figure(now.tenants_new, "new in 7 days"), figure(now.people, "people"),
      Object.entries(now.plans).map(([name, count]) => figure(count, `on ${planName(name)}`)), figure(now.tenants_unpaid, "behind with a payment", "degraded")),
    h("h2", {}, "Today, since midnight UTC"),
    h("div", { class: "figures" }, figure(now.items_today, "items that count"), figure(now.items_left_out_today, "left out by a limit"), figure(now.model_calls_today, "model calls"),
      figure(now.waiting, "waiting for the model"), figure(now.parked, "parked", "degraded")),
    h("h2", {}, "Feeds"),
    h("div", { class: "figures" }, figure(state("healthy"), "working"), figure(state("degraded"), "failed once or more", "degraded"), figure(state("down"), "down", "down"),
      figure(state("pending"), "not fetched yet"), figure(state("unused"), "unused"), figure(state("taken_down"), "taken down")),
  ];
}

async function tenants(params) {
  const q = params.get("q") ?? "";
  return [
    filter("/admin/tenants", box("Email address or tenant id", "q", q)),
    await longTable(["Owner", "Plan", "People", "Sources", "Items today", "Model calls today", "Since"], 50,
      (last) => get(`/tenants${query({ q, after: last?.id })}`),
      (one) => h("tr", {}, h("th", { scope: "row" }, h("a", { href: `/admin/tenant?id=${one.id}` }, one.owner ?? one.id)), h("td", {}, plan(one)), h("td", {}, one.people),
        h("td", {}, number(one.sources)), h("td", {}, number(one.items_today)), h("td", {}, number(one.model_calls_today)), h("td", {}, ago(one.created_at)))),
  ];
}

async function tenant(params) {
  const id = params.get("id");
  const one = await get(`/tenants/${encodeURIComponent(id)}`);
  const path = `/tenants/${one.id}`;
  const used = (label, value, most) => h("div", { class: "usage" }, h("span", { id: `u-${label}` }, label), h("span", {}, `${number(value)} of ${number(most)}`),
    h("meter", { "aria-labelledby": `u-${label}`, min: 0, max: most, high: most * 0.9, value: Math.min(value, most) }));
  const who = one.owner ?? one.id;
  return [
    h("p", {}, h("strong", {}, who), h("span", { class: "quiet" }, ` ${one.id}, since `, ago(one.created_at))),
    h("div", { class: "columns" },
      h("section", { class: "card" }, h("h2", {}, "Use"), used("Sources", one.sources, one.sources_limit), used("Items today", one.items_today, one.items_limit),
        used("People", one.people, one.seats_limit),
        h("p", { class: "quiet" }, `Model calls: ${number(one.model_calls_today)} today, ${number(one.model_calls_month)} in 30 days.`, one.own_model && " Has a model of their own.",
          one.sources_suspended > 0 && ` ${number(one.sources_suspended)} sources wait for room.`)),
      h("section", { class: "card" }, h("h2", {}, "Plan"), h("p", {}, plan(one)),
        h("p", { class: "quiet" }, one.paid_plan ? `Pays for ${planName(one.paid_plan)}.` : one.customer ? "Was a customer, pays for nothing now." : "Never ordered anything.",
          one.unpaid_since && [" Unpaid since ", ago(one.unpaid_since), "."], one.ends_at && [" Ends ", ago(one.ends_at), "."]),
        form((values) => after(api("POST", `${path}/plan`, { plan: values.plan || null }), "Plan set"),
          h("div", { class: "row" }, choice("Plan", "plan", one.plan_fixed ? one.plan : "", [["", "What they pay for"], ["free", "Free"], ["pro", "Pro"], ["team", "Team"]]), h("button", {}, "Set")),
          h("p", { class: "hint" }, "A plan set here stays, whatever is paid, until you go back to what they pay for.")))),
    h("section", { class: "card" }, h("h2", {}, "People"),
      table(["Address", "Role", "Second factor", "Last seen"], h("tbody", {}, one.members.map((person) => h("tr", {},
        h("th", { scope: "row" }, person.email, !person.verified && h("span", { class: "badge degraded" }, " not confirmed")), h("td", {}, planName(person.role)),
        h("td", {}, person.second_factor ? "On" : "Off"), h("td", {}, person.last_seen_at ? ago(person.last_seen_at) : "not signed in")))))),
    h("section", { class: "card" }, h("h2", {}, "Data key"),
      h("p", {}, one.key_version ? [`Version ${one.key_version}, from `, ago(one.key_created_at), "."] : "None."),
      button("Replace the key", async () => {
        if (await confirm(`Give ${who} a new data key? Everything stored with the old one is encrypted again.`, "Replace")) await after(api("POST", `${path}/rotate-key`, {}), "Key replaced");
      })),
    h("p", {}, h("a", { href: `/admin/audit?tenant=${one.id}` }, "Their audit log")),
    h("section", { class: "card" }, h("h2", {}, "Delete"),
      h("p", {}, "Cancels what they pay for at Stripe, without a refund, and deletes the accounts and the data key at once. Their items and audit log follow within minutes. There is no way back."),
      form(async (values) => {
        await api("POST", `${path}/delete`, values);
        toast(`${who} is deleted`);
        await go("/admin/tenants");
      }, field({ label: `To delete this tenant, type ${who}`, name: "owner", required: true, autocomplete: "off", spellcheck: "false", autocapitalize: "none" }),
      h("button", { class: "danger" }, "Delete for good"))),
  ];
}

async function feeds(params) {
  const [q, state] = [params.get("q") ?? "", params.get("state") ?? ""];
  const takeDown = (feed) => {
    const dialog = h("dialog", { class: "dialog", "aria-label": "Take down" });
    dialog.append(form(async (values) => {
      await api("POST", `/feeds/${feed.id}/take-down`, values);
      dialog.close();
      toast("Taken down");
      await show();
    },
    h("p", {}, `Take down ${feed.title ?? feed.url}? It ends for ${feed.subscribers === 1 ? "its one subscriber" : `all ${number(feed.subscribers)} subscribers`}, what it brought is deleted, and nobody can add it again.`),
    field({ label: "Why", name: "reason", required: true, maxlength: 500, hint: "For the audit log. Subscribers do not see it." }),
    h("div", { class: "row" }, h("button", { class: "danger" }, "Take down"), button("Cancel", () => dialog.close()))));
    dialog.addEventListener("close", () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
  };
  const restore = async (feed) => {
    if (await confirm(`Restore ${feed.title ?? feed.url}? It is fetched again for everybody who still has it.`, "Restore")) await after(api("POST", `/feeds/${feed.id}/restore`, {}), "Restored");
  };
  return [
    filter("/admin/feeds", box("Address, title or id", "q", q), choice("State", "state", state, [["", "All states"], ...Object.entries(STATES)])),
    await longTable(["Feed", "State", "Subscribers", "Last success", ""], 50,
      (last) => get(`/feeds${query({ q, state, after: last?.url })}`),
      (feed) => h("tr", {}, h("th", { scope: "row" }, feed.title ?? feed.url, feed.title && h("div", { class: "quiet" }, feed.url)),
        h("td", {}, h("span", { class: `badge ${feed.state}` }, STATES[feed.state] ?? feed.state), (feed.takedown_reason || feed.last_error) && h("div", { class: "quiet" }, feed.takedown_reason || `${feed.last_error}, ${feed.fail_count} in a row`)),
        h("td", {}, number(feed.subscribers)), h("td", {}, feed.last_success_at ? ago(feed.last_success_at) : feed.taken_down_at ? "" : "never"),
        h("td", {}, feed.taken_down_at ? button("Restore", () => restore(feed)) : button("Take down", () => takeDown(feed), { class: "danger" })))),
  ];
}

async function parked() {
  const items = await get("/parked");
  const retry = async (body, done) => {
    const { count } = await api("POST", "/parked/retry", body);
    toast(done(count));
    await show();
  };
  return [
    h("p", { class: "quiet" }, "The model failed three times to classify these, so they were scored without it."),
    items.length > 0 && button("Try all again", () => retry(null, (count) => `${number(count)} are tried again`), { class: "primary" }),
    items.length > 0
      ? table(["Item", "Problem", "Model", "When", ""], h("tbody", {}, items.map((item) => h("tr", {},
        h("th", { scope: "row" }, item.title), h("td", {}, item.error), h("td", {}, item.tenant_id === NOBODY ? "Shared" : h("a", { href: `/admin/tenant?id=${item.tenant_id}` }, "A tenant's own")),
        h("td", {}, ago(item.failed_at)), h("td", {}, button("Try again", () => retry({ item_id: item.item_id, tenant_id: item.tenant_id }, () => "It is tried again")))))))
      : h("div", { class: "empty" }, h("h2", {}, "Nothing is parked")),
  ];
}

/** Shows how a job goes, and asks until it has ended. */
function job(state, load, describe) {
  const node = h("p", { role: "status" });
  const update = async (now) => {
    replace(node, now.running ? "Running …" : now.ended_at && [now.result ? describe(now.result) : "It failed. The console's log says why.", " ", ago(now.ended_at), "."]);
    if (!now.running) return;
    await new Promise((resolve) => { setTimeout(resolve, 1000); });
    if (node.isConnected) await update(await load());
  };
  update(state);
  return { node, watch: async () => update(await load()) };
}

async function audit(params) {
  const [whose, action] = [params.get("tenant") ?? "", params.get("action") ?? ""];
  const log = auditTable((last) => get(`/audit${query({ tenant: whose, action, before_tenant: last?.tenant_id, before_seq: last?.seq })}`), 100,
    ["Log", (entry) => entry.tenant_id === NOBODY ? "Operator's" : h("a", { href: `/admin/tenant?id=${entry.tenant_id}` }, entry.tenant_id.slice(0, 8))]);
  const load = () => get("/audit/check");
  const [state] = await Promise.all([load(), log.more()]);
  const check = job(state, load, ({ entries, breaks }) => breaks.length === 0 ? `All ${number(entries)} entries are as they were written. Checked`
    : `Somebody changed the log: ${breaks.map((one) => `${one.tenant_id === NOBODY ? "the operator's" : one.tenant_id} from entry ${one.seq}`).join(", ")}. Checked`);
  return [
    h("div", { class: "row" }, button("Check all entries", async () => { await api("POST", "/audit/check", {}); await check.watch(); }), check.node),
    filter("/admin/audit", box("Tenant id", "tenant", whose), box("Action, such as sign_in", "action", action)),
    whose !== NOBODY && h("p", {}, h("a", { href: `/admin/audit?tenant=${NOBODY}` }, "Only the operator's")),
    log.node,
  ];
}

async function keys() {
  const now = await get("/keys");
  const old = now.wrappings.filter((one) => one.kek !== now.active);
  const progress = job(now.rewrap, async () => (await get("/keys")).rewrap, ({ count }) => `${number(count)} keys re-wrapped`);
  return [
    h("p", {}, "Each tenant has a data key. The database holds it only encrypted with the master key, of which the newest is ", h("code", {}, now.active), "."),
    table(["Master key", "Data keys", "Oldest"], h("tbody", {}, now.wrappings.map((one) => h("tr", {},
      h("th", { scope: "row" }, one.kek, one.kek === now.active && h("span", { class: "badge healthy" }, " in use")), h("td", {}, number(one.keys)), h("td", {}, ago(one.oldest)))))),
    h("section", { class: "card" }, h("h2", {}, "Change the master key"),
      h("p", {}, "Once a year, and at once if it may have leaked:"),
      h("ol", { class: "steps" }, h("li", {}, "Add a new first line to ", h("code", {}, "secrets/kek"), ", and restart web, worker and console."),
        h("li", {}, "Re-wrap all data keys here."), h("li", {}, "When none is under the old one any more, remove its line and restart again.")),
      button("Re-wrap all data keys", async () => { await api("POST", "/keys/rewrap", {}); await progress.watch(); await show(); }, { class: old.length > 0 && "primary" }),
      progress.node,
      old.length > 0 ? h("p", { class: "note" }, `Still needed: ${old.map((one) => one.kek).join(", ")}.`) : h("p", { class: "quiet" }, "All data keys are under the newest.")),
  ];
}

show();
