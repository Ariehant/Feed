// The frame around the pages: navigation, notices and the keyboard.

import { acceptInvitation, forgotPassword, login, resetPassword, secondFactor, signup, verifyEmail } from "./account.js";
import { ApiError, api, get } from "./api.js";
import { auditLog } from "./audit.js";
import { button, h, number, replace, toast } from "./dom.js";
import { notifications } from "./notify.js";
import { health, sources } from "./sources.js";
import { welcome } from "./start.js";
import { archive, digest, freeze, inbox, keyHelp, oneItem, search } from "./triage.js";
import { billing, policies, sessions, settings, team } from "./workspace.js";

/** Pages for people who are not signed in. */
const PUBLIC = {
  "/login": login,
  "/login/totp": secondFactor,
  "/signup": signup,
  "/verify-email": verifyEmail,
  "/forgot-password": forgotPassword,
  "/reset-password": resetPassword,
  "/accept-invitation": acceptInvitation,
};
/** With the name in the menu, if it is there. */
const PRIVATE = {
  "/app": ["Inbox", inbox],
  "/app/digest": ["Digest", digest],
  "/app/search": ["Search", search],
  "/app/archive": ["Archive", archive],
  "/app/sources": ["Sources", sources],
  "/app/health": ["Health", health],
  "/app/policies": ["Policies", policies],
  "/app/notifications": ["Notifications", notifications],
  "/app/settings": ["Settings", settings],
  "/app/billing": ["Billing", billing],
  "/app/team": ["Team", team],
  "/app/audit": ["Audit log", auditLog],
  "/app/sessions": ["Sessions", sessions],
  "/app/item": [null, oneItem],
  "/app/welcome": [null, welcome],
};
/** What is left for somebody whose workspace has no seat for them. */
const PERSONAL = ["/app/settings", "/app/billing", "/app/sessions"];
/** Not in the menu of those who cannot use it. */
const OWNERS = ["/app/audit"];
/** Where items are. */
const SAMPLED = ["/app", "/app/digest", "/app/search", "/app/archive", "/app/item"];
const OVERVIEW_EVERY = 30_000;

const root = document.getElementById("app");
let me = null;
let overview = null;
let frame = null;
let page = null;
let visit = 0;

// Moving around ----------------------------------------------------------------

function go(path) {
  history.pushState(null, "", path);
  return show();
}

async function show() {
  const mine = ++visit;
  const { pathname, search: query } = location;
  const context = {
    params: new URLSearchParams(query), me, overview, go, enter, leave, refreshOverview,
    reload: show,
    reloadMe: async () => { me = null; await show(); },
  };
  page?.list?.stop();
  page = null;
  try {
    if (PUBLIC[pathname]) {
      const next = await PUBLIC[pathname](context);
      if (mine !== visit) return;
      frame = null;
      replace(root, next.node);
      title(next.title);
      root.querySelector("input")?.focus();
      return;
    }
    if (!PRIVATE[pathname]) return go("/app");
    me ??= await get("/api/auth/me");
    context.me = me;
    if (me.totp_enrolment_required && pathname !== "/app/settings") return go("/app/settings");
    if (!me.totp_enrolment_required && me.seated) overview ??= await get("/api/overview");
    context.overview = overview;
    if (mine !== visit) return;
    if (pathname === "/app" && overview?.onboarding && me.role !== "member") return go("/app/welcome");
    frame ??= buildFrame();
    frame.update(pathname);
    if (!me.seated && !PERSONAL.includes(pathname)) throw new ApiError("unseated");
    const next = await PRIVATE[pathname][1](context);
    if (mine !== visit) return;
    page = next;
    title(next.title);
    replace(frame.main, !next.wide && h("h1", {}, next.title), next.wide && h("h1", { class: "sr" }, next.title), next.node);
    frame.main.className = next.wide ? "wide" : "narrow";
    frame.main.scrollTop = 0;
    if (next.focus) next.focus.focus();
    else if (!document.activeElement || document.activeElement === document.body) frame.main.focus({ preventScroll: true });
    await next.list?.start();
  } catch (error) {
    if (mine !== visit || error.code === "not_signed_in") return;
    const unseated = error.code === "unseated";
    const retry = h("div", { class: "empty" }, h("h2", {}, unseated ? "There is no seat for you" : "This did not load"), h("p", {}, error.message),
      !unseated && button("Try again", show, { class: "primary" }));
    replace(frame?.main ?? root, retry);
    if (!error.code) console.error(error);
  }
}

function title(name) {
  document.title = `${name} · Feed`;
}

/** After signing in. */
async function enter() {
  me = overview = null;
  await go("/app");
}

function leave() {
  me = overview = null;
  return go("/login");
}

window.addEventListener("signed-out", () => {
  if (!PUBLIC[location.pathname]) leave();
});
window.addEventListener("popstate", show);

// Links within the app change the page without loading it again.
document.addEventListener("click", (event) => {
  const link = event.target.closest?.("a[href]");
  if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  if (link.target || link.dataset.external !== undefined || link.origin !== location.origin) return;
  if (!PUBLIC[link.pathname] && !PRIVATE[link.pathname]) return;
  event.preventDefault();
  frame?.close();
  go(link.pathname + link.search);
});

// The frame ----------------------------------------------------------------------

function buildFrame() {
  const main = h("main", { tabindex: -1 });
  const notices = h("div", { class: "notices", role: "status" });
  const links = Object.entries(PRIVATE).filter(([path, [name]]) => name && (me.role !== "member" || !OWNERS.includes(path))).map(([path, [name]]) => h("a", { href: path }, name));
  const count = h("span", { class: "count" });
  links[0].append(count);
  const toggle = h("button", { type: "button", class: "menu", "aria-expanded": "false", "aria-controls": "nav" }, "Menu");
  const side = h("header", { class: "side" },
    h("a", { class: "brand", href: "/app" }, "Feed"), toggle,
    h("div", { id: "nav" },
      h("nav", { "aria-label": "Main" }, links.slice(0, 4), h("hr"), links.slice(4, 8), h("hr"), links.slice(8)),
      h("div", { class: "who" }, h("span", { title: me.email }, me.email),
        button("Keys", showKeys), button("Sign out", async () => { await api("POST", "/api/auth/logout", {}); leave(); }))));
  const open = (on) => { side.classList.toggle("open", on); toggle.setAttribute("aria-expanded", String(on)); };
  toggle.addEventListener("click", () => open(!side.classList.contains("open")));
  replace(root, side, h("div", { class: "content" }, notices, main));
  return {
    main,
    close: () => open(false),
    update(path) {
      for (const link of links) {
        if (link.pathname === path) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
      }
      this.notify();
    },
    notify() {
      if (!overview) return;
      const { unread, down, status } = overview;
      const removeSamples = async () => { await api("DELETE", "/api/samples"); overview = null; await show(); };
      freeze(status === "read_only" || status === "paused");
      const total = unread.p1 + unread.p2 + unread.p3 + unread.waiting;
      replace(count, total >= 1000 ? "999+" : total || "");
      const bill = h("a", { href: "/app/billing" }, "See billing");
      const overdue = {
        grace: "The last payment failed. ",
        read_only: "A payment is overdue. You can read, but not change anything. ",
        paused: "A payment is overdue. No new items arrive, and nothing can be changed. ",
      }[status];
      const waiting = overview.sources_suspended;
      const left = overview.items_left_out_today;
      replace(notices,
        overdue && h("p", {}, overdue, bill),
        !overdue && waiting > 0 && h("p", {}, `${waiting === 1 ? "One source waits" : `${waiting} sources wait`}, because your plan includes fewer. `,
          h("a", { href: "/app/sources" }, "Choose which ones run")),
        !overdue && left > 0 && h("p", {}, `${left === 1 ? "One item was" : `${number(left)} items were`} left out today, because your plan's limit was reached. `, bill),
        down.length > 0 && h("p", {}, down.length === 1 ? `${down[0].name} has been down for a while. ` : `${down.length} sources have been down for a while. `,
          h("a", { href: "/app/health" }, "See why")),
        overview.samples && SAMPLED.includes(location.pathname) && h("p", { class: "aside" }, "These are samples. They go away once your sources deliver. ", me.role !== "member" && button("Remove them", removeSamples)),
        overview.too_many_p1 && h("p", {}, `${overview.p1_last_day} items were P1 in the last day, which is too many to be urgent. `,
          h("a", { href: "/app/policies" }, "Narrow the policy")));
    },
  };
}

let refreshing;
function refreshOverview() {
  clearTimeout(refreshing);
  refreshing = setTimeout(async () => {
    if (!me?.seated || me.totp_enrolment_required || document.hidden) return;
    try {
      overview = await get("/api/overview");
      frame?.notify();
      page?.overview?.(overview);
    } catch {
      // The next one may work.
    }
  }, 300);
}
setInterval(refreshOverview, OVERVIEW_EVERY);
document.addEventListener("visibilitychange", refreshOverview);

// The keyboard ---------------------------------------------------------------------

function showKeys() {
  const dialog = h("dialog", { class: "dialog", "aria-label": "Keys" }, h("h2", {}, "Keys"), keyHelp(),
    h("form", { method: "dialog" }, h("button", { class: "primary" }, "Close")));
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
}

document.addEventListener("keydown", (event) => {
  if (event.ctrlKey || event.metaKey || event.altKey || event.isComposing || !frame) return;
  if (document.querySelector("dialog[open]")) return;
  const { target, key } = event;
  if (target.closest("input, textarea, select")) {
    if (key === "Escape") target.blur();
    return;
  }
  // These already mean something on a button or link.
  if (key === "Enter" && target.closest("a, button")) return;
  if (event.repeat && !"jk".includes(key)) return;
  if (key === "?") showKeys();
  else if (key === "/") go("/app/search");
  else if (!page?.list?.key(key)) return;
  event.preventDefault();
});

window.addEventListener("unhandledrejection", (event) => {
  if (event.reason?.code) toast(event.reason.message);
});

show();
