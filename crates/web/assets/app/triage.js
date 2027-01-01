// Inbox, Archive, Digest and Search: lists of items, worked through by keyboard.
//
// A change shows at once and is saved behind it. When the last change to an item
// is answered, the item takes on what the server says, whether or not that is
// what was asked for.

import { api, get } from "./api.js";
import { ago, button, copy, h, number, replace, toast, webUrl } from "./dom.js";

const PAGE = 50;
const REFRESH = 30_000;
/** Whether nothing can be changed, so that reading does not even try to. */
let frozen = false;
export const freeze = (on) => { frozen = on; };
/** While there is something to wait for. */
const REFRESH_SOON = 3_000;

const TIERS = {
  exploited: "Exploited",
  vulnerability: "Vulnerability",
  research: "Research",
  tooling: "Tooling",
  news: "News",
  other: "Other",
};
const STATES = {
  waiting: "Being classified",
  unclassified: "Not classified: no model or no quota left. Scored by keywords and age.",
  failed: "The model gave no usable answer. Scored by keywords and age.",
  allowlisted: "From a source you always want to see first",
};

const HELP = [
  ["j  k", "next, previous"],
  ["1 – 4", "set the priority"],
  ["a", "archive, or bring back"],
  ["r", "read, or unread"],
  ["o", "open the original"],
  ["c", "copy the link"],
  ["u", "undo"],
  ["Enter", "read here"],
  ["/", "search"],
  ["?", "this list"],
];

export function keyHelp() {
  return h("dl", { class: "keys" },
    HELP.map(([keys, what]) => [h("dt", {}, keys.split("  ").map((key) => h("kbd", {}, key))), h("dd", {}, what)]));
}

export function chip(priority) {
  return h("span", { class: `chip p${priority ?? 0}` }, priority ? `P${priority}` : "…");
}

const inInbox = (item) => item.status !== "archived" && item.priority !== 4;

/**
 * A list with a reading pane.
 * `load(before)` returns a page, `belongs(item)` whether an item (still) does,
 * `live` whether to look for new items.
 */
class List {
  constructor({ load, belongs, empty, live = false, paged = false, changed }) {
    Object.assign(this, { load, belongs, empty, live, paged, changed });
    this.items = [];          // as shown
    this.known = new Map();   // id → item, also those that were moved away
    this.saved = new Map();   // id → what the server last said
    this.pending = new Map(); // id → { count, last: Promise }
    this.details = new Map();
    this.undoable = [];
    this.selected = null;
    this.oldest = null;
    this.complete = !paged;
    this.list = h("ol", { class: "items", "aria-label": "Items" });
    this.banner = h("div", { class: "fresh" });
    this.foot = h("div", { class: "foot" });
    this.pane = h("aside", { class: "pane", "aria-label": "Selected item" });
    this.node = h("div", { class: "triage" },
      h("div", { class: "column" }, this.banner, this.list, this.foot), this.pane);
    if (paged) {
      this.watcher = new IntersectionObserver((seen) => seen[0].isIntersecting && this.more());
      this.watcher.observe(this.foot);
    }
  }

  async start() {
    if (this.stopped) return;
    this.showPane();
    replace(this.foot, h("p", { class: "quiet" }, "Loading…"));
    this.take(await this.load());
    this.render();
    this.schedule();
  }

  stop() {
    this.stopped = true;
    clearTimeout(this.timer);
    clearTimeout(this.preview);
    this.watcher?.disconnect();
  }

  /** Adds a page at the end. */
  take(page) {
    if (this.paged) this.complete = page.length < PAGE;
    this.oldest = page.at(-1)?.id ?? this.oldest;
    for (const answer of page) {
      if (this.known.has(answer.id)) continue;
      const item = { ...answer, order: this.known.size };
      this.known.set(item.id, item);
      this.saved.set(item.id, answer);
      this.items.push(item);
    }
  }

  async more() {
    if (this.loading || this.complete || !this.oldest) return;
    this.loading = true;
    try {
      this.take(await this.load(this.oldest));
      this.render();
    } catch (error) {
      toast(error.message);
    } finally {
      this.loading = false;
    }
  }

  schedule() {
    if (!this.live || this.stopped) return;
    const soon = this.items.length === 0 || this.items.some((item) => item.priority === null);
    this.timer = setTimeout(() => this.refresh(), soon ? REFRESH_SOON : REFRESH);
  }

  /** Updates what is shown and announces what is new, without moving anything. */
  async refresh() {
    try {
      if (!document.hidden) {
        const page = await this.load();
        const fresh = page.filter((item) => !this.known.has(item.id));
        for (const item of page) {
          if (this.known.has(item.id) && !this.pending.has(item.id)) this.settle(item);
        }
        if (this.items.length === 0 && fresh.length) await this.restart();
        else if (fresh.length) this.announce(fresh.length);
      }
    } catch {
      // Offline, or signed out. The next click will tell.
    }
    this.schedule();
  }

  announce(count) {
    const label = `${count >= PAGE ? `${PAGE}+` : count} new. Show`;
    replace(this.banner, button(label, () => this.restart(), { class: "primary" }));
  }

  async restart() {
    const page = await this.load();
    this.items = [];
    this.known.clear();
    this.selected = null;
    this.take(page);
    replace(this.banner);
    this.render();
    this.showPane();
  }

  // Showing ------------------------------------------------------------------

  render() {
    replace(this.list, this.items.map((item) => this.row(item)));
    this.renderFoot();
  }

  renderFoot() {
    replace(this.foot, this.items.length === 0 && this.complete ? this.empty()
      : this.complete ? h("p", { class: "quiet" }, "That is all.")
      : h("p", { class: "quiet" }, "Loading more…"));
  }

  row(item) {
    const selected = item.id === this.selected;
    const row = h("li", {
      class: `item p${item.priority ?? 0} ${item.status}`,
      tabindex: selected ? 0 : -1,
      "aria-current": selected && "true",
      "data-id": item.id,
      onclick: () => this.open(item),
    },
    h("div", { class: "line" },
      chip(item.priority),
      h("h2", {}, item.title || "Untitled"),
      item.status === "unread" && h("span", { class: "dot", title: "Unread" }, h("span", { class: "sr" }, "Unread"))),
    h("p", { class: "gist" }, item.summary || item.excerpt),
    h("p", { class: "meta" }, facts(item)));
    if (this.items[0] === item && !this.selected) row.tabIndex = 0;
    return row;
  }

  redraw(item) {
    const old = this.rowOf(item.id);
    if (!old) return;
    const focused = old === document.activeElement;
    const fresh = this.row(item);
    old.replaceWith(fresh);
    if (focused) fresh.focus({ preventScroll: true });
  }

  rowOf(id) {
    return this.list.querySelector(`[data-id="${CSS.escape(id)}"]`);
  }

  get current() {
    return this.items.find((item) => item.id === this.selected);
  }

  select(item) {
    const before = this.current;
    this.selected = item?.id ?? null;
    if (before) this.redraw(before);
    if (item) {
      this.redraw(item);
      const row = this.rowOf(item.id);
      // Not if the user is somewhere else on the page.
      const active = document.activeElement;
      if (active === document.body || this.node.contains(active)) row.focus({ preventScroll: true });
      row.scrollIntoView({ block: "nearest" });
      if (this.items.indexOf(item) > this.items.length - 10) this.more();
    }
    this.showPane();
  }

  move(step) {
    if (this.items.length === 0) return;
    const at = this.items.indexOf(this.current);
    const next = at < 0 ? 0 : Math.min(Math.max(at + step, 0), this.items.length - 1);
    this.select(this.items[next]);
  }

  /** Shows an item to be read, which on a small screen covers the list. */
  open(item) {
    if (item.id !== this.selected) this.select(item);
    this.node.classList.add("reading");
    this.markRead(item);
    this.pane.querySelector("h2")?.focus({ preventScroll: true });
  }

  close() {
    this.node.classList.remove("reading");
    this.rowOf(this.selected)?.focus();
  }

  showPane() {
    clearTimeout(this.preview);
    const item = this.current;
    if (!item) {
      this.node.classList.remove("reading");
      replace(this.pane, h("div", { class: "hello" }, h("p", {}, "Press ", h("kbd", {}, "j"), " to start."), keyHelp()));
      return;
    }
    const detail = this.details.get(item.id);
    replace(this.pane, this.reading(item, detail));
    if (detail) return;
    // Not for every item that is only passed by.
    this.preview = setTimeout(async () => {
      try {
        this.details.set(item.id, await get(`/api/items/${item.id}`));
        if (this.selected === item.id) this.drawPane();
      } catch (error) {
        if (this.selected === item.id) toast(error.message);
      }
    }, 100);
  }

  /** Again, but without losing the place in it. */
  drawPane() {
    const item = this.current;
    if (!item) return;
    const { scrollTop } = this.pane;
    const focused = this.pane.contains(document.activeElement) && document.activeElement.getAttribute("aria-keyshortcuts");
    replace(this.pane, this.reading(item, this.details.get(item.id)));
    this.pane.scrollTop = scrollTop;
    if (focused) this.pane.querySelector(`[aria-keyshortcuts="${focused}"]`)?.focus({ preventScroll: true });
  }

  reading(item, detail) {
    const url = webUrl(item.url);
    const act = (label, key, action, props) =>
      h("button", { type: "button", title: `Key: ${key}`, "aria-keyshortcuts": key, onclick: action, ...props }, label);
    return [
      h("div", { class: "actions" },
        h("button", { type: "button", class: "back", onclick: () => this.close() }, "Back to the list"),
        h("div", { class: "segments", role: "group", "aria-label": "Priority" },
          [1, 2, 3, 4].map((priority) => act(`P${priority}`, priority, () => this.prioritise(item, priority), {
            class: `p${priority}`, "aria-pressed": String(item.priority === priority),
          }))),
        act(inInbox(item) ? "Archive" : "To inbox", "a", () => this.archive(item)),
        act(item.status === "unread" ? "Mark read" : "Mark unread", "r", () => this.toggleRead(item)),
        url && act("Copy link", "c", () => copy(url, "Link"), { class: "copy" })),
      h("h2", { tabindex: -1 }, url
        ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", onclick: () => this.markRead(item) }, item.title || "Untitled")
        : item.title || "Untitled"),
      h("p", { class: "meta" }, facts(item), item.score !== null && h("span", {}, `score ${item.score}`)),
      item.suggested_priority && h("p", { class: "note" },
        `You moved this. The policy says P${item.suggested_priority}: press ${item.suggested_priority} to go back to that.`),
      STATES[item.state] && h("p", { class: "note" }, STATES[item.state]),
      item.summary && h("div", { class: "summary" }, h("h3", {}, "Summary by the model"), h("p", {}, item.summary)),
      detail?.entities?.length > 0 && h("ul", { class: "entities", "aria-label": "Mentioned" },
        detail.entities.map(({ kind, value }) => h("li", {},
          h("a", { href: `/app/search?q=${encodeURIComponent(value)}`, title: `Search for this ${kind}` }, value)))),
      h("div", { class: "body" }, (detail?.body ?? item.excerpt).split(/\n{2,}/).map((part) => h("p", {}, part))),
      detail?.copies.length > 0 && h("div", { class: "copies" }, h("h3", {}, "Also in"),
        h("ul", {}, detail.copies.map((other) => h("li", {},
          webUrl(other.url)
            ? h("a", { href: webUrl(other.url), target: "_blank", rel: "noopener noreferrer" }, other.feed ?? other.title)
            : other.feed ?? other.title)))),
    ];
  }

  // Changing -----------------------------------------------------------------

  /** Shows a change, saves it, and lets the server have the last word. */
  change(item, patch, undoing = false) {
    if (!undoing) {
      const back = { status: item.status };
      if ("priority" in patch) back.priority = item.suggested_priority ? item.priority : null;
      this.undoable.push({ item, back });
    }
    // The list may have been loaded again since, without it.
    if (!this.known.has(item.id)) this.known.set(item.id, item);
    apply(item, patch);
    this.place(item);
    const queue = this.pending.get(item.id) ?? { count: 0, last: Promise.resolve() };
    queue.count += 1;
    queue.last = queue.last.then(async () => {
      try {
        this.saved.set(item.id, await api("PATCH", `/api/items/${item.id}`, patch));
      } catch (error) {
        toast(`Not saved. ${error.message}`);
      }
      queue.count -= 1;
      if (queue.count > 0) return;
      this.pending.delete(item.id);
      this.settle(this.saved.get(item.id));
      this.changed?.();
    });
    this.pending.set(item.id, queue);
  }

  /** Takes over what the server says about an item. */
  settle(answer) {
    const item = this.known.get(answer.id);
    this.saved.set(answer.id, answer);
    const before = JSON.stringify(item);
    Object.assign(item, answer);
    if (JSON.stringify(item) !== before) this.place(item);
  }

  /** Puts an item where it belongs now: in its old place, or nowhere. */
  place(item) {
    const at = this.items.indexOf(item);
    const belongs = this.belongs(item);
    if (at >= 0 && belongs) {
      this.redraw(item);
      if (item.id === this.selected) this.drawPane();
    } else if (at >= 0) {
      const wasSelected = item.id === this.selected;
      this.items.splice(at, 1);
      this.rowOf(item.id).remove();
      if (wasSelected) {
        this.selected = null;
        this.select(this.items[Math.min(at, this.items.length - 1)]);
      }
      if (this.items.length < 10) this.more();
      this.renderFoot();
    } else if (belongs) {
      const next = this.items.findIndex((other) => other.order > item.order);
      const position = next < 0 ? this.items.length : next;
      this.items.splice(position, 0, item);
      this.list.insertBefore(this.row(item), this.list.children[position] ?? null);
      this.renderFoot();
    }
  }

  moved(item, what) {
    if (!this.belongs(item)) toast(what, h("button", { type: "button", onclick: () => this.undo() }, "Undo"));
  }

  prioritise(item, priority) {
    if (item.priority === priority) return;
    this.change(item, { priority: priority === item.suggested_priority ? null : priority });
    this.moved(item, `Moved to P${priority}`);
  }

  archive(item) {
    if (inInbox(item)) {
      this.change(item, { status: "archived" });
      this.moved(item, "Archived");
    } else if (item.status === "archived" && item.priority !== 4) {
      this.change(item, { status: "read" });
      this.moved(item, "Back in the inbox");
    } else {
      toast("P4 items stay in the archive. Press 1, 2 or 3 to bring it back.");
    }
  }

  toggleRead(item) {
    const patch = { status: item.status === "unread" ? "read" : "unread" };
    this.change(item, patch);
    this.moved(item, `Marked ${patch.status}`);
  }

  markRead(item) {
    if (item.status === "unread" && !frozen) this.change(item, { status: "read" });
  }

  undo() {
    const last = this.undoable.pop();
    if (!last) return toast("Nothing to undo");
    const item = this.known.get(last.item.id) ?? last.item;
    this.change(item, last.back, true);
    if (this.items.includes(item)) this.select(item);
    toast("Undone");
  }

  /** Whether the key meant something here. */
  key(key) {
    const item = this.current;
    if (key === "j") this.move(1);
    else if (key === "k") this.move(-1);
    else if (key === "u") this.undo();
    else if (key === "Escape") this.close();
    else if (!item) return false;
    else if (/^[1-4]$/.test(key)) this.prioritise(item, Number(key));
    else if (key === "a") this.archive(item);
    else if (key === "r") this.toggleRead(item);
    else if (key === "Enter") this.open(item);
    else if (key === "o" || key === "c") {
      const url = webUrl(item.url);
      if (!url) toast("This item has no link");
      else if (key === "c") copy(url, "Link");
      else {
        window.open(url, "_blank", "noopener,noreferrer");
        this.markRead(item);
      }
    } else return false;
    return true;
  }
}

/** What the server will do, too. */
function apply(item, patch) {
  if (patch.status) item.status = patch.status;
  if ("priority" in patch) {
    const policy = item.suggested_priority ?? item.priority;
    item.priority = patch.priority ?? policy;
    item.suggested_priority = policy !== null && item.priority !== policy ? policy : null;
  }
}

function facts(item) {
  return [
    item.feed && h("span", {}, item.feed),
    TIERS[item.tier] && h("span", {}, TIERS[item.tier]),
    ago(item.published_at ?? item.delivered_at),
  ];
}

// Pages ----------------------------------------------------------------------

const query = (params) => {
  const search = new URLSearchParams(Object.entries(params).filter(([, value]) => value));
  return search.size ? `?${search}` : "";
};

function tabs(label, entries) {
  return h("nav", { class: "tabs", "aria-label": label },
    entries.map(({ href, name, count, current }) =>
      h("a", { href, "aria-current": current && "page" }, name,
        count > 0 && h("span", { class: "count" }, count >= 1000 ? "999+" : count))));
}

export async function inbox({ params, overview, refreshOverview }) {
  const priority = Number(params.get("p")) || null;
  const unread = params.has("unread");
  const list = new List({
    load: (before) => get(`/api/items${query({ view: "inbox", priority, unread, before })}`),
    belongs: (item) => inInbox(item) && (!priority || item.priority === priority) && (!unread || item.status === "unread"),
    paged: true,
    live: true,
    changed: refreshOverview,
    empty: () => h("div", { class: "empty" },
      h("h2", {}, "Nothing to look at"),
      h("p", {}, unread || priority ? "No items match this view." : "New items show up here by themselves. A new source is fetched within a minute."),
      h("p", {}, h("a", { class: "button", href: "/app/sources" }, "Add a source"))),
  });
  const bar = h("div", { class: "bar" });
  const draw = ({ unread: counts }) => replace(bar,
    tabs("Priority", [
      { name: "All", count: counts.p1 + counts.p2 + counts.p3 + counts.waiting },
      { name: "P1", p: 1, count: counts.p1 },
      { name: "P2", p: 2, count: counts.p2 },
      { name: "P3", p: 3, count: counts.p3 },
    ].map(({ p, ...tab }) => ({ ...tab, current: (p ?? null) === priority, href: `/app${query({ p, unread: unread && "1" })}` }))),
    h("a", { class: "toggle", href: `/app${query({ p: priority, unread: !unread && "1" })}`, "aria-current": unread && "true" }, "Unread only"));
  draw(overview);
  return { title: "Inbox", node: [bar, list.node], list, overview: draw, wide: true };
}

/** What a notification leads to. */
export async function oneItem({ params, refreshOverview }) {
  const id = params.get("id") ?? "";
  const found = await get(`/api/items/${encodeURIComponent(id)}`);
  const list = new List({ load: async () => [found], belongs: () => true, changed: refreshOverview });
  list.details.set(id, found);
  const start = list.start.bind(list);
  list.start = async () => { await start(); list.open(list.items[0]); };
  return { title: found.title || "Item", node: list.node, list, wide: true };
}

export async function archive() {
  const list = new List({
    load: (before) => get(`/api/items${query({ view: "archive", before })}`),
    belongs: (item) => !inInbox(item),
    paged: true,
    empty: () => h("div", { class: "empty" }, h("h2", {}, "The archive is empty"),
      h("p", {}, "Items you archive and everything rated P4 ends up here.")),
  });
  return { title: "Archive", node: list.node, list, wide: true };
}

export async function digest({ params, refreshOverview }) {
  const weekly = params.has("week");
  const found = await get("/api/digest");
  const section = weekly ? found.weekly : found.daily;
  const priority = weekly ? 3 : 2;
  const list = new List({
    load: async () => section.items,
    belongs: (item) => inInbox(item) && item.priority === priority,
    changed: refreshOverview,
    empty: () => h("div", { class: "empty" }, h("h2", {}, "Nothing in this digest"),
      h("p", {}, weekly ? "No P3 items in the last 7 days." : "No P2 items in the last 24 hours.")),
  });
  const bar = h("div", { class: "bar" },
    tabs("Digest", [
      { name: "P2, last 24 hours", href: "/app/digest", count: found.daily.total, current: !weekly },
      { name: "P3, last 7 days", href: "/app/digest?week", count: found.weekly.total, current: weekly },
    ]),
    section.total > section.items.length && h("p", { class: "quiet" },
      `The ${section.items.length} with the highest score. `, h("a", { href: `/app?p=${priority}` }, "See all")));
  return { title: "Digest", node: [bar, list.node], list, wide: true };
}

export async function search({ params, go, refreshOverview }) {
  const q = params.get("q")?.trim() ?? "";
  const input = h("input", { type: "search", name: "q", value: q, "aria-label": "Search", maxlength: 200,
    placeholder: "CVE, product, words…", autocomplete: "off" });
  const box = h("form", { class: "bar search", role: "search" }, input, h("button", { class: "primary" }, "Search"));
  box.addEventListener("submit", (event) => {
    event.preventDefault();
    go(`/app/search${query({ q: input.value.trim() })}`);
  });
  const hint = h("div", { class: "empty" }, h("h2", {}, "Search everything you received"),
    h("p", {}, "An item must contain all words. Numbers must match exactly, so CVE-2026-1234 finds only that."));
  if (!q) return { title: "Search", node: [box, hint], focus: input, wide: true };
  const found = await get(`/api/search${query({ q })}`);
  const list = new List({
    load: async () => found,
    belongs: () => true,
    changed: refreshOverview,
    empty: () => h("div", { class: "empty" }, h("h2", {}, "Nothing found"), h("p", {}, `No item contains all of “${q}”.`)),
  });
  const count = h("p", { class: "quiet pad" }, found.length === 50 ? "The 50 best matches" : `${number(found.length)} found`);
  return { title: `Search: ${q}`, node: [box, found.length > 0 && count, list.node], list, focus: found.length ? null : input, wide: true };
}
