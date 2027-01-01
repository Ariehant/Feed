// The introduction for a new workspace, starter packs and imported lists.

import { ApiError, api, get } from "./api.js";
import { button, field, form, h, number, replace, toast } from "./dom.js";
import { phone } from "./notify.js";

const MOST_BYTES = 1024 * 1024;
const count = (many, one) => `${number(many)} ${one}${many === 1 ? "" : "s"}`;

/** What came of adding several sources, in words. */
function outcome({ added, known, left_out: left, refused = 0 }) {
  const parts = [added > 0 ? `${count(added, "source")} added.` : "Nothing was added."];
  if (known > 0) parts.push(`You had ${number(known)} already.`);
  if (left > 0) parts.push(`${number(left)} did not fit into your plan.`);
  if (refused > 0) parts.push(`${count(refused, "address").replace("addresss", "addresses")} cannot be used.`);
  return parts.join(" ");
}

const room = (left) => left === 0 ? "Your plan has no room for another source." : `Your plan has room for ${count(left, "more source")}.`;
const titles = (pack) => h("p", { class: "quiet" }, pack.feeds.map((feed) => feed.title).join(", "));

/** Packs to add one by one. */
export function packs({ packs: all, room: left }, reload) {
  return h("section", { class: "card" }, h("h2", {}, "Starter packs"),
    h("p", { class: "hint" }, room(left), left > 0 && " The first of each pack come first."),
    h("ul", { class: "packs" }, all.map((pack) => h("li", {},
      h("details", {}, h("summary", {}, pack.name), h("p", { class: "hint" }, pack.about), titles(pack)),
      button("Add", async () => {
        toast(outcome(await api("POST", "/api/packs", { packs: [pack.id] })));
        await reload();
      }, { "aria-label": `Add ${pack.name}`, disabled: left === 0 })))));
}

export function importList(done) {
  return h("section", { class: "card" }, h("h2", {}, "Import a list"),
    form(async ({ file }) => {
      if (file.size > MOST_BYTES) throw new ApiError("opml_too_large");
      toast(outcome(await api("POST", "/api/opml", file)));
      await done();
    },
    field({ label: "OPML file", name: "file", type: "file", required: true, accept: ".opml,.xml,text/x-opml,application/xml",
      hint: "Other feed readers can export one." }),
    h("button", {}, "Import")));
}

const STEPS = ["Sources", "Push", "Done"];

export async function welcome({ params, go, enter, overview }) {
  const step = Math.min(Math.max(Number(params.get("step")) || 1, 1), 3);
  const next = () => go(`/app/welcome?step=${step + 1}`);
  const finish = async () => {
    await api("POST", "/api/onboarding", {});
    await enter();
  };
  const progress = h("ol", { class: "progress", "aria-label": "Steps" }, STEPS.map((name, index) =>
    h("li", { "aria-current": index + 1 === step && "step", class: index + 1 < step && "past" }, name)));
  const pages = [chooseSources, setUpPush, done];
  const names = ["What do you follow?", "Hear of what is urgent", "You are set"];
  return {
    title: names[step - 1],
    node: [progress, await pages[step - 1]({ next, finish, overview })],
  };
}

async function chooseSources({ next, finish }) {
  const { packs: all, room: left } = await get("/api/packs");
  const picked = form(async (values, node) => {
    const chosen = new FormData(node).getAll("pack");
    if (chosen.length > 0) toast(outcome(await api("POST", "/api/packs", { packs: chosen })));
    await next();
  },
  h("fieldset", { class: "choices" }, h("legend", { class: "sr" }, "Starter packs"), all.map((pack) => h("label", { class: "card" },
    h("span", { class: "check" }, h("input", { type: "checkbox", name: "pack", value: pack.id }), h("strong", {}, pack.name)),
    h("span", { class: "hint" }, pack.about), titles(pack)))),
  h("p", { class: "quiet" }, room(left), left > 0 && left < 20 && " They are filled with the first of each pack you choose. You can change that at any time."),
  h("div", { class: "row" }, h("button", { class: "primary" }, "Continue"), button("Skip the introduction", finish)));
  return [picked, h("details", { class: "other" }, h("summary", {}, "I have a list from another feed reader"), importList(next))];
}

async function setUpPush({ next }) {
  const push = await get("/api/push");
  const later = !push.ntfy && button("Not now", next);
  return [
    phone(push, true, { again: next, done: () => {
      if (later) later.remove();
      return h("button", { type: "button", class: "primary", onclick: next }, "Continue");
    } }),
    later,
  ];
}

async function done({ finish }) {
  const [feeds, push] = await Promise.all([get("/api/feeds"), get("/api/push")]);
  return h("section", { class: "card" },
    h("ul", { class: "summary-list" },
      h("li", {}, feeds.length > 0 ? `${count(feeds.length, "source")}. The first items arrive within a minute.` : ["No sources yet. ", h("a", { href: "/app/welcome" }, "Choose some")]),
      h("li", {}, push.ntfy ? "P1 items are pushed at once, P2 come daily and P3 weekly." : ["No push. You can set it up later under ", h("strong", {}, "Notifications"), "."]),
      h("li", {}, "Until something real arrives, a few samples show how it works.")),
    button("Open the inbox", finish, { class: "primary" }));
}
