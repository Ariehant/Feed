// Sources and their health.

import { api, get } from "./api.js";
import { ago, button, confirm, field, form, h, number, secret, toast } from "./dom.js";
import { importList, packs } from "./start.js";

const NAMES = { healthy: "Working", pending: "Not fetched yet", degraded: "Last try failed", down: "Down", taken_down: "Taken down", paused: "Paused", suspended: "Waiting for room in your plan" };
const ERRORS = {
  unreachable: "The server could not be reached.",
  not_allowed: "The address leads to somewhere that may not be fetched.",
  bad_redirect: "It redirects too often, or to nowhere.",
  too_many_items: "It brought more today than a source may. The rest follows tomorrow.",
  unusable: "It has something in it that cannot be stored.",
  not_a_feed: "There is something else than a feed at this address.",
  too_large: "The document is too large.",
  bad_encoding: "The document is damaged.",
  timeout: "The server took too long.",
};
const INTERVALS = [[15, "15 minutes"], [30, "30 minutes"], [60, "hour"], [180, "3 hours"], [360, "6 hours"], [720, "12 hours"], [1440, "day"]];

const nameOf = (feed) => feed.title || feed.url;
const reason = (code) => ERRORS[code] ?? (code?.startsWith("http_") ? `The server answered with an error (${code.slice(5)}).` : "It failed.");
const status = (feed) => feed.health === "taken_down" ? "taken_down" : !feed.enabled ? "paused" : feed.suspended ? "suspended" : feed.health;
const badge = (feed) => h("span", { class: `badge ${status(feed)}` }, NAMES[status(feed)] ?? status(feed));

export async function sources({ me, reload }) {
  const manages = me.role !== "member";
  const [feeds, offered] = await Promise.all([get("/api/feeds"), manages && get("/api/packs")]);
  return {
    title: "Sources",
    node: [
      feeds.some((feed) => feed.enabled && feed.suspended) && h("p", { class: "note" },
        "Your oldest sources run, as many as your plan includes. To let another one run, pause or remove one of those. ", h("a", { href: "/app/billing" }, "See your plan")),
      manages && h("div", { class: "columns" }, addFeed(reload), packs(offered, reload), importList(reload), addWebhook()),
      feeds.length > 0
        ? h("ul", { class: "cards" }, feeds.map((feed) => source(feed, manages, reload)))
        : h("div", { class: "empty" }, h("h2", {}, "No sources yet"),
          h("p", {}, "Add a starter pack or the address of a feed above.")),
    ],
  };
}

function addFeed(reload) {
  return h("section", { class: "card" }, h("h2", {}, "Add a feed"),
    form(async (values) => {
      await api("POST", "/api/feeds", { url: values.url.trim(), allowlisted: values.allowlisted === "on" });
      toast("Added. Its newest items arrive within a minute.");
      await reload();
    },
    field({ label: "Address", name: "url", type: "text", inputmode: "url", required: true, spellcheck: "false", placeholder: "https://",
      hint: "RSS, Atom or JSON Feed, CISA's KEV catalog or GitHub advisories." }),
    h("label", { class: "check" }, h("input", { type: "checkbox", name: "allowlisted" }), "Always P1, without asking the model"),
    h("button", { class: "primary" }, "Add feed")));
}

function addWebhook() {
  const card = h("section", { class: "card" }, h("h2", {}, "Receive pushes"),
    h("p", { class: "hint" }, "For tools of yours. They send a signed RSS, Atom or JSON Feed document."),
    form(async (values) => {
      const hook = await api("POST", "/api/webhooks", values);
      const url = new URL(hook.path, location.origin).href;
      card.replaceChildren(h("h2", { tabindex: -1 }, "Webhook ready"),
        h("p", { class: "note" }, "Store the key now. It is not shown again."),
        secret("Address", url), secret("Key", hook.secret),
        h("p", { class: "hint" }, "How to sign is in the ", h("a", { href: "/docs#webhooks" }, "documentation"), "."),
        h("a", { class: "button", href: "/app/sources" }, "Done"));
      card.querySelector("h2").focus();
    },
    field({ label: "Name", name: "name", required: true, maxlength: 100 }),
    h("button", {}, "Create webhook")));
  return card;
}

function source(feed, manages, reload) {
  const change = async (body) => {
    try {
      await api("PATCH", `/api/feeds/${feed.id}`, body);
      toast("Saved");
    } catch (error) {
      toast(error.message);
    }
    await reload();
  };
  const hook = feed.adapter === "webhook";
  const interval = feed.poll_minutes ?? 30;
  const choices = INTERVALS.some(([minutes]) => minutes === interval) ? INTERVALS : [[interval, `${interval} minutes`], ...INTERVALS];
  return h("li", { class: "card source" },
    h("div", { class: "line" }, h("h3", {}, nameOf(feed)), badge(feed)),
    !hook && feed.title && h("p", { class: "meta" }, feed.url),
    status(feed) === "taken_down" && h("p", { class: "note" }, "We had to take this source down. Nothing arrives from it any more, and what it brought is gone."),
    feed.last_error && feed.enabled && !feed.suspended && h("p", { class: "note" }, reason(feed.last_error)),
    manages ? h("div", { class: "row" },
      !hook && h("label", {}, "Every ",
        h("select", { "aria-label": `How often to fetch ${nameOf(feed)}`, onchange: (event) => change({ poll_minutes: Number(event.target.value) }) },
          choices.map(([minutes, name]) => h("option", { value: minutes, selected: minutes === interval }, name)))),
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: feed.allowlisted,
        onchange: (event) => change({ allowlisted: event.target.checked }) }), "Always P1"),
      button(feed.enabled ? "Pause" : "Resume", () => change({ enabled: !feed.enabled })),
      button("Remove", async () => {
        const consequence = hook ? " Its address stops working for good." : "";
        if (!await confirm(`Remove ${nameOf(feed)}? Items you have stay.${consequence}`, "Remove")) return;
        await api("DELETE", `/api/feeds/${feed.id}`);
        await reload();
      }, { class: "danger" }))
      : feed.allowlisted && h("p", { class: "meta" }, "Always P1"));
}

export async function health() {
  const [feeds, model, overview] = await Promise.all([get("/api/feeds"), get("/api/model"), get("/api/overview")]);
  const order = ["down", "degraded", "pending", "healthy", "suspended", "paused", "taken_down"];
  const sorted = feeds.toSorted((a, b) => order.indexOf(status(a)) - order.indexOf(status(b)));
  const count = (wanted) => feeds.filter((feed) => status(feed) === wanted).length;
  const figure = (value, label, kind) => h("div", { class: `figure ${value > 0 ? kind ?? "" : ""}` }, h("strong", {}, value), h("span", {}, label));
  return {
    title: "Health",
    node: [
      h("div", { class: "figures" },
        figure(count("healthy"), "working"), figure(count("degraded"), "failed once or more", "degraded"),
        figure(count("down"), "down", "down"), figure(overview.unread.waiting, "items being classified")),
      h("p", { class: "quiet" }, `The model was asked ${number(model.calls_today)} of ${number(model.daily_quota)} times today.`),
      model.own?.last_error && h("p", { class: "note" }, "Your own model did not answer the last time. ", h("a", { href: "/app/settings" }, "Check its settings")),
      sorted.length > 0 ? h("div", { class: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Source", "State", "Last success", "Problem"].map((name) => h("th", { scope: "col" }, name)))),
        h("tbody", {}, sorted.map((feed) => h("tr", {},
          h("th", { scope: "row" }, nameOf(feed)), h("td", {}, badge(feed)),
          h("td", {}, feed.last_success_at ? ago(feed.last_success_at) : "never"),
          h("td", {}, feed.last_error ? reason(feed.last_error) : "")))))) 
        : h("div", { class: "empty" }, h("h2", {}, "No sources yet"), h("a", { class: "button", href: "/app/sources" }, "Add a source")),
      h("p", { class: "quiet" }, "A source that fails is tried again, less and less often, up to once a day. After six missed fetches it counts as down."),
    ],
  };
}
