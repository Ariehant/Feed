// Notifications: on a phone, to a webhook, by email.

import { api, get } from "./api.js";
import { ago, button, confirm, copy, field, form, h, number, replace, secret, qr, toast } from "./dom.js";

const ERRORS = {
  timeout: "The server took too long.",
  unreachable: "The server could not be reached.",
  not_allowed: "The address may not be used.",
  http_429: "The server wants fewer messages for now.",
};
const reason = (code) => ERRORS[code] ?? `The server answered with an error (${code.replace("http_", "")}).`;
const zone = () => Intl.DateTimeFormat().resolvedOptions().timeZone;
const clock = (hour) => `${String(hour).padStart(2, "0")}:00`;

/** Digests arrive in the morning here, unless somebody has decided already. */
async function startSchedule(push) {
  if (push.schedule) return;
  try {
    await api("PUT", "/api/push/schedule", { time_zone: zone(), hour: 8 });
  } catch {
    // The server does not know this time zone. It uses UTC then.
  }
}

/** Sends a test and waits for what comes of it. */
async function test(channel, result) {
  const before = (await get("/api/push"))[channel];
  await api("POST", `/api/push/${channel}/test`, {});
  replace(result, "Sending…");
  for (let i = 0; i < 20; i += 1) {
    await new Promise((resolve) => { setTimeout(resolve, 1000); });
    const now = (await get("/api/push"))[channel];
    if (!now) break;
    if (now.last_success_at !== before?.last_success_at) return replace(result, "Sent. It should be there now.");
    if (now.last_error) return replace(result, `Not sent. ${reason(now.last_error)}`);
  }
  return replace(result, "Still on its way. Look here again in a few minutes.");
}

function tester(channel, props) {
  const result = h("span", { class: "quiet", role: "status" });
  return [button("Send a test", () => test(channel, result), props), result];
}

const state = (channel) => h("p", channel.last_error ? { class: "note" } : {},
  channel.last_error ? `The last message did not arrive. ${reason(channel.last_error)} It is tried again for a day.`
    : channel.last_success_at ? ["On. Last message ", ago(channel.last_success_at), "."]
    : "On. Nothing was sent yet.");

/** Setting up ntfy. `done` is what to offer afterwards. */
export function phone(push, manages, { done, again }) {
  const card = h("section", { class: "card" });
  const show = (...content) => replace(card, h("h2", { tabindex: -1 }, "On your phone"), content);
  const create = async () => {
    await startSchedule(push);
    const topic = await api("POST", "/api/push/ntfy", {});
    show(h("ol", { class: "steps" },
      h("li", {}, "Install the free ntfy app: ",
        h("a", { href: "https://play.google.com/store/apps/details?id=io.heckel.ntfy", target: "_blank", rel: "noopener noreferrer" }, "Android"), " or ",
        h("a", { href: "https://apps.apple.com/us/app/ntfy/id1625396347", target: "_blank", rel: "noopener noreferrer" }, "iPhone"), "."),
      h("li", {}, "Subscribe in it to this topic",
        topic.server !== "https://ntfy.sh" && [", on the server ", h("code", {}, topic.server)], ". The code leads to a page that shows it on your phone.",
        /Android/.test(navigator.userAgent) && h("p", {}, h("a", { class: "button", href: topic.app_link }, "Open in the app"))),
      h("li", {}, "Send a test.")),
    qr(topic, "QR code with the address of the topic"),
    secret("Topic", topic.name),
    h("p", { class: "note" }, "Whoever knows the topic can read along. It is not shown again, but the app keeps it."),
    h("div", { class: "row" }, tester("ntfy", { class: done ? "" : "primary" })),
    done?.() ?? h("a", { class: "button", href: "/app/notifications" }, "Done"));
    card.querySelector("h2").focus();
  };
  if (push.ntfy) {
    show(state(push.ntfy),
      manages && h("div", { class: "row" }, tester("ntfy"),
        button("New topic", async () => {
          if (await confirm("Create a new topic? The old one gets nothing any more, so every phone has to subscribe again.", "Create")) await create();
        }),
        button("Turn off", async () => { await api("DELETE", "/api/push/ntfy"); await again(); }, { class: "danger" })),
      done?.());
  } else {
    show(h("p", {}, "P1 items reach you within seconds, and the rest in a digest. This uses ntfy, a free app that needs no account."),
      h("p", { class: "hint" }, "Titles and summaries pass through the ntfy server."),
      manages && button("Set up", create, { class: "primary" }));
  }
  return card;
}

const upgrade = (what, plans) => h("p", {}, `${what} Included in ${plans}. `, h("a", { href: "/app/billing" }, "See your plan"));

function webhook(push, manages, reload) {
  const card = h("section", { class: "card" }, h("h2", {}, "To a webhook"));
  if (!push.allowed.includes("webhook")) {
    card.append(upgrade("Have every notification sent to a server of yours.", "Pro and Team"));
    return card;
  }
  card.append(push.webhook ? state(push.webhook) : h("p", {}, "Every notification is sent to your server as signed JSON."));
  if (!manages) return card;
  if (push.webhook) {
    card.append(h("div", { class: "row" }, tester("webhook"),
      button("Turn off", async () => { await api("DELETE", "/api/push/webhook"); await reload(); }, { class: "danger" })));
  }
  card.append(form(async (values) => {
    await startSchedule(push);
    const made = await api("PUT", "/api/push/webhook", { url: values.url.trim() });
    replace(card, h("h2", { tabindex: -1 }, "Webhook ready"),
      h("p", { class: "note" }, "Store the key now. It is not shown again."),
      secret("Key", made.secret),
      h("p", { class: "hint" }, "What arrives, and how to check the signature, is in the ", h("a", { href: "/docs#push" }, "documentation"), "."),
      h("div", { class: "row" }, tester("webhook", { class: "primary" }), h("a", { class: "button", href: "/app/notifications" }, "Done")));
    card.querySelector("h2").focus();
  },
  field({ label: push.webhook ? "New address" : "Address", name: "url", type: "url", required: true, placeholder: "https://", spellcheck: "false",
    hint: "A public https address. Stored encrypted and not shown again." }),
  h("button", {}, push.webhook ? "Replace" : "Use this address")));
  return card;
}

function email(push, me, reload) {
  const card = h("section", { class: "card" }, h("h2", {}, "By email"));
  if (!push.allowed.includes("email")) {
    card.append(upgrade("Every member can have notifications sent to their own address.", "Team"));
    return card;
  }
  const { mine, members } = push.email;
  const others = members - (mine ? 1 : 0);
  card.append(
    h("p", {}, mine ? `On, to ${me.email}.` : `Off for ${me.email}.`, others > 0 && ` ${others === 1 ? "One other member gets" : `${number(others)} other members get`} them.`),
    button(mine ? "Turn off" : "Turn on", async () => {
      if (!mine && me.role !== "member") await startSchedule(push);
      await api("PUT", "/api/push/email", { on: !mine });
      await reload();
    }, { class: mine ? "danger" : "primary" }));
  return card;
}

function schedule(push, manages, reload) {
  const { time_zone: set, hour } = push.schedule;
  const zones = [...new Set([set, zone(), "UTC"])];
  const when = new Intl.DateTimeFormat(undefined, { dateStyle: "full", timeStyle: "short" });
  return h("section", { class: "card" }, h("h2", {}, "Digests"),
    h("p", {}, "P2 items come once a day, P3 items on Mondays. Only what is unread, and nothing if there is nothing."),
    h("p", { class: "quiet" }, `Next: ${when.format(new Date(push.schedule.next_daily_at))}`),
    manages && form(async (values) => {
      await api("PUT", "/api/push/schedule", { time_zone: values.zone, hour: Number(values.hour) });
      toast("Saved");
      await reload();
    },
    h("div", { class: "row" },
      "At ", h("select", { name: "hour", "aria-label": "Hour" }, [...Array(24).keys()].map((one) => h("option", { value: one, selected: one === hour }, clock(one)))),
      "in ", h("select", { name: "zone", "aria-label": "Time zone" }, zones.map((one) => h("option", { value: one, selected: one === set }, one.replaceAll("_", " ")))),
      h("button", {}, "Save"))));
}

export async function notifications({ me, reload }) {
  const push = await get("/api/push");
  const manages = me.role !== "member";
  return {
    title: "Notifications",
    node: [
      phone(push, manages, { again: reload }),
      h("div", { class: "columns" }, webhook(push, manages, reload), email(push, me, reload)),
      push.schedule && schedule(push, manages, reload),
      h("p", { class: "quiet" }, "The first P1 item is sent at once. What follows within a minute comes together, and after 15 in a day, what follows within a quarter of an hour."),
    ],
  };
}
