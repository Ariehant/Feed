// Policies, settings, billing, team and sessions.

import { api, get } from "./api.js";
import { ago, button, confirm, copy, field, form, h, number, qr, replace, secret, toast } from "./dom.js";
import { price } from "./prices.js";

export async function policies({ me, reload }) {
  const policy = await get("/api/policy");
  const manages = me.role !== "member";
  const rows = [
    ["Exploited", 80, "a flaw in use by attackers, or with a public exploit"], ["Vulnerability", 55, "a new flaw, an advisory or a patch"],
    ["Research", 40, "original technical analysis"], ["Tooling", 30, "tools, libraries, data sets"],
    ["Not classified", 30, "too little to tell, or no answer from the model"], ["News", 15, "incidents, companies, law, people"], ["Other", 0, "marketing, events, anything else"],
  ];
  return {
    title: "Policies",
    node: [
      policy.too_many_p1 && h("p", { class: "note" },
        `${policy.p1_last_day} items were P1 in the last day. Above 15, urgent stops meaning anything: use fewer keywords, or fewer sources that are always P1.`),
      h("section", { class: "card" }, h("h2", {}, "Keywords"),
        form(async (values) => {
          await api("PUT", "/api/policy", { keywords: values.keywords.split("\n").map((word) => word.trim()).filter(Boolean) });
          toast("Saved. It applies to items that arrive from now on.");
          await reload();
        },
        field({ tag: "textarea", label: "One per line", name: "keywords", rows: 10, spellcheck: "false", readonly: !manages,
          hint: "Each adds 15 points, up to 45, if it occurs as a whole word." }, policy.keywords.join("\n")),
        manages && h("button", { class: "primary" }, "Save"))),
      h("section", { class: "card" }, h("h2", {}, "How an item gets its priority"),
        h("p", {}, "The model says what kind of item it is. That gives points, keywords add to them, and each day of age takes one away, up to 20."),
        h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Kind", "Points", "Meaning"].map((name) => h("th", { scope: "col" }, name)))),
          h("tbody", {}, rows.map(([name, points, meaning]) => h("tr", {}, h("th", { scope: "row" }, name), h("td", {}, points), h("td", {}, meaning)))))),
        h("p", {}, "75 points and more is P1, 50 is P2, 25 is P3, less is P4. Items of a ", h("a", { href: "/app/sources" }, "source marked “Always P1”"), " skip all of this.")),
    ],
  };
}

export async function settings({ me, reload, reloadMe }) {
  const manages = me.role !== "member";
  const model = me.totp_enrolment_required || !me.seated ? null : await get("/api/model");
  return {
    title: "Settings",
    node: [
      me.totp_enrolment_required && h("p", { class: "note" }, "Your role needs a second factor. Set it up to continue."),
      h("section", { class: "card" }, h("h2", {}, "Account"),
        h("p", {}, "Signed in as ", h("strong", {}, me.email)),
        button("Mail me a link to change my password", async () => {
          await api("POST", "/api/auth/password/forgot", { email: me.email });
          toast("Sent. The link works for 30 minutes.");
        })),
      secondFactor(me, reloadMe),
      model && ownModel(model, manages, reload),
      manages && !me.totp_enrolment_required && h("section", { class: "card" }, h("h2", {}, "Your data"),
        h("p", {}, "One JSON file with everything in this workspace: people, sources, policies, items and the audit log. Texts of items are left out, and keys, which nobody can read."),
        h("a", { class: "button", href: "/api/export", download: "", "data-external": "" }, "Download")),
    ],
  };
}

function secondFactor(me, reloadMe) {
  const card = h("section", { class: "card" });
  const code = (label) => field({ label, name: "code", autocomplete: "one-time-code", autocapitalize: "none", spellcheck: "false", required: true });
  const show = (...content) => replace(card, h("h2", {}, "Second factor"), content);
  if (me.totp_enabled) {
    show(h("p", {}, "On. Signing in takes your password and a code from your app."),
      form(async (values) => {
        await api("POST", "/api/auth/totp/disable", { code: values.code.trim() });
        toast("Second factor is off");
        await reloadMe();
      }, code("Code, to turn it off"), h("button", { class: "danger" }, "Turn off")));
    return card;
  }
  // Asked for again, so that nobody else can do this with a browser left open.
  show(h("p", {}, "Off. With it, a stolen password alone is worth nothing."),
    form(async (values) => {
      const setup = await api("POST", "/api/auth/totp/setup", { password: values.password ?? "" });
      show(h("p", {}, "Scan this with an authenticator app, then enter the code it shows."),
        qr(setup, "QR code with the key below"),
        secret("Key", setup.secret),
        form(async (values) => {
          const { recovery_codes: codes } = await api("POST", "/api/auth/totp/enable", { code: values.code.trim() });
          show(h("p", { class: "note" }, "On. Keep these recovery codes somewhere safe: each replaces your app once. They are not shown again."),
            h("ul", { class: "codes" }, codes.map((one) => h("li", {}, h("code", {}, one)))),
            h("div", { class: "row" }, button("Copy all", () => copy(codes.join("\n"), "Codes")),
              button("I stored them", reloadMe, { class: "primary" })));
        }, code("Code"), h("button", { class: "primary" }, "Turn on")));
      card.querySelector("input").focus();
    },
    me.has_password && field({ label: "Your password", name: "password", type: "password", autocomplete: "current-password", required: true }),
    h("button", { class: "primary" }, "Set up")));
  return card;
}

function ownModel(model, manages, reload) {
  const card = h("section", { class: "card" }, h("h2", {}, "Your own model"));
  if (!model.own_allowed) {
    card.append(h("p", {}, "Have items classified by a model you choose. Included in Pro and Team. ", h("a", { href: "/app/billing" }, "See your plan")));
    return card;
  }
  if (model.own) {
    card.append(h("p", {}, "Items are classified by ", h("strong", {}, model.own.model), " at ", h("code", {}, model.own.endpoint), "."));
    if (model.own.last_error) card.append(h("p", { class: "note" }, `It did not answer the last time (${model.own.last_error}).`));
  } else {
    card.append(h("p", {}, "Items are classified by the shared model."));
  }
  if (!manages) return card;
  card.append(form(async (values) => {
    await api("PUT", "/api/model", values);
    toast("Saved. It applies to items that arrive from now on.");
    await reload();
  },
  field({ label: "Endpoint", name: "endpoint", type: "url", required: true, value: model.own?.endpoint, placeholder: "https://",
    hint: "OpenAI-compatible, at a public https address." }),
  field({ label: "Model", name: "model", required: true, value: model.own?.model, spellcheck: "false" }),
  field({ label: "API key", name: "api_key", type: "password", required: true, autocomplete: "off", hint: "Stored encrypted. It is never shown again, not even to you." }),
  h("div", { class: "row" }, h("button", { class: "primary" }, model.own ? "Replace" : "Use this model"),
    model.own && button("Back to the shared model", async () => {
      await api("DELETE", "/api/model");
      await reload();
    }))));
  return card;
}

const planName = (plan) => plan[0].toUpperCase() + plan.slice(1);
const day = (time) => new Date(time).toLocaleDateString(undefined, { dateStyle: "long" });
/** Leaves for a page of Stripe's. */
const visitStripe = async (path, body = {}) => location.assign((await api("POST", path, body)).url);

export async function billing({ me, params, reload }) {
  const [plan, offers] = await Promise.all([get("/api/plan"), get("/api/prices").catch(() => null)]);
  const back = params.has("ordered") || params.has("changed");
  if (back) awaitStripe(plan, params.has("ordered"), reload);
  const { limits, usage, payment } = plan;
  const used = (label, value, most) => h("div", { class: "usage" },
    h("span", { id: `u-${label}` }, label), h("span", {}, `${number(value)} of ${number(most)}`),
    h("meter", { "aria-labelledby": `u-${label}`, min: 0, max: most, high: most * 0.9, value: Math.min(value, most) }));
  return {
    title: "Billing",
    node: [
      params.has("ordered") && !payment.subscribed && h("p", { class: "note", role: "status" }, "Thank you. Your plan changes as soon as the payment is confirmed, usually within seconds."),
      plan.status !== "active" && h("p", { class: "note" }, {
        grace: `The last payment failed. Everything works until ${day(payment.read_only_at)}. After that you can only read, and from ${day(payment.paused_at)} no new items arrive.`,
        read_only: `A payment is overdue. You can read, but not change anything. From ${day(payment.paused_at)} no new items arrive.`,
        paused: "A payment is overdue. No new items arrive, and nothing can be changed.",
      }[plan.status], " Pay, or cancel to go back to Free."),
      h("section", { class: "card" }, h("h2", {}, `${planName(plan.name)} plan`),
        used("Sources", usage.sources, limits.sources), used("Items today", usage.items_today, limits.items_per_day),
        used("Model calls today", usage.model_calls_today, limits.items_per_day), used("People", usage.seats, limits.seats),
        usage.sources_suspended > 0 && h("p", { class: "note" }, "Some sources wait, because there are more than the plan includes. ", h("a", { href: "/app/sources" }, "Choose which ones run")),
        usage.items_left_out_today > 0 && h("p", { class: "note" }, `Items left out today because the limit was reached: ${number(usage.items_left_out_today)}`),
        h("p", { class: "quiet" }, `Items are kept for ${limits.retention_days} days. Days start at midnight UTC.`),
        plan.items_kept_until && h("p", { class: "quiet" }, `Because the plan changed, nothing is deleted for its age before ${day(plan.items_kept_until)}.`)),
      subscription(plan, offers, me.role !== "member"),
    ],
  };
}

function subscription({ name, fixed, status, payment }, offers, manages) {
  const card = h("section", { class: "card" });
  const compare = h("a", { href: "/pricing" }, "Compare the plans");
  const portal = (label, props) => button(label, () => visitStripe("/api/billing/portal"), props);
  if (payment.subscribed) {
    replace(card, h("h2", {}, "Subscription"),
      fixed && h("p", { class: "note" }, "We set your plan for you, whatever your subscription is for."),
      payment.ends_at && h("p", {}, `Cancelled. ${planName(name)} stays until ${day(payment.ends_at)}, then you are on Free.`),
      status === "active" && payment.renews_at && h("p", {}, `Renews on ${day(payment.renews_at)}.`),
      manages && portal("Pay, change or cancel", { class: "primary" }),
      manages && h("p", { class: "quiet" }, "Opens a page of Stripe, who handle payments. Invoices are there, too."));
    return card;
  }
  if (fixed) {
    replace(card, h("h2", {}, "Your plan is set"), h("p", {}, `We gave you ${planName(name)}. There is nothing to pay.`), manages && payment.known && portal("Invoices"));
    return card;
  }
  const order = ({ price: id, ...offer }) => h("li", { class: "line" }, h("h3", {}, `${planName(offer.plan)}, ${price(offer)}`),
    button("Order", () => visitStripe("/api/billing/checkout", { price: id }), { "aria-label": `Order ${planName(offer.plan)} for ${price(offer)}` }));
  replace(card, h("h2", {}, "Change your plan"),
    offers === null ? h("p", {}, "The prices did not load. Try again in a moment.")
      : offers.length === 0 ? h("p", {}, "Paid plans cannot be ordered at the moment. ", compare)
        : manages ? [h("ul", { class: "offers" }, offers.map(order)), h("p", { class: "quiet" }, "You pay on a page of Stripe, who handle payments. ", compare)]
          : h("p", {}, "The owner of the workspace can order another plan. ", compare),
    manages && payment.known && portal("Invoices"));
  return card;
}

/** Stripe tells the server, not the browser, so ask until something changed. */
async function awaitStripe(before, ordered, reload) {
  const address = location.href;
  for (let i = 0; i < (ordered ? 40 : 10); i += 1) {
    await new Promise((resolve) => { setTimeout(resolve, 1500); });
    if (location.href !== address) return;
    const now = await get("/api/plan").catch(() => before);
    const about = ({ name, status, payment }) => JSON.stringify([name, status, payment]);
    if (about(now) !== about(before)) break;
  }
  if (location.href !== address) return;
  history.replaceState(null, "", "/app/billing");
  await reload();
}

export async function team({ me, reload }) {
  const { seats, members, invitations } = await get("/api/team");
  const manages = me.role !== "member";
  const seated = members.filter((member) => member.seated).length;
  const free = seats - members.length - invitations.length;
  return {
    title: "Team",
    node: [
      manages && h("section", { class: "card" }, h("h2", {}, "Invite somebody"),
        free > 0 ? form(async (values) => {
          await api("POST", "/api/team/invitations", values);
          toast("Invitation sent. It is valid for 7 days.");
          await reload();
        }, field({ label: "Email", name: "email", type: "email", required: true,
          hint: "They share your sources, policies and inbox. Only you can change sources, policies and the team." }), h("button", { class: "primary" }, "Invite"))
          : h("p", {}, seats === 1 ? "Your plan is for one person. " : `All ${seats} seats are taken. `, seats === 1 && h("a", { href: "/app/billing" }, "Change your plan"))),
      h("div", { class: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Person", "Role", "Second factor", ""].map((name) => h("th", { scope: "col" }, name || h("span", { class: "sr" }, "Action"))))),
        h("tbody", {},
          members.map((member) => h("tr", {}, h("th", { scope: "row" }, member.email, member.email === me.email && " (you)", !member.seated && h("span", { class: "badge degraded" }, " No seat")),
            h("td", {}, member.role === "member" ? "Member" : "Owner"), h("td", {}, member.totp_enabled ? "On" : "Off"),
            h("td", {}, manages && member.role === "member" && button("Remove", async () => {
              if (!await confirm(`Remove ${member.email}? Their account is deleted.`, "Remove")) return;
              await api("DELETE", `/api/team/${member.id}`);
              await reload();
            }, { class: "danger" })))),
          invitations.map((invitation) => h("tr", {}, h("th", { scope: "row" }, invitation.email), h("td", {}, "Invited"), h("td", {}, ""),
            h("td", {}, manages && button("Withdraw", async () => {
              await api("DELETE", `/api/team/invitations/${invitation.id}`);
              await reload();
            }))))))),
      seated < members.length && h("p", { class: "note" }, "Your plan has fewer seats than people. Those who joined last cannot use the workspace until there is room."),
      h("p", { class: "quiet" }, `${members.length + invitations.length} of ${seats} ${seats === 1 ? "seat" : "seats"} taken.`),
    ],
  };
}

/** "Firefox on Linux", from what browsers claim to be. */
export function device(agent) {
  const find = (names) => names.find(([pattern]) => pattern.test(agent))?.[1];
  const browser = find([[/Edg\//, "Edge"], [/OPR\//, "Opera"], [/Firefox\//, "Firefox"], [/Chrome\//, "Chrome"], [/Safari\//, "Safari"], [/^curl\//, "curl"]]);
  const system = find([[/iPhone|iPad/, "iOS"], [/Android/, "Android"], [/Windows/, "Windows"], [/Mac OS X/, "macOS"], [/Linux/, "Linux"]]);
  return [browser ?? "Unknown browser", system].filter(Boolean).join(" on ");
}

export async function sessions({ leave, reload }) {
  const all = await get("/api/auth/sessions");
  return {
    title: "Sessions",
    node: [
      h("p", {}, "Where you are signed in. If you do not recognise one, end it and change your password."),
      h("ul", { class: "cards" }, all.map((session) => h("li", { class: "card source" },
        h("div", { class: "line" }, h("h3", { title: session.user_agent }, device(session.user_agent)), session.current && h("span", { class: "badge healthy" }, "This one")),
        h("p", { class: "meta" }, h("span", {}, session.ip), h("span", {}, "used ", ago(session.last_seen_at)), h("span", {}, "since ", ago(session.created_at))),
        !session.current && button("End", async () => {
          await api("DELETE", `/api/auth/sessions/${session.id}`);
          await reload();
        })))),
      button("Sign out everywhere", async () => {
        if (!await confirm("Sign out on all devices, including this one?", "Sign out")) return;
        await api("DELETE", "/api/auth/sessions");
        leave();
      }, { class: "danger" }),
    ],
  };
}
