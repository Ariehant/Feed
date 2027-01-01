// The audit log, here and in the operator's console.

import { get } from "./api.js";
import { button, h, replace } from "./dom.js";

const NAMES = {
  "account.created": "Account created", "account.verified": "Email address confirmed", "account.password_reset": "Password changed",
  "account.provider_linked": "Provider connected", "account.session_ended": "Session ended", "account.all_sessions_ended": "Signed out everywhere",
  "sign_in.failed": "Sign-in failed", "sign_in.started": "Password accepted, waiting for the second factor", "sign_in.completed": "Signed in",
  "second_factor.enabled": "Second factor turned on", "second_factor.disabled": "Second factor turned off", "second_factor.reset": "Second factor reset by the operator", "second_factor.rejected": "Wrong code",
  "team.invited": "Invitation sent", "team.joined": "Joined the team", "team.removed": "Member removed", "team.invitation_withdrawn": "Invitation withdrawn",
  "plan.changed": "Plan changed", "plan.status_changed": "Payment status changed", "policy.changed": "Keywords changed",
  "model.key_set": "Own model set", "model.key_removed": "Own model removed", "key.rotated": "Data key replaced",
  "push.channel_set": "Push channel set up", "push.channel_removed": "Push channel removed", "push.schedule_changed": "Time of the digests changed", "push.email_on": "Email notifications on", "push.email_off": "Email notifications off",
  "source.added": "Source added", "source.added_several": "Sources added", "source.changed": "Source changed", "source.removed": "Source removed", "source.webhook_created": "Webhook created",
  "data.exported": "Data downloaded", "superadmin.granted": "Made superadmin", "superadmin.revoked": "No longer superadmin",
  "console.opened": "Console opened", "console.closed": "Console closed", "tenant.viewed": "Tenant looked at", "log.viewed": "Audit log looked at", "console.code_rejected": "Wrong code for the console", "tenant.plan_set": "Plan set", "tenant.key_rotated": "Tenant's data key replaced",
  "tenant.deleted": "Tenant deleted", "feed.taken_down": "Feed taken down", "feed.restored": "Feed restored", "classification.retried": "Classification tried again", "keys.rewrapped": "Keys re-wrapped",
};
export const BY = { operator: "Operator", system: "System", user: "Somebody" };

const exact = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
const text = (value) => Array.isArray(value) ? value.map(text).join(", ") : value !== null && typeof value === "object"
  ? Object.entries(value).filter(([, inner]) => inner !== null).map(([key, inner]) => `${key} ${text(inner)}`).join(", ") : String(value);

/** What else is known, as "host example.org". Ids and nothings are left out. */
function details(entry) {
  return Object.entries(entry.details)
    .filter(([key, value]) => value !== null && value !== "" && !(Array.isArray(value) && !value.length) && key !== "id")
    .map(([key, value]) => h("div", {}, h("span", { class: "quiet" }, `${key.replaceAll("_", " ")} `), text(value)));
}

/** A table that goes on. `load(last)` fetches what is older than an entry; `extra` is one more column: its name, and what it holds. */
export function auditTable(load, page, extra) {
  const rows = h("tbody");
  const foot = h("div", { class: "foot" });
  const row = (entry) => h("tr", {},
    h("td", {}, h("time", { datetime: entry.at, title: `Entry ${entry.seq}, hash ${entry.hash}` }, exact.format(new Date(entry.at)))),
    h("th", { scope: "row" }, NAMES[entry.action] ?? entry.action, h("div", { class: "details" }, details(entry))),
    h("td", {}, entry.email ?? (entry.by === "user" ? "" : BY[entry.by]), entry.ip && h("div", { class: "quiet" }, entry.ip)),
    extra && h("td", {}, extra[1](entry)));
  const more = async (last) => {
    const entries = await load(last);
    rows.append(...entries.map(row));
    replace(foot, entries.length === page ? button("Older", () => more(entries.at(-1))) : !rows.children.length && h("p", { class: "quiet" }, "Nothing yet."));
  };
  const node = h("div", {}, h("div", { class: "scroll" }, h("table", { class: "log" },
    h("thead", {}, h("tr", {}, ["When", "What", "Who", extra?.[0]].filter(Boolean).map((name) => h("th", { scope: "col" }, name)))), rows)), foot);
  return { node, more };
}

export async function auditLog() {
  const table = auditTable((last) => get(`/api/audit${last ? `?before=${last.seq}` : ""}`), 100);
  await table.more();
  return {
    title: "Audit log",
    node: [h("p", { class: "quiet" }, "Who did what in this workspace. Nobody can change or delete an entry: each one is sealed with the one before it."), table.node],
  };
}
