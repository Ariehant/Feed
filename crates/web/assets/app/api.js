// Talks to the JSON API.

const MESSAGES = {
  offline: "No connection. Nothing was changed.",
  internal: "Something went wrong on our side. Try again in a moment.",
  invalid_credentials: "Wrong email or password.",
  invalid_token: "This link was used already or has expired. Ask for a new one.",
  invalid_code: "Wrong code. Codes change every 30 seconds.",
  email: "This does not look like an email address.",
  password_too_short: "Use at least 12 characters.",
  password_too_long: "This password is too long.",
  password_breached: "This password appeared in a data breach. Choose another one.",
  conflict: "That is not possible, because it was done already.",
  forbidden: "Only the owner of the workspace can do that.",
  no_seat_left: "Your plan has no free seat.",
  url_not_allowed: "Feeds must be at a public http or https address.",
  poll_interval: "Choose between 15 minutes and 24 hours.",
  name: "Give it a name.",
  already_subscribed: "You have this source already.",
  taken_down: "This source may not be fetched. It was taken down.",
  too_many_feeds: "Your plan has no room for another source.",
  read_only: "A payment is overdue, so nothing can be changed until it is paid.",
  unseated: "Your workspace changed to a plan with fewer people, and has no seat for you. Its owner can change that.",
  not_for_sale: "Paid plans cannot be ordered at the moment.",
  price: "This price is not offered any more. Load the page again.",
  already_paying: "You have a subscription already. Load the page again to see it.",
  plan_fixed: "We set your plan for you. Write to us to change it.",
  never_ordered: "There is no subscription yet.",
  billing_unavailable: "The payment provider does not answer. Try again in a moment.",
  keywords: "Up to 100 keywords, each with 2 to 64 letters and digits.",
  model: "Enter the name of the model.",
  api_key: "This does not look like an API key.",
  https_only: "Use a public https address.",
  schedule: "Choose a time zone and an hour.",
  too_soon: "A test was sent a moment ago. Wait a little.",
  opml: "This is not an OPML file.",
  opml_too_large: "This file is too large. Up to 1 MiB and 5000 feeds work.",
  plan: "Your plan does not include this.",
  not_found: "It no longer exists.",
  busy: "Many people are signing in right now. Try again in a moment.",
  sign_in_again: "To change this, sign in again first.",
  search_unavailable: "Search is not available right now. The inbox still works.",
};

export class ApiError extends Error {
  constructor(code, retryAfter) {
    super(code === "throttled"
      ? `Too many attempts. Try again in ${retryAfter ?? "a few"} seconds.`
      : MESSAGES[code] ?? MESSAGES.internal);
    this.code = code;
  }
}

let csrf;

async function csrfToken() {
  csrf ??= fetch("/api/auth/csrf").then((reply) => reply.json()).then((body) => body.token);
  try {
    return await csrf;
  } catch {
    csrf = undefined;
    throw new ApiError("offline");
  }
}

/** Calls the API and returns the parsed body, or throws an `ApiError`. */
export async function api(method, path, body, retried = false) {
  const headers = { accept: "application/json" };
  if (method !== "GET") headers["x-csrf-token"] = await csrfToken();
  const file = body instanceof Blob;
  if (body !== undefined) headers["content-type"] = file ? "application/xml" : "application/json";
  let reply;
  try {
    reply = await fetch(path, { method, headers, body: file ? body : body && JSON.stringify(body) });
  } catch {
    throw new ApiError("offline");
  }
  if (reply.ok) {
    return reply.headers.get("content-type")?.includes("json") ? reply.json() : null;
  }
  const { error } = await reply.json().catch(() => ({ error: "internal" }));
  if (error === "csrf" && !retried) {
    // The browser was restarted, or its cookies were cleared.
    csrf = undefined;
    return api(method, path, body, true);
  }
  if (error === "not_signed_in" && !path.startsWith("/api/auth/login")) {
    window.dispatchEvent(new Event("signed-out"));
  }
  throw new ApiError(error, reply.headers.get("retry-after"));
}

export const get = (path) => api("GET", path);
