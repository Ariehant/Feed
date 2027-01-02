// Signing in, signing up and the pages that emailed links lead to.

import { api, get } from "./api.js";
import { field, form, h } from "./dom.js";

const PASSWORD_HINT = "At least 12 characters. It is checked against known data breaches.";
const NAMES = { github: "GitHub", google: "Google" };

const email = () => field({ label: "Email", name: "email", type: "email", autocomplete: "username", required: true });
const password = (fresh) => field({
  label: fresh ? "New password" : "Password", name: "password", type: "password", required: true,
  autocomplete: fresh ? "new-password" : "current-password", minlength: fresh && 12, hint: fresh && PASSWORD_HINT,
});
const submit = (label) => h("button", { class: "primary wide" }, label);

function page(title, ...content) {
  return {
    title,
    bare: true,
    node: h("main", { class: "account" },
      h("a", { class: "brand", href: "/" }, "Feed"),
      h("section", { class: "card" }, h("h1", {}, title), content)),
  };
}

/** The token of an emailed link. Removed from the address at once. */
function linkToken() {
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  history.replaceState(null, "", location.pathname);
  return token;
}

async function providers() {
  const known = await get("/api/auth/providers").catch(() => []);
  return known.length > 0 && [
    h("div", { class: "or" }, "or"),
    known.map((name) => h("a", { class: "button wide", href: `/api/auth/oauth/${name}/start`, "data-external": true },
      `Continue with ${NAMES[name] ?? name}`)),
  ];
}

/** What somebody agrees to who makes an account with what is above. */
const terms = (what) => h("p", { class: "quiet" }, `${what}, you accept the `, h("a", { href: "/terms" }, "terms"),
  ". What happens to your data is in the ", h("a", { href: "/privacy" }, "privacy policy"), ".");

export async function login({ params, go, enter }) {
  const others = await providers();
  const failed = params.get("error") === "oauth";
  return page("Sign in",
    failed && h("p", { class: "problem", role: "alert" }, "Signing in with that provider did not work. Its email address must be verified."),
    form(async (values) => {
      const { totp_required: code } = await api("POST", "/api/auth/login", values);
      if (code) go("/login/totp");
      else await enter();
    }, email(), password(false), submit("Sign in")),
    others,
    others && terms("If that creates an account"),
    h("p", { class: "quiet" }, h("a", { href: "/forgot-password" }, "Forgot your password?"), " · ",
      h("a", { href: "/signup" }, "Create an account")));
}

export function secondFactor({ enter }) {
  return page("Second factor",
    form(async (values) => {
      await api("POST", "/api/auth/login/totp", { code: values.code.trim() });
      await enter();
    }, field({ label: "Code", name: "code", autocomplete: "one-time-code", autocapitalize: "none", spellcheck: "false", required: true,
      hint: "From your authenticator app, or one of your recovery codes." }), submit("Continue")),
    h("p", { class: "quiet" }, h("a", { href: "/login" }, "Start over")));
}

export async function signup() {
  const result = page("Create an account",
    form(async (values) => {
      await api("POST", "/api/auth/signup", values);
      sent(result.node, "Confirm your address", values.email, "to finish signing up");
    }, email(), password(true), submit("Create account")),
    await providers(),
    terms("By creating an account"),
    h("p", { class: "quiet" }, "Have an account? ", h("a", { href: "/login" }, "Sign in")));
  return result;
}

function sent(node, title, address, purpose) {
  node.querySelector(".card").replaceChildren(
    h("h1", { tabindex: -1 }, title),
    h("p", {}, "We sent a mail to ", h("strong", {}, address), `. Open the link in it ${purpose}.`),
    h("p", { class: "quiet" }, "Nothing there after a few minutes? Look in the spam folder."));
  node.querySelector("h1").focus();
}

export function verifyEmail({ enter }) {
  const token = linkToken();
  return page("Confirm your address",
    h("p", {}, "Enter the password that you chose when you signed up."),
    form(async (values) => {
      await api("POST", "/api/auth/verify-email", { token: token ?? "", password: values.password });
      await enter();
    }, password(false), submit("Finish")),
    h("p", { class: "quiet" }, "Forgot it, or did not sign up yourself? ", h("a", { href: "/signup" }, "Sign up again")));
}

export function forgotPassword() {
  const result = page("Reset your password",
    form(async (values) => {
      await api("POST", "/api/auth/password/forgot", values);
      sent(result.node, "Look at your mail", values.email, "within 30 minutes to choose a new password, if that address has an account");
    }, email(), submit("Send a link")),
    h("p", { class: "quiet" }, h("a", { href: "/login" }, "Back")));
  return result;
}

/** Both choose a password with a token from a mail. */
function choosePassword(title, intro, path, ...more) {
  const token = linkToken();
  const result = page(title, intro && h("p", {}, intro),
    form(async ({ password }) => {
      await api("POST", path, { token: token ?? "", password });
      result.node.querySelector(".card").replaceChildren(
        h("h1", { tabindex: -1 }, "Done"), h("p", {}, "You can sign in with your new password."),
        h("a", { class: "button primary wide", href: "/login" }, "Sign in"));
    }, password(true), submit("Set password")), more);
  return result;
}

export const resetPassword = () => choosePassword("Choose a new password", null, "/api/auth/password/reset");

export const acceptInvitation = () => choosePassword("Join your team",
  "Choose a password for your account.", "/api/auth/accept-invitation", terms("By joining"));
