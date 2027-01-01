// Building blocks. Text only ever becomes a text node: feed content is written
// by strangers, and the content security policy forbids turning strings into
// markup anyway.

/** h("a", { href: "/x", onclick: f }, "text", child, …) */
export function h(tag, props, ...children) {
  const node = document.createElement(tag);
  set(node, props);
  fill(node, children);
  return node;
}

export function svg(tag, props, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  set(node, props);
  fill(node, children);
  return node;
}

function set(node, props) {
  for (const [name, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value === true ? "" : value);
  }
}

function fill(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child);
  }
}

export function replace(node, ...children) {
  node.replaceChildren();
  fill(node, children);
}

/** A labelled input. Everything but `label` and `hint` goes to the input. */
export function field({ label, hint, tag = "input", ...props }, ...children) {
  const id = `f-${props.name}`;
  const described = hint && `${id}-hint`;
  return h("div", { class: "field" },
    h("label", { for: id }, label),
    h(tag, { id, "aria-describedby": described, ...props }, children),
    hint && h("p", { id: described, class: "hint" }, hint));
}

/** A form that calls `submit(values)`, and shows what went wrong if it throws. */
export function form(submit, ...children) {
  const problem = h("p", { class: "problem", role: "alert" });
  const node = h("form", { class: "form" }, children, problem);
  node.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = node.querySelector("button[type=submit], button:not([type])");
    replace(problem);
    button.disabled = true;
    try {
      await submit(Object.fromEntries(new FormData(node)), node);
    } catch (error) {
      replace(problem, error.message);
    } finally {
      button.disabled = false;
    }
  });
  return node;
}

/** Runs `action` on click; the button is off while it runs. */
export function button(label, action, props) {
  const node = h("button", { type: "button", ...props }, label);
  node.addEventListener("click", async () => {
    node.disabled = true;
    try {
      await action();
    } catch (error) {
      toast(error.message);
    } finally {
      node.disabled = false;
    }
  });
  return node;
}

let hideToast;
export function toast(text, action) {
  const place = document.getElementById("toast");
  replace(place, h("span", {}, text), action);
  place.classList.add("shown");
  clearTimeout(hideToast);
  hideToast = setTimeout(() => {
    place.classList.remove("shown");
    replace(place);
  }, 6000);
}

/** Asks before something that cannot be undone. */
export function confirm(question, verb) {
  return new Promise((resolve) => {
    const dialog = h("dialog", { class: "dialog", "aria-label": question },
      h("p", {}, question),
      h("form", { method: "dialog", class: "row" },
        h("button", { value: "yes", class: "danger" }, verb),
        h("button", { value: "no" }, "Cancel")));
    dialog.addEventListener("close", () => {
      dialog.remove();
      resolve(dialog.returnValue === "yes");
    });
    document.body.append(dialog);
    dialog.showModal();
  });
}

/** Something to store elsewhere, with a button to copy it. */
export const secret = (label, value) => h("div", { class: "secret" }, h("span", {}, label), h("code", {}, value),
  button("Copy", () => copy(value, label)));

/** Draws what the server made of a text: `{ qr_size, qr_path }`. */
export const qr = ({ qr_size: size, qr_path: d }, label) => h("div", { class: "qr" },
  svg("svg", { viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": label }, svg("path", { d })));

export async function copy(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copied`);
  } catch {
    toast("The browser did not allow copying");
  }
}

/** The address if a link to it is safe, or null: javascript: is an address too. */
export function webUrl(text) {
  try {
    const url = new URL(text);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

const relative = new Intl.RelativeTimeFormat("en", { numeric: "auto", style: "short" });
const exact = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function ago(iso) {
  const when = new Date(iso);
  const seconds = (when - Date.now()) / 1000;
  const [unit, size] = [["day", 86400], ["hour", 3600], ["minute", 60]]
    .find(([, size]) => Math.abs(seconds) >= size) ?? ["second", 1];
  const text = unit === "second" ? "just now" : relative.format(Math.round(seconds / size), unit);
  return h("time", { datetime: iso, title: exact.format(when) }, text);
}

export const number = (value) => value.toLocaleString("en");
