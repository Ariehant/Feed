// Adds today's prices to the table.

import { price } from "./prices.js";

const offers = await fetch("/api/prices").then((reply) => reply.ok ? reply.json() : []).catch(() => []);
if (offers.length > 0) {
  for (const plan of ["pro", "team"]) {
    const lines = offers.filter((offer) => offer.plan === plan).map((offer) => {
      const line = document.createElement("div");
      line.textContent = price(offer);
      return line;
    });
    document.getElementById(`price-${plan}`).replaceChildren(...lines);
  }
  document.getElementById("prices").hidden = false;
  document.getElementById("order").textContent = "Start with Free. You can change to Pro or Team at any time under Billing, and cancel there too.";
}
