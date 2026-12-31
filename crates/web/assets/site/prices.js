// Says what an offer costs, on the pricing page and in the app.

/** Stripe counts these in hundredths, although nobody else does. */
const HUNDREDTHS = ["isk", "ugx"];

function money({ amount, currency }) {
  const format = new Intl.NumberFormat(undefined, { style: "currency", currency, trailingZeroDisplay: "stripIfInteger" });
  const digits = HUNDREDTHS.includes(currency) ? 2 : format.resolvedOptions().maximumFractionDigits;
  return format.format(amount / 10 ** digits);
}

/** "€90 a year, plus tax" */
export function price(offer) {
  const { interval, interval_count: count } = offer;
  const every = count === 1 ? `a ${interval}` : `every ${count} ${interval}s`;
  return `${money(offer)} ${every}${offer.plus_tax ? ", plus tax" : ""}`;
}
