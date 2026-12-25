import type { Context, Next } from "hono";

// x402 paywall SEAM (Base). Mirrors MoltGuard's pattern but is intentionally a
// pluggable interface so this repo builds/tests without the payment stack wired.
// At deploy, pass a settler backed by @x402/hono's facilitator verification.
//
// Cross-review F9: recipient (payTo), amount, asset and network are SERVER config
// — never chosen by the request; verification is server-side and fails closed.
// An enabled paywall without a settler refuses every request.

/** Price of the full verdict and of the evidence, over HTTP and MCP. */
export const PAID_PRICE_USD = "0.05";

export interface X402Config {
  enabled: boolean;
  payTo: string; // server-configured recipient; never from the request
  network: "base";
  chainId: 8453;
}

export interface PaymentSettler {
  /** Return true only if a valid, non-replayed payment for `priceUsd` is present. */
  settle(c: Context, priceUsd: string): Promise<boolean>;
}

/** Returns null when the request may proceed, otherwise the body of the 402. */
export async function paymentRefusal(
  c: Context,
  price: string,
  cfg: X402Config,
  settler?: PaymentSettler,
): Promise<Record<string, string> | null> {
  if (!cfg.enabled || price === "0") return null;
  if (!settler) {
    // No recipient here: a payment sent to it could not be verified.
    return { error: "payment_required", price, detail: "Payment is required, but this deployment cannot accept payments yet. Do not send one." };
  }
  if (await settler.settle(c, price)) return null;
  return { error: "payment_required", price, asset: "USDC", network: cfg.network, payTo: cfg.payTo };
}

export function paywall(price: string, cfg: X402Config, settler?: PaymentSettler) {
  return async function (c: Context, next: Next): Promise<Response | void> {
    const refusal = await paymentRefusal(c, price, cfg, settler);
    if (refusal) return c.json(refusal, 402);
    await next();
  };
}
