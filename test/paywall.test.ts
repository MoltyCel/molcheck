import { readFileSync } from "node:fs";
import { Hono } from "hono";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { paywall, type X402Config } from "../src/middleware/x402.js";

// GUARD: with X402_ENABLED=true, no paid result leaves the service without a
// settled payment, over HTTP or MCP. The list of paid routes comes from
// openapi.yaml, so a route documented with a 402 cannot be mounted without the
// paywall, and a free route cannot be put behind it unnoticed.

const AGENT = "0x1111111111111111111111111111111111111111";
const PAY_TO = "0x2222222222222222222222222222222222222222";

interface Operation {
  path: string;
  method: "GET" | "POST";
  paid: boolean;
}

function readOperations(): Operation[] {
  const spec = readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8");
  const paths = spec.split(/^paths:\n/m)[1]!.split(/^\S/m)[0]!;
  return paths
    .split(/^(?=  \/)/m)
    .filter((block) => block.startsWith("  /"))
    .map((block) => ({
      path: block.match(/^  (\/[^:]+):/)![1]!,
      method: /^    post:/m.test(block) ? "POST" : "GET",
      paid: /^\s+"402":/m.test(block),
    }));
}

const operations = readOperations();
const paidPaths = operations.filter((o) => o.paid).map((o) => o.path);

async function loadApp(enabled: boolean) {
  vi.resetModules();
  vi.stubEnv("X402_ENABLED", String(enabled));
  vi.stubEnv("X402_PAY_TO_ADDRESS", PAY_TO);
  return (await import("../src/index.js")).app;
}
type App = Awaited<ReturnType<typeof loadApp>>;

async function call(app: App, op: Operation): Promise<Response> {
  const url = `http://x/proof${op.path.replace("{agent}", AGENT)}`;
  const init = op.method === "POST" ? { method: "POST", headers: { "content-type": "application/json" }, body: "{}" } : {};
  return app.fetch(new Request(url, init));
}

async function mcp(app: App, method: string, params?: Record<string, unknown>): Promise<Response> {
  return app.fetch(
    new Request("http://x/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    }),
  );
}

afterEach(() => vi.unstubAllEnvs());

describe("GUARD: X402_ENABLED=true without a payment", () => {
  let app: App;
  beforeEach(async () => {
    app = await loadApp(true);
  });

  it("openapi.yaml documents the paid routes", () => {
    expect(operations.length).toBeGreaterThanOrEqual(8);
    expect(paidPaths).toEqual(["/verdict/{agent}", "/evidence/{agent}"]);
  });

  for (const op of operations) {
    it(`${op.method} ${op.path} is ${op.paid ? "refused with 402" : "not behind the paywall"}`, async () => {
      const res = await call(app, op);
      if (!op.paid) return expect(res.status).not.toBe(402);
      expect(res.status).toBe(402);
      const body = await res.json();
      expect(body.error).toBe("payment_required");
      expect(body).not.toHaveProperty("verdict");
    });
  }

  it("does not name a recipient while no payment can be verified", async () => {
    for (const op of operations.filter((o) => o.paid)) {
      const res = await call(app, op);
      expect(res.status).toBe(402);
      expect(await res.text()).not.toContain(PAY_TO);
    }
  });

  it("an invented payment header does not open a paid route", async () => {
    for (const header of ["x-payment", "payment-signature"]) {
      const res = await app.fetch(new Request(`http://x/proof/evidence/${AGENT}`, { headers: { [header]: "paid" } }));
      expect(res.status).toBe(402);
    }
  });

  it("MCP tools follow the paid flag of their HTTP route", async () => {
    const { result } = await (await mcp(app, "tools/list")).json();
    const paidTools: string[] = [];
    for (const { name } of result.tools as { name: string }[]) {
      const res = await mcp(app, "tools/call", { name, arguments: { agent: AGENT } });
      const text = await res.text();
      if (res.status !== 402) continue;
      paidTools.push(name);
      expect(JSON.parse(text).error.data.error).toBe("payment_required");
      expect(text).not.toContain("NO_MANDATE");
    }
    expect(paidTools.map((n) => `/${n.replace("moltproof_", "")}/{agent}`).sort()).toEqual([...paidPaths].sort());
  });
});

describe("X402_ENABLED=false", () => {
  it("serves the same routes and tools without a payment", async () => {
    const app = await loadApp(false);
    for (const op of operations.filter((o) => o.paid)) expect((await call(app, op)).status).toBe(200);
    for (const name of ["moltproof_verdict", "moltproof_evidence"]) {
      const res = await mcp(app, "tools/call", { name, arguments: { agent: AGENT } });
      expect(res.status).toBe(200);
      expect(await res.text()).toContain("NO_MANDATE");
    }
  });
});

describe("paywall with a settler", () => {
  const cfg: X402Config = { enabled: true, payTo: PAY_TO, network: "base", chainId: 8453 };
  const withSettler = (settle: () => Promise<boolean>) => {
    const app = new Hono();
    app.get("/paid", paywall("0.05", cfg, { settle }), (c) => c.text("result"));
    return app.request("/paid");
  };

  it("lets a settled payment through", async () => {
    const res = await withSettler(async () => true);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("result");
  });

  it("answers 402 with the configured terms when the payment does not settle", async () => {
    const res = await withSettler(async () => false);
    expect(res.status).toBe(402);
    expect(await res.json()).toMatchObject({ price: "0.05", asset: "USDC", network: "base", payTo: PAY_TO });
  });

  it("does not serve the result when the settler fails", async () => {
    const res = await withSettler(async () => {
      throw new Error("facilitator unreachable");
    });
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain("result");
  });
});
