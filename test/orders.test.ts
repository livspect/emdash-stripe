import { describe, it, expect, vi } from "vitest";
import type { PluginContext } from "emdash/plugin";
import type { Settings } from "../src/config.js";
import { maybeCreateOrder, orderEntryData, type PaymentRecord } from "../src/sandbox-entry.js";

const record: PaymentRecord = {
  objectType: "checkout.session",
  status: "paid",
  amount: 1099,
  currency: "jpy",
  email: "buyer@example.test",
  customerName: "Buyer",
  description: null,
  mode: "payment",
  paymentIntentId: "pi_123",
  subscriptionId: null,
  items: '[{"c":"products","id":"p1","q":1}]',
  refundedAmount: null,
  lastEventType: "checkout.session.completed",
  lastEventId: "evt_1",
  stripeCreatedAt: null,
  createdAt: "2026-12-18T00:00:00.000Z",
  updatedAt: "2026-12-18T00:00:00.000Z",
};

const cfg = { ordersCollection: "orders" } as Settings;

/**
 * A content.create that behaves like EmDash 1.8+ for plugins: `status` (and
 * other system keys) in the data are refused with a VALIDATION_ERROR.
 */
function makeCtx() {
  const kv = new Map<string, unknown>();
  const create = vi.fn(async (_collection: string, data: Record<string, unknown>) => {
    for (const key of ["status", "slug", "authorId", "created_at", "updated_at"]) {
      if (key in data) throw Object.assign(new Error(`${key} is not allowed`), { code: "VALIDATION_ERROR" });
    }
    return { id: "entry_1" };
  });
  const ctx = {
    kv: {
      get: async (key: string) => kv.get(key) ?? null,
      set: async (key: string, value: unknown) => void kv.set(key, value),
    },
    content: { create },
    log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  } as unknown as PluginContext;
  return { ctx, kv, create };
}

describe("order entries", () => {
  it("sends exactly the documented fields, without status", () => {
    expect(Object.keys(orderEntryData("cs_test_ABCDEFGH12345678", record)).sort()).toEqual(
      ["amount", "currency", "customerName", "email", "items", "paymentIntentId", "stripeId", "title"].sort(),
    );
    expect(orderEntryData("cs_test_ABCDEFGH12345678", record).title).toBe("Order 12345678");
  });

  it("creates the entry once and records the marker", async () => {
    const { ctx, kv, create } = makeCtx();
    await maybeCreateOrder(ctx, cfg, "cs_test_1", record);
    await maybeCreateOrder(ctx, cfg, "cs_test_1", record);
    expect(create).toHaveBeenCalledTimes(1);
    expect(create.mock.calls[0]![0]).toBe("orders");
    expect(kv.get("state:order:cs_test_1")).toMatchObject({ entryId: "entry_1" });
    expect(ctx.log.error).not.toHaveBeenCalled();
  });

  it("does nothing for unpaid records or without a collection", async () => {
    const { ctx, create } = makeCtx();
    await maybeCreateOrder(ctx, cfg, "cs_test_2", { ...record, status: "open" });
    await maybeCreateOrder(ctx, { ...cfg, ordersCollection: "" }, "cs_test_3", record);
    expect(create).not.toHaveBeenCalled();
  });
});
