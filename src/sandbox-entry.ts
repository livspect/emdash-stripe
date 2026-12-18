/**
 * Sandbox entrypoint for emdash-stripe.
 *
 * Routes:
 *   - `checkout`       (public) — resolve sellable CMS entries into Stripe
 *                                 line items and create a Checkout Session
 *                                 (hosted redirect or embedded page).
 *   - `payment-intent` (public) — same resolution, but create a PaymentIntent
 *                                 for custom payment UIs (Payment Element).
 *   - `subscription`   (public) — create a default_incomplete Subscription for
 *                                 embedded payment UIs (trusted customer only).
 *   - `session`        (public) — status lookup for success pages.
 *   - `config`         (public) — publishable key + sellable collections, so
 *                                 the site can render buy buttons dynamically.
 *   - `webhook`        (public) — Stripe webhook endpoint (see below).
 *   - `admin`                   — Block Kit settings + payments pages.
 *
 * Prices are never trusted from the client: requests reference entries by
 * collection + id/slug, and amounts come from the published entry (numeric
 * price field → inline `price_data`) or from Stripe itself (Price ID field).
 *
 * Webhook authenticity: the `webhook` route declares a raw text body and the
 * `Stripe-Signature` header (EmDash 1.x route `request` options), so the
 * handler sees the exact bytes Stripe signed. With a signing secret
 * configured, each delivery is verified by signature (Web Crypto, Stripe's
 * default timestamp tolerance) and rejected with HTTP 400 when the signature
 * is missing or wrong. Without one, the delivery is treated as an untrusted
 * hint as in 0.5: the handler validates the event ID shape, re-fetches the
 * event from the Stripe API, and processes only what Stripe returns. Either
 * way, events are deduplicated via a KV marker, recorded in the `payments`
 * storage collection, optionally mirrored as CMS order entries, and
 * optionally forwarded to a host URL as an HMAC-signed POST so host apps can
 * fulfill orders, send email, etc. Forwarding is at-least-once: a delivery is
 * only acknowledged to Stripe after the host endpoint accepts the forward, so
 * a failing host is covered by Stripe's own webhook retries.
 *
 * The plugin must run in-process (`plugins:`, not `sandboxed:`): stripe-node
 * relies on the host Worker's global fetch/SubtleCrypto, which are not
 * verified inside an isolate.
 */

import {
  pluginResponse,
  type PluginContext,
  type SandboxedPlugin,
  type SandboxedRouteContext,
} from "emdash/plugin";
import { env as cfEnv } from "cloudflare:workers";
import type Stripe from "stripe";
import {
  getStripe,
  toMinorUnits,
  hmacSha256Hex,
  verifyTrustedToken,
  constructWebhookEvent,
} from "./stripe.js";
import {
  loadSettings,
  getStr,
  K,
  asRecurringInterval,
  type CollectionMapping,
  type RecurringInterval,
  type Settings,
} from "./config.js";
import { getLocale, normalizeLang, DEFAULT_LANG } from "./i18n.js";
import { handleAdmin } from "./admin.js";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PRICE_ID_RE = /^price_[A-Za-z0-9]+$/;
const EVENT_ID_RE = /^evt_[A-Za-z0-9]+$/;
const SESSION_ID_RE = /^cs_[A-Za-z0-9_]+$/;
const CUSTOMER_ID_RE = /^cus_[A-Za-z0-9]+$/;
const METADATA_SOURCE = "emdash-stripe";

// --- host-signed requests --------------------------------------------------------
/**
 * Fields only the host application may set (they act on someone's Stripe
 * Customer), carried as a `trusted` token the host signs with the shared
 * forwarding secret. A public caller cannot mint one.
 */
interface TrustedFields {
  customer?: string;
  setupFutureUsage?: "on_session" | "off_session";
}

type TrustedResult = { trusted: TrustedFields } | { ok: false; error: string };

/** (exported for tests) */
export async function resolveTrusted(
  cfg: Settings,
  body: Record<string, unknown>,
): Promise<TrustedResult> {
  if (body.trusted === undefined) return { trusted: {} };
  if (typeof body.trusted !== "string") return fail("invalid_trusted");
  if (!cfg.forwardSecret) return fail("trusted_not_configured");
  const payload = await verifyTrustedToken(cfg.forwardSecret, body.trusted);
  if (!payload) return fail("invalid_trusted");
  const trusted: TrustedFields = {};
  const customer = str(payload.customer);
  if (customer) {
    if (!CUSTOMER_ID_RE.test(customer)) return fail("invalid_trusted");
    trusted.customer = customer;
  }
  if (payload.setupFutureUsage !== undefined) {
    if (payload.setupFutureUsage !== "on_session" && payload.setupFutureUsage !== "off_session") {
      return fail("invalid_trusted");
    }
    trusted.setupFutureUsage = payload.setupFutureUsage;
  }
  return { trusted };
}

function fail(error: string, detail?: string): { ok: false; error: string; detail?: string } {
  return detail ? { ok: false, error, detail } : { ok: false, error };
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() ? v.trim() : undefined;
}

/** Site-relative path from client input; anything else → undefined. */
function relPath(v: unknown): string | undefined {
  const s = str(v);
  return s && s.startsWith("/") && !s.startsWith("//") && s.length <= 500 ? s : undefined;
}

function withSessionParam(url: string): string {
  return `${url}${url.includes("?") ? "&" : "?"}session_id={CHECKOUT_SESSION_ID}`;
}

/**
 * URL base for absolute URLs (Stripe rejects relative ones). The configured
 * site URL wins when present; EmDash 0.27 leaves route contexts without site
 * info (emdash-cms/emdash#1813), in which case the origin comes from the
 * originating request.
 */
function urlBase(ctx: PluginContext, routeCtx: SandboxedRouteContext): string {
  return ctx.site.url || new URL(routeCtx.request.url).origin;
}

/** Client-supplied metadata: string→string, capped, reserved keys stripped. (exported for tests) */
export function sanitizeMetadata(v: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!v || typeof v !== "object") return out;
  let n = 0;
  for (const [key, val] of Object.entries(v as Record<string, unknown>)) {
    if (n >= 20) break;
    if (!key || key.length > 40 || key === "source" || key.startsWith("emdash")) continue;
    if (typeof val !== "string" || val.length > 500) continue;
    out[key] = val;
    n += 1;
  }
  return out;
}

// --- item resolution -----------------------------------------------------------
interface ItemInput {
  collection?: unknown;
  id?: unknown;
  slug?: unknown;
  quantity?: unknown;
  /** `true` sells the entry as a subscription via the mapping's recurring fields. */
  recurring?: unknown;
}

interface ResolvedItem {
  collection: string;
  entryId: string;
  name: string;
  quantity: number;
  currency: string;
  recurring: boolean;
  /** Stripe Price ID path (wins over price_data). */
  priceId?: string;
  /** Minor units. Set for price_data items and for retrieved fixed-amount Prices. */
  unitAmount: number | null;
  /** Billing cadence for recurring price_data items. */
  interval?: RecurringInterval;
  intervalCount?: number;
  description?: string;
  image?: string;
}

type ResolveResult = { items: ResolvedItem[] } | { ok: false; error: string; detail?: string };

async function findBySlug(
  ctx: PluginContext,
  collection: string,
  slug: string,
): Promise<Awaited<ReturnType<NonNullable<PluginContext["content"]>["get"]>>> {
  let cursor: string | undefined;
  for (let page = 0; page < 20; page++) {
    const result = await ctx.content!.list(collection, {
      limit: 100,
      cursor,
      where: { status: "published" },
    });
    const hit = result.items.find((e) => e.slug === slug);
    if (hit) return hit;
    if (!result.hasMore || !result.cursor) return null;
    cursor = result.cursor;
  }
  return null;
}

function toNum(v: unknown): number {
  return typeof v === "number" ? v : typeof v === "string" ? Number(v) : NaN;
}

/** Display name for a recurring line item from the mapping's template. (exported for tests) */
export function renderRecurringName(
  template: string | undefined,
  name: string,
  count: number,
  interval: RecurringInterval,
): string {
  if (!template) return name;
  return template
    .replaceAll("{name}", name)
    .replaceAll("{count}", String(count))
    .replaceAll("{interval}", interval)
    .slice(0, 250);
}

function resolveImage(origin: string, v: unknown): string | undefined {
  let url: string | undefined;
  if (typeof v === "string") url = v.trim();
  else if (v && typeof v === "object") {
    const u = (v as Record<string, unknown>).url;
    if (typeof u === "string") url = u.trim();
  }
  if (!url) return undefined;
  if (/^https?:\/\//.test(url)) return url;
  if (url.startsWith("/") && !url.startsWith("//")) return `${origin}${url}`;
  return undefined;
}

async function resolveItems(
  ctx: PluginContext,
  stripe: Stripe,
  cfg: Settings,
  origin: string,
  input: unknown,
): Promise<ResolveResult> {
  if (!Array.isArray(input) || input.length === 0 || input.length > 100) {
    return fail("invalid_items");
  }
  const items: ResolvedItem[] = [];
  for (const raw of input as ItemInput[]) {
    if (!raw || typeof raw !== "object") return fail("invalid_items");
    const collectionName = str(raw.collection) ?? cfg.mappings[0]?.collection;
    const mapping: CollectionMapping | undefined = cfg.mappings.find(
      (m) => m.collection === collectionName,
    );
    if (!mapping) return fail("unknown_collection", String(collectionName));

    const id = str(raw.id);
    const slug = str(raw.slug);
    if (!id && !slug) return fail("invalid_items");
    const entry = id
      ? await ctx.content!.get(mapping.collection, id)
      : await findBySlug(ctx, mapping.collection, slug!);
    if (!entry || entry.status !== "published") {
      return fail("unknown_item", `${mapping.collection}/${id ?? slug}`);
    }

    const qtyRaw = typeof raw.quantity === "number" ? raw.quantity : 1;
    const quantity = Math.min(999, Math.max(1, Math.floor(qtyRaw)));
    const data = entry.data;
    const name =
      str(data[mapping.nameField]) ?? str(data.title) ?? str(data.name) ?? entry.slug ?? entry.id;

    const priceId = str(data[mapping.priceIdField]);
    if (priceId && PRICE_ID_RE.test(priceId)) {
      let price: Stripe.Price;
      try {
        price = await stripe.prices.retrieve(priceId);
      } catch (err) {
        ctx.log.error(`Failed to retrieve Stripe price ${priceId}`, err as Error);
        return fail("price_lookup_failed", priceId);
      }
      if (!price.active) return fail("inactive_price", priceId);
      items.push({
        collection: mapping.collection,
        entryId: entry.id,
        name,
        quantity,
        currency: price.currency,
        recurring: price.recurring != null,
        priceId,
        unitAmount: price.unit_amount,
      });
      continue;
    }

    const currency =
      (mapping.currencyField && str(data[mapping.currencyField])?.toLowerCase()) || cfg.currency;

    // Recurring price_data path: the request opts in per item, the mapping
    // says which entry fields define the subscription.
    if (raw.recurring === true) {
      if (mapping.recurringEnabledField && !data[mapping.recurringEnabledField]) {
        return fail("not_recurring", `${mapping.collection}/${entry.id}`);
      }
      const priceNum = toNum(data[mapping.recurringPriceField ?? mapping.priceField]);
      if (!Number.isFinite(priceNum) || priceNum <= 0) {
        return fail("missing_price", `${mapping.collection}/${entry.id}`);
      }
      const interval =
        (mapping.recurringIntervalField && asRecurringInterval(data[mapping.recurringIntervalField])) ||
        mapping.recurringInterval ||
        "month";
      const countNum = mapping.recurringIntervalCountField
        ? toNum(data[mapping.recurringIntervalCountField])
        : NaN;
      const intervalCount =
        Number.isInteger(countNum) && countNum >= 1 ? countNum : (mapping.recurringIntervalCount ?? 1);
      items.push({
        collection: mapping.collection,
        entryId: entry.id,
        name: renderRecurringName(mapping.recurringNameTemplate, name, intervalCount, interval),
        quantity,
        currency,
        recurring: true,
        unitAmount:
          cfg.priceUnit === "minor" ? Math.round(priceNum) : toMinorUnits(priceNum, currency),
        interval,
        intervalCount,
      });
      continue;
    }

    const priceNum = toNum(data[mapping.priceField]);
    if (!Number.isFinite(priceNum) || priceNum < 0) {
      return fail("missing_price", `${mapping.collection}/${entry.id}`);
    }
    const unitAmount =
      cfg.priceUnit === "minor" ? Math.round(priceNum) : toMinorUnits(priceNum, currency);
    items.push({
      collection: mapping.collection,
      entryId: entry.id,
      name,
      quantity,
      currency,
      recurring: false,
      unitAmount,
      description: mapping.descriptionField ? str(data[mapping.descriptionField]) : undefined,
      image: mapping.imageField ? resolveImage(origin, data[mapping.imageField]) : undefined,
    });
  }

  const currencies = new Set(items.map((i) => i.currency));
  if (currencies.size > 1) return fail("mixed_currencies", [...currencies].join(","));
  return { items };
}

/** Compact metadata describing what was bought, for webhooks and host apps. (exported for tests) */
export function itemsMetadata(items: ResolvedItem[]): { emdash_items: string; emdash_desc: string } {
  let json = JSON.stringify(items.map((i) => ({ c: i.collection, id: i.entryId, q: i.quantity })));
  if (json.length > 500) {
    json = JSON.stringify(items.map((i) => ({ id: i.entryId, q: i.quantity })));
  }
  if (json.length > 500) json = JSON.stringify({ count: items.length });
  const desc = items
    .map((i) => (i.quantity > 1 ? `${i.name} ×${i.quantity}` : i.name))
    .join(", ")
    .slice(0, 200);
  return { emdash_items: json, emdash_desc: desc };
}

// --- checkout (Checkout Sessions) ------------------------------------------------
async function handleCheckout(routeCtx: SandboxedRouteContext, ctx: PluginContext) {
  const cfg = await loadSettings(ctx);
  if (!cfg.secretKey) return fail("not_configured");
  if (!ctx.content) return fail("content_unavailable");
  const body = (routeCtx.input ?? {}) as Record<string, unknown>;
  const stripe = getStripe(cfg.secretKey);

  const trustedResult = await resolveTrusted(cfg, body);
  if ("error" in trustedResult) return trustedResult;
  const trusted = trustedResult.trusted;
  const base = urlBase(ctx, routeCtx);

  const resolved = await resolveItems(ctx, stripe, cfg, base, body.items);
  if ("error" in resolved) return resolved;
  const items = resolved.items;

  const anyRecurring = items.some((i) => i.recurring);
  let mode: "payment" | "subscription";
  if (body.mode === "payment" || body.mode === "subscription") {
    mode = body.mode;
    if (mode === "payment" && anyRecurring) return fail("recurring_requires_subscription");
  } else {
    mode = anyRecurring ? "subscription" : "payment";
  }

  const lineItems: Stripe.Checkout.SessionCreateParams.LineItem[] = items.map((i) =>
    i.priceId
      ? { price: i.priceId, quantity: i.quantity }
      : {
          quantity: i.quantity,
          price_data: {
            currency: i.currency,
            unit_amount: i.unitAmount!,
            product_data: {
              name: i.name,
              ...(i.description ? { description: i.description } : {}),
              ...(i.image ? { images: [i.image] } : {}),
            },
            ...(i.recurring && i.interval
              ? { recurring: { interval: i.interval, interval_count: i.intervalCount ?? 1 } }
              : {}),
          },
        },
  );

  const meta = itemsMetadata(items);
  const clientMetadata = sanitizeMetadata(body.metadata);
  const metadata = { source: METADATA_SOURCE, ...meta, ...clientMetadata };
  const params: Stripe.Checkout.SessionCreateParams = { mode, line_items: lineItems, metadata };

  if (trusted.customer) params.customer = trusted.customer;
  const customerEmail = str(body.customerEmail);
  // customer and customer_email are mutually exclusive on the Stripe API.
  if (!params.customer && customerEmail && EMAIL_RE.test(customerEmail)) {
    params.customer_email = customerEmail;
  }
  const clientReference = str(body.clientReference);
  if (clientReference && /^[\w.-]{1,200}$/.test(clientReference)) {
    params.client_reference_id = clientReference;
  }
  if (cfg.allowPromotionCodes) params.allow_promotion_codes = true;
  if (cfg.automaticTax) params.automatic_tax = { enabled: true };
  if (cfg.collectPhone) params.phone_number_collection = { enabled: true };
  if (cfg.shippingCountries.length > 0) {
    params.shipping_address_collection = {
      allowed_countries:
        cfg.shippingCountries as Stripe.Checkout.SessionCreateParams.ShippingAddressCollection.AllowedCountry[],
    };
  }
  // Propagate metadata to the Subscription so subscription webhook events can
  // be traced back to CMS entries.
  if (mode === "subscription") params.subscription_data = { metadata };
  if (mode === "payment") {
    // Ride the description and metadata on the PaymentIntent too — hosts key
    // order records off the PI. `source` stays session-only: the webhook
    // records session-created PIs via their session, and marking the PI as
    // plugin-created would double-record.
    params.payment_intent_data = {
      description: meta.emdash_desc,
      metadata: { ...meta, ...clientMetadata },
    };
    if (cfg.consentPromotions) params.consent_collection = { promotions: "auto" };
    if (cfg.recoveryEnabled) {
      params.after_expiration = {
        recovery: { enabled: true, allow_promotion_codes: cfg.allowPromotionCodes },
      };
    }
  }

  // Stripe Checkout localizes by browser by default; a Japanese-language
  // plugin pins the payment page to Japanese for brand consistency.
  if (cfg.lang === "ja") params.locale = "ja";

  // Stripe requires absolute URLs (see urlBase for base resolution).
  const embedded = body.uiMode === "embedded" || body.uiMode === "embedded_page";
  if (embedded) {
    params.ui_mode = "embedded_page";
    const returnPath = relPath(body.returnPath) ?? relPath(body.successPath) ?? cfg.successPath;
    params.return_url = withSessionParam(`${base}${returnPath}`);
  } else {
    params.success_url = withSessionParam(`${base}${relPath(body.successPath) ?? cfg.successPath}`);
    params.cancel_url = `${base}${relPath(body.cancelPath) ?? cfg.cancelPath}`;
  }

  try {
    const session = await stripe.checkout.sessions.create(params);
    return embedded
      ? { ok: true, id: session.id, clientSecret: session.client_secret }
      : { ok: true, id: session.id, url: session.url };
  } catch (err) {
    const message = (err as Error).message ?? "";
    ctx.log.error("Failed to create checkout session", err as Error);
    // Stripe restricts consent_collection.promotions by account country
    // (e.g. unavailable for Japan accounts) — surface it actionably.
    if (params.consent_collection && /consent_collection/.test(message)) {
      return fail("consent_country_unsupported", message);
    }
    return fail("stripe_error", message);
  }
}

// --- payment-intent (custom payment UIs) -----------------------------------------
async function handlePaymentIntent(routeCtx: SandboxedRouteContext, ctx: PluginContext) {
  const cfg = await loadSettings(ctx);
  if (!cfg.secretKey) return fail("not_configured");
  if (!ctx.content) return fail("content_unavailable");
  const body = (routeCtx.input ?? {}) as Record<string, unknown>;
  const stripe = getStripe(cfg.secretKey);

  const trustedResult = await resolveTrusted(cfg, body);
  if ("error" in trustedResult) return trustedResult;
  const trusted = trustedResult.trusted;

  const resolved = await resolveItems(ctx, stripe, cfg, urlBase(ctx, routeCtx), body.items);
  if ("error" in resolved) return resolved;
  const items = resolved.items;

  if (items.some((i) => i.recurring)) return fail("recurring_not_supported");
  if (items.some((i) => i.unitAmount == null)) return fail("unsupported_price");

  const amount = items.reduce((sum, i) => sum + i.unitAmount! * i.quantity, 0);
  if (amount <= 0) return fail("invalid_amount");
  const currency = items[0]!.currency;
  const meta = itemsMetadata(items);
  const description = str(body.description)?.slice(0, 500) ?? meta.emdash_desc;

  const params: Stripe.PaymentIntentCreateParams = {
    amount,
    currency,
    description,
    metadata: { source: METADATA_SOURCE, ...meta, ...sanitizeMetadata(body.metadata) },
    automatic_payment_methods: { enabled: true },
  };
  if (trusted.customer) params.customer = trusted.customer;
  // Saving the payment method for later requires an attached customer.
  if (trusted.setupFutureUsage && trusted.customer) {
    params.setup_future_usage = trusted.setupFutureUsage;
  }
  const receiptEmail = str(body.receiptEmail);
  if (receiptEmail && EMAIL_RE.test(receiptEmail)) params.receipt_email = receiptEmail;

  try {
    const pi = await stripe.paymentIntents.create(params);
    return { ok: true, id: pi.id, clientSecret: pi.client_secret, amount, currency };
  } catch (err) {
    ctx.log.error("Failed to create payment intent", err as Error);
    return fail("stripe_error", (err as Error).message);
  }
}

// --- subscription (custom payment UIs / Payment Element) --------------------------
/**
 * Create a Subscription for an embedded payment UI: `default_incomplete` +
 * `save_default_payment_method: on_subscription`, returning the first
 * invoice's confirmation client secret for Payment Element to confirm.
 *
 * A subscription always belongs to a customer, so the trusted `customer`
 * field is required — this route cannot be driven by an anonymous caller.
 * price_data items are materialized as reusable Stripe Prices keyed by a
 * deterministic lookup_key (subscriptions.create has no product_data-inline
 * price form).
 */
async function handleSubscription(routeCtx: SandboxedRouteContext, ctx: PluginContext) {
  const cfg = await loadSettings(ctx);
  if (!cfg.secretKey) return fail("not_configured");
  if (!ctx.content) return fail("content_unavailable");
  const body = (routeCtx.input ?? {}) as Record<string, unknown>;
  const stripe = getStripe(cfg.secretKey);

  const trustedResult = await resolveTrusted(cfg, body);
  if ("error" in trustedResult) return trustedResult;
  const trusted = trustedResult.trusted;
  if (!trusted.customer) return fail("customer_required");

  // Items may omit `recurring: true` here — the route itself implies it.
  const withRecurring = Array.isArray(body.items)
    ? (body.items as Record<string, unknown>[]).map((i) =>
        i && typeof i === "object" ? { recurring: true, ...i } : i,
      )
    : body.items;
  const resolved = await resolveItems(ctx, stripe, cfg, urlBase(ctx, routeCtx), withRecurring);
  if ("error" in resolved) return resolved;
  const items = resolved.items;
  if (items.some((i) => !i.recurring)) return fail("recurring_required");

  const subItems: Stripe.SubscriptionCreateParams.Item[] = [];
  for (const i of items) {
    if (i.priceId) {
      subItems.push({ price: i.priceId, quantity: i.quantity });
      continue;
    }
    // Reuse one Price per (entry, amount, cadence); price changes in the CMS
    // mint a new lookup_key, so existing subscriptions keep their old Price.
    const lookupKey = `emdash_${i.collection}_${i.entryId}_${i.unitAmount}_${i.interval}_${i.intervalCount}`;
    let priceId: string | undefined;
    try {
      const found = await stripe.prices.list({ lookup_keys: [lookupKey], active: true, limit: 1 });
      priceId = found.data[0]?.id;
      if (!priceId) {
        try {
          const price = await stripe.prices.create({
            currency: i.currency,
            unit_amount: i.unitAmount!,
            recurring: { interval: i.interval!, interval_count: i.intervalCount ?? 1 },
            product_data: { name: i.name },
            lookup_key: lookupKey,
            // An archived Price keeps its lookup_key, so take the key over
            // instead of failing on every request.
            transfer_lookup_key: true,
          });
          priceId = price.id;
        } catch (err) {
          // Lookup keys are unique per account: a concurrent request may have
          // created this Price since the list above. Reuse it if so.
          const again = await stripe.prices.list({ lookup_keys: [lookupKey], active: true, limit: 1 });
          priceId = again.data[0]?.id;
          if (!priceId) throw err;
        }
      }
    } catch (err) {
      ctx.log.error(`Failed to resolve a recurring price for ${lookupKey}`, err as Error);
      return fail("price_lookup_failed", lookupKey);
    }
    subItems.push({ price: priceId, quantity: i.quantity });
  }

  const meta = itemsMetadata(items);
  const metadata = { source: METADATA_SOURCE, ...meta, ...sanitizeMetadata(body.metadata) };
  try {
    const sub = await stripe.subscriptions.create({
      customer: trusted.customer,
      items: subItems,
      payment_behavior: "default_incomplete",
      payment_settings: { save_default_payment_method: "on_subscription" },
      expand: ["latest_invoice.confirmation_secret"],
      metadata,
    });
    const invoice = sub.latest_invoice as Stripe.Invoice | null;
    const clientSecret = invoice?.confirmation_secret?.client_secret ?? null;
    if (!clientSecret) return fail("stripe_error", "no confirmation secret on the first invoice");
    return { ok: true, id: sub.id, clientSecret, status: sub.status };
  } catch (err) {
    ctx.log.error("Failed to create subscription", err as Error);
    return fail("stripe_error", (err as Error).message);
  }
}

// --- session status (success pages) ----------------------------------------------
async function handleSession(routeCtx: SandboxedRouteContext, ctx: PluginContext) {
  const cfg = await loadSettings(ctx);
  if (!cfg.secretKey) return fail("not_configured");
  const body = (routeCtx.input ?? {}) as Record<string, unknown>;
  const sessionId = str(body.sessionId);
  if (!sessionId || !SESSION_ID_RE.test(sessionId)) return fail("invalid_session_id");
  try {
    const s = await getStripe(cfg.secretKey).checkout.sessions.retrieve(sessionId);
    return {
      ok: true,
      id: s.id,
      status: s.status,
      paymentStatus: s.payment_status,
      mode: s.mode,
      amountTotal: s.amount_total,
      currency: s.currency,
      customerEmail: s.customer_details?.email ?? null,
      clientReferenceId: s.client_reference_id ?? null,
    };
  } catch (err) {
    ctx.log.error("Failed to retrieve checkout session", err as Error);
    return fail("stripe_error");
  }
}

// --- public config -----------------------------------------------------------------
async function handleConfig(_routeCtx: SandboxedRouteContext, ctx: PluginContext) {
  const cfg = await loadSettings(ctx);
  return {
    ok: true,
    publishableKey: cfg.publishableKey,
    currency: cfg.currency,
    collections: cfg.mappings.map((m) => m.collection),
    successPath: cfg.successPath,
    cancelPath: cfg.cancelPath,
  };
}

// --- payment records ---------------------------------------------------------------
export interface PaymentRecord {
  objectType: string;
  status: string;
  amount: number | null;
  currency: string | null;
  email: string | null;
  customerName: string | null;
  description: string | null;
  mode: string | null;
  paymentIntentId: string | null;
  subscriptionId: string | null;
  items: string | null;
  refundedAmount: number | null;
  lastEventType: string;
  lastEventId: string;
  stripeCreatedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

async function upsertPayment(
  ctx: PluginContext,
  id: string,
  patch: Partial<PaymentRecord>,
): Promise<PaymentRecord> {
  const store = ctx.storage.payments!;
  const existing = (await store.get(id)) as PaymentRecord | null;
  const now = new Date().toISOString();
  const record: PaymentRecord = {
    objectType: "",
    status: "",
    amount: null,
    currency: null,
    email: null,
    customerName: null,
    description: null,
    mode: null,
    paymentIntentId: null,
    subscriptionId: null,
    items: null,
    refundedAmount: null,
    lastEventType: "",
    lastEventId: "",
    stripeCreatedAt: null,
    ...(existing ?? {}),
    ...patch,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };
  await store.put(id, record);
  return record;
}

/**
 * Field values for an order entry — exactly the documented field contract
 * (see README). No `status`: it is a reserved slug, and EmDash 1.8+ refuses
 * it in plugin content writes, so entries are created as drafts.
 * (exported for tests)
 */
export function orderEntryData(recordId: string, record: PaymentRecord): Record<string, unknown> {
  return {
    title: `Order ${recordId.slice(-8).toUpperCase()}`,
    stripeId: recordId,
    paymentIntentId: record.paymentIntentId ?? "",
    amount: record.amount ?? 0,
    currency: record.currency ?? "",
    email: record.email ?? "",
    customerName: record.customerName ?? "",
    items: record.items ?? "",
  };
}

/**
 * Optionally mirror a paid record as a CMS order entry (setting: "Orders
 * collection"). The collection must define the documented field contract —
 * see README. Deduplicated via a KV marker so `checkout.session.completed`
 * and `checkout.session.async_payment_succeeded` don't create two orders.
 * (exported for tests)
 */
export async function maybeCreateOrder(
  ctx: PluginContext,
  cfg: Settings,
  recordId: string,
  record: PaymentRecord,
): Promise<void> {
  if (!cfg.ordersCollection || record.status !== "paid") return;
  if (!ctx.content?.create) {
    ctx.log.warn("Orders collection is configured but the content:write capability is unavailable");
    return;
  }
  const markerKey = `state:order:${recordId}`;
  if (await ctx.kv.get(markerKey)) return;
  try {
    const entry = await ctx.content.create(
      cfg.ordersCollection,
      orderEntryData(recordId, record),
    );
    await ctx.kv.set(markerKey, { entryId: entry.id, at: new Date().toISOString() });
  } catch (err) {
    ctx.log.error(
      `Failed to create an order entry in "${cfg.ordersCollection}" — does the collection exist with the documented fields?`,
      err as Error,
    );
  }
}

/**
 * Forward a verified event to the host URL as an HMAC-signed POST. Returns
 * true when delivered (2xx) or when forwarding is disabled, false on any
 * failure — the caller then refuses the Stripe delivery so the event is
 * retried rather than lost (hosts fulfill orders from these forwards).
 */
async function forwardEvent(ctx: PluginContext, cfg: Settings, event: Stripe.Event): Promise<boolean> {
  if (!cfg.forwardUrl || !cfg.forwardSecret) return true;
  // Cloudflare blocks a Worker from fetching its own hostname, and the usual
  // forward target is a route on the host Worker itself — a self service
  // binding (the forwardBinding setting) is the loopback path in that case.
  let doFetch = fetch;
  if (cfg.forwardBinding) {
    const bound = (cfEnv as unknown as Record<string, unknown>)[cfg.forwardBinding] as
      | { fetch?: typeof fetch }
      | undefined;
    if (typeof bound?.fetch !== "function") {
      ctx.log.error(
        `Forward binding "${cfg.forwardBinding}" is not a service binding on the host Worker — check wrangler.jsonc "services"`,
      );
      return false;
    }
    doFetch = bound.fetch.bind(bound) as typeof fetch;
  }
  try {
    const body = JSON.stringify(event);
    const t = Math.floor(Date.now() / 1000);
    const signature = await hmacSha256Hex(cfg.forwardSecret, `${t}.${body}`);
    const res = await doFetch(cfg.forwardUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-emdash-stripe-signature": `t=${t},v1=${signature}`,
      },
      body,
    });
    if (!res.ok) {
      ctx.log.warn(`Event forward returned HTTP ${res.status}`, { eventId: event.id });
      return false;
    }
    return true;
  } catch (err) {
    ctx.log.error("Event forward failed", err as Error);
    return false;
  }
}

/**
 * Amount per billing period across all subscription items, or null when an
 * item has no fixed unit amount (e.g. tiered/metered) or currencies differ.
 * (exported for tests)
 */
export function subscriptionAmount(sub: Stripe.Subscription): number | null {
  const items = sub.items?.data ?? [];
  if (items.length === 0) return null;
  const currency = items[0]!.price?.currency;
  let total = 0;
  for (const item of items) {
    const unit = item.price?.unit_amount;
    if (unit == null || item.price?.currency !== currency) return null;
    total += unit * (item.quantity ?? 1);
  }
  return total;
}

/**
 * Event payloads arrive in one of two API versions: signature-verified
 * deliveries are rendered in the webhook endpoint's API version, re-fetched
 * ones (no signing secret) in the account's default version. Shapes that
 * moved between versions are therefore read defensively below.
 */
async function processEvent(ctx: PluginContext, cfg: Settings, event: Stripe.Event): Promise<void> {
  const type = event.type;

  if (type.startsWith("checkout.session.")) {
    const s = event.data.object as Stripe.Checkout.Session;
    let status: string;
    if (type === "checkout.session.completed") {
      status = s.payment_status !== "unpaid" ? "paid" : "pending";
    } else if (type === "checkout.session.async_payment_succeeded") status = "paid";
    else if (type === "checkout.session.async_payment_failed") status = "failed";
    else if (type === "checkout.session.expired") status = "expired";
    else return;

    const piId = typeof s.payment_intent === "string" ? s.payment_intent : (s.payment_intent?.id ?? null);
    const record = await upsertPayment(ctx, s.id, {
      objectType: "checkout_session",
      status,
      amount: s.amount_total,
      currency: s.currency,
      email: s.customer_details?.email ?? s.customer_email ?? null,
      customerName: s.customer_details?.name ?? null,
      description: s.metadata?.emdash_desc ?? null,
      mode: s.mode,
      paymentIntentId: piId,
      items: s.metadata?.emdash_items ?? null,
      stripeCreatedAt: new Date(s.created * 1000).toISOString(),
      lastEventType: type,
      lastEventId: event.id,
    });
    // Alias so charge.refunded (which only knows the PI) can find this record.
    if (piId) await ctx.kv.set(`state:pi:${piId}`, s.id);
    if (s.metadata?.source === METADATA_SOURCE) await maybeCreateOrder(ctx, cfg, s.id, record);
    return;
  }

  if (type === "payment_intent.succeeded" || type === "payment_intent.payment_failed") {
    const pi = event.data.object as Stripe.PaymentIntent;
    // Only PIs created by this plugin's payment-intent route: PIs behind a
    // Checkout Session are recorded via their session events instead.
    if (pi.metadata?.source !== METADATA_SOURCE) return;
    const status = type === "payment_intent.succeeded" ? "paid" : "failed";
    const record = await upsertPayment(ctx, pi.id, {
      objectType: "payment_intent",
      status,
      amount: pi.amount,
      currency: pi.currency,
      email: pi.receipt_email ?? null,
      customerName: pi.shipping?.name ?? null,
      description: pi.description ?? pi.metadata?.emdash_desc ?? null,
      mode: "payment",
      paymentIntentId: pi.id,
      items: pi.metadata?.emdash_items ?? null,
      stripeCreatedAt: new Date(pi.created * 1000).toISOString(),
      lastEventType: type,
      lastEventId: event.id,
    });
    await maybeCreateOrder(ctx, cfg, pi.id, record);
    return;
  }

  if (type === "charge.refunded") {
    const ch = event.data.object as Stripe.Charge;
    const piId = typeof ch.payment_intent === "string" ? ch.payment_intent : (ch.payment_intent?.id ?? null);
    if (!piId) return;
    const recordId = (await ctx.kv.get<string>(`state:pi:${piId}`)) ?? piId;
    const existing = (await ctx.storage.payments!.get(recordId)) as PaymentRecord | null;
    await upsertPayment(ctx, recordId, {
      status: ch.refunded ? "refunded" : "partially_refunded",
      refundedAmount: ch.amount_refunded,
      ...(existing
        ? {}
        : {
            objectType: "payment_intent",
            amount: ch.amount,
            currency: ch.currency,
            email: ch.billing_details?.email ?? null,
            customerName: ch.billing_details?.name ?? null,
            description: ch.description ?? null,
            paymentIntentId: piId,
            stripeCreatedAt: new Date(ch.created * 1000).toISOString(),
          }),
      lastEventType: type,
      lastEventId: event.id,
    });
    return;
  }

  if (type.startsWith("customer.subscription.")) {
    if (
      type !== "customer.subscription.created" &&
      type !== "customer.subscription.updated" &&
      type !== "customer.subscription.deleted"
    ) {
      return;
    }
    const sub = event.data.object as Stripe.Subscription;
    const item = sub.items?.data?.[0];
    await upsertPayment(ctx, sub.id, {
      objectType: "subscription",
      status: type === "customer.subscription.deleted" ? "canceled" : sub.status,
      amount: subscriptionAmount(sub),
      currency: sub.currency ?? item?.price?.currency ?? null,
      description: sub.metadata?.emdash_desc ?? item?.price?.nickname ?? null,
      mode: "subscription",
      subscriptionId: sub.id,
      items: sub.metadata?.emdash_items ?? null,
      stripeCreatedAt: new Date(sub.created * 1000).toISOString(),
      lastEventType: type,
      lastEventId: event.id,
    });
    return;
  }

  if (type === "invoice.paid" || type === "invoice.payment_failed") {
    const inv = event.data.object as Stripe.Invoice;
    if (!inv.id) return;
    // The subscription reference moved from `invoice.subscription` to
    // `invoice.parent.subscription_details.subscription` in newer Stripe API
    // versions; read both shapes defensively.
    const invLoose = inv as unknown as Record<string, unknown>;
    let subscriptionId: string | null =
      typeof invLoose.subscription === "string" ? invLoose.subscription : null;
    if (!subscriptionId) {
      const parent = invLoose.parent as Record<string, unknown> | null | undefined;
      const details = parent?.subscription_details as Record<string, unknown> | undefined;
      if (details && typeof details.subscription === "string") {
        subscriptionId = details.subscription;
      }
    }
    await upsertPayment(ctx, inv.id, {
      objectType: "invoice",
      status: type === "invoice.paid" ? "paid" : "failed",
      amount: inv.amount_paid || inv.amount_due || null,
      currency: inv.currency ?? null,
      email: inv.customer_email ?? null,
      customerName: inv.customer_name ?? null,
      subscriptionId,
      stripeCreatedAt: new Date(inv.created * 1000).toISOString(),
      lastEventType: type,
      lastEventId: event.id,
    });
    return;
  }
  // Any other event type: verified and forwarded, but not recorded.
}

// --- webhook -------------------------------------------------------------------
/**
 * Raw JSON response for the webhook route (`response: "raw"`). The status is
 * what Stripe acts on: only 2xx acknowledges a delivery. Thrown errors still
 * surface as HTTP 500, which Stripe retries.
 */
function webhookReply(status: number, body: Record<string, unknown>) {
  return pluginResponse({
    status,
    headers: { "content-type": "application/json" },
    body: { kind: "text", value: JSON.stringify(body) },
  });
}

/**
 * Read a declared request header. Sandboxed-style route contexts carry a
 * plain record with lowercase keys; a real `Headers` object is handled too.
 */
function headerValue(headers: unknown, name: string): string | undefined {
  if (!headers || typeof headers !== "object") return undefined;
  const v =
    typeof (headers as Headers).get === "function"
      ? (headers as Headers).get(name)
      : (headers as Record<string, unknown>)[name];
  return typeof v === "string" && v ? v : undefined;
}

/** (exported for tests) */
export async function handleWebhook(routeCtx: SandboxedRouteContext, ctx: PluginContext) {
  const cfg = await loadSettings(ctx);
  if (!cfg.secretKey) return webhookReply(200, { received: false, error: "not_configured" });
  const raw = typeof routeCtx.input === "string" ? routeCtx.input : "";
  const stripe = getStripe(cfg.secretKey);

  let event: Stripe.Event;
  let dedupKey: string;
  if (cfg.webhookSecret) {
    // Signature path: the payload itself is trusted once verified.
    const signature = headerValue(routeCtx.request.headers, "stripe-signature");
    if (!signature) return webhookReply(400, { received: false, error: "missing_signature" });
    try {
      event = await constructWebhookEvent(stripe, raw, signature, cfg.webhookSecret);
    } catch (err) {
      ctx.log.warn("Webhook signature verification failed", { message: (err as Error).message });
      return webhookReply(400, { received: false, error: "invalid_signature" });
    }
    dedupKey = `state:evt:${event.id}`;
    if (await ctx.kv.get(dedupKey)) return webhookReply(200, { received: true, duplicate: true });
  } else {
    // Fallback path (no signing secret): the body is only a hint naming an
    // event, which is re-fetched from the Stripe API.
    let id = "";
    try {
      const parsed: unknown = JSON.parse(raw);
      const v = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>).id : undefined;
      if (typeof v === "string") id = v;
    } catch {
      // fall through to the shape check
    }
    if (!EVENT_ID_RE.test(id)) return webhookReply(200, { received: false, error: "invalid_event" });

    dedupKey = `state:evt:${id}`;
    if (await ctx.kv.get(dedupKey)) return webhookReply(200, { received: true, duplicate: true });
    try {
      event = await stripe.events.retrieve(id);
    } catch (err) {
      // Unknown to Stripe (forged, wrong account, or live/test mismatch) or a
      // transient API failure. Throw so the delivery is not acknowledged and
      // Stripe retries genuine events later.
      ctx.log.warn(`Webhook event ${id} could not be verified against the Stripe API`, {
        message: (err as Error).message,
      });
      throw new Error("event_verification_failed");
    }
  }

  await processEvent(ctx, cfg, event);
  // The dedup marker is set only after a successful forward: on forward
  // failure the delivery is not acknowledged, so Stripe retries and the
  // retry re-processes (idempotent upserts) and re-forwards the event.
  if (!(await forwardEvent(ctx, cfg, event))) throw new Error("event_forward_failed");
  await ctx.kv.set(dedupKey, { type: event.type, at: new Date().toISOString() });
  return webhookReply(200, { received: true, type: event.type });
}

/**
 * Attach a localized human-readable `message` (from the Language setting) to
 * failure responses. The machine `error` code is the stable contract; the
 * message saves hosts from maintaining their own code→copy table. The webhook
 * route stays unwrapped — its consumer is Stripe, not a person.
 */
function localized(
  handler: (routeCtx: SandboxedRouteContext, ctx: PluginContext) => Promise<unknown>,
) {
  return async (routeCtx: SandboxedRouteContext, ctx: PluginContext): Promise<unknown> => {
    const result = await handler(routeCtx, ctx);
    if (result && typeof result === "object" && (result as { ok?: unknown }).ok === false) {
      const code = (result as { error?: unknown }).error;
      if (typeof code === "string") {
        const errors = getLocale(normalizeLang(await getStr(ctx, K.language, DEFAULT_LANG))).errors;
        const table: Record<string, string> = { ...errors };
        return { ...result, message: table[code] ?? errors.default };
      }
    }
    return result;
  };
}

export default {
  routes: {
    checkout: { public: true, handler: localized(handleCheckout) },
    "payment-intent": { public: true, handler: localized(handlePaymentIntent) },
    subscription: { public: true, handler: localized(handleSubscription) },
    session: { public: true, handler: localized(handleSession) },
    config: { public: true, handler: handleConfig },
    // Raw text body + the signature header so Stripe signatures can be
    // verified; raw response so a bad signature can answer HTTP 400.
    webhook: {
      public: true,
      methods: ["POST"],
      request: { body: "text", headers: ["stripe-signature"] },
      response: "raw",
      handler: handleWebhook,
    },
    admin: { handler: handleAdmin },
  },
} satisfies SandboxedPlugin;
