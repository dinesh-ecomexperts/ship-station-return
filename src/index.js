/**
 * Cloudflare Worker
 * ShipStation LABEL_CREATED_V2 webhook  ->  Finale restock
 *
 * Deployed URL (after `wrangler deploy`):
 *   https://<worker>.<subdomain>.workers.dev/
 * Register THAT url as the LABEL_CREATED_V2 webhook in ShipStation.
 *
 * Differences from a Node/Express app (why this is the "rewrite"):
 *   - Entry point is `export default { fetch(request, env, ctx) }`, not app.listen.
 *   - Secrets/config come from `env`, not process.env.
 *   - Idempotency uses Workers KV (env.RETURNS), not Redis.
 *   - Signature check uses Web Crypto (crypto.subtle), not Node's crypto.
 *   - `ctx.waitUntil()` lets us ack ShipStation fast, then finish the work.
 *
 * Still to confirm against a LIVE captured payload (ShipStation V2 is early-release):
 *   extractLabelRef(), isReturnLabel(), fetchReturnLineItems() field names,
 *   and the signature header names + JWKS location.
 */

const SS_BASE = "https://api.shipstation.com/v2";
const FINALE_BASE = "https://app.finaleinventory.com";

// Map ShipStation SKUs -> Finale product path, and pick the returns facility.
// Fill these with real Finale ids.
const FACILITY_BY_LOCATION = { DEFAULT: "/api/facility/100001" };
const PRODUCT_URL_BY_SKU = {
  // "SKU-123": "/api/product/100000",
};

export default {
  async fetch(request, env, ctx) {
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405 });
    }

    // Raw body first — signature must be checked on exact bytes.
    const rawBody = await request.text();

    // Verify signature unless explicitly disabled for testing.
    if (env.VERIFY_SIGNATURE !== "false") {
      let ok = false;
      try {
        ok = await verifySignature(request, rawBody, env);
      } catch (e) {
        console.error("sig verify error", e);
      }
      if (!ok) return new Response("Not Found", { status: 404 });
    }

    let body;
    try {
      body = JSON.parse(rawBody);
    } catch {
      return new Response("Bad Request", { status: 400 });
    }

    // Ack immediately; finish processing in the background.
    ctx.waitUntil(processReturn(body, env));
    return new Response(JSON.stringify({ received: true }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  },
};

async function processReturn(body, env) {
  try {
    const ref = extractLabelRef(body);
    if (!ref) return;

    const label = await fetchLabel(ref, env);
    if (!isReturnLabel(label)) return; // ignore outbound shipping labels

    const key = `return:${label.label_id}`;
    const seen = await env.RETURNS.get(key);
    if (seen) return; // already processed
    // Mark first so concurrent redeliveries don't both proceed.
    await env.RETURNS.put(key, String(Date.now()), { expirationTtl: 60 * 60 * 24 * 30 });

    const items = await fetchReturnLineItems(label, env);
    if (items.length) await finaleRestock(items, env);
    console.log(`Restocked ${items.length} SKU(s) for ${label.label_id}`);
  } catch (e) {
    console.error("return->finale failed", e);
    // Allow a later retry by clearing the marker.
    try {
      const ref = extractLabelRef(body);
      if (ref) await env.RETURNS.delete(`return:${ref}`);
    } catch {}
  }
}

/* ---------------- ShipStation adapters (confirm against live payload) ------- */
function extractLabelRef(body) {
  return body.label_id || (body.data && body.data.label_id) || body.resource_url || null;
}
async function fetchLabel(ref, env) {
  const url = String(ref).startsWith("http") ? ref : `${SS_BASE}/labels/${ref}`;
  const r = await fetch(url, { headers: { "API-Key": env.SS_API_KEY } });
  if (!r.ok) throw new Error(`ShipStation label ${r.status}`);
  return r.json();
}
function isReturnLabel(label) {
  return label.is_return_label === true; // confirm field name
}
async function fetchReturnLineItems(label, env) {
  const r = await fetch(`${SS_BASE}/shipments/${label.shipment_id}`, {
    headers: { "API-Key": env.SS_API_KEY },
  });
  if (!r.ok) throw new Error(`ShipStation shipment ${r.status}`);
  const s = await r.json();
  return (s.items || []).map((it) => ({ sku: it.sku, quantity: it.quantity }));
}

/* ---------------- Finale (Basic auth: base64(key:secret)) ------------------- */
function finaleAuthHeader(env) {
  const raw = `${env.FINALE_API_KEY}:${env.FINALE_API_SECRET}`;
  return "Basic " + btoa(raw);
}
function variantDate() {
  const d = new Date();
  d.setUTCHours(19, 0, 0, 0);
  return d.toISOString().replace("Z", "");
}
async function finaleRestock(items, env, locationKey = "DEFAULT") {
  const account = env.FINALE_ACCOUNT;
  const facilityUrl = `/${account}` + FACILITY_BY_LOCATION[locationKey];
  const list = items.map((it) => {
    const path = PRODUCT_URL_BY_SKU[it.sku];
    if (!path) throw new Error(`No Finale product mapped for SKU ${it.sku}`);
    return {
      productUrl: `/${account}${path}`,
      facilityUrl,
      quantityOnHandVar: it.quantity, // positive => restock
    };
  });
  const r = await fetch(`${FINALE_BASE}/${account}/api/inventoryvariance`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: finaleAuthHeader(env),
    },
    body: JSON.stringify({
      physicalInventoryDate: variantDate(),
      statusId: "PHSCL_INV_COMMITTED",
      physicalInventoryTypeId: "FACILITY",
      facilityUrl,
      inventoryItemVarianceList: list,
    }),
  });
  if (!r.ok) throw new Error(`Finale variance ${r.status}: ${await r.text()}`);
  return r.json();
}

/* ---------------- Signature verification (Web Crypto) ----------------------- */
// ShipStation/ShipEngine sign with RSA-SHA256 over `${timestamp}.${body}`.
// You fetch their public keys (JWKS), pick the one matching the key-id header,
// and verify. JWKS is cached in KV so we don't refetch on every request.
async function verifySignature(request, rawBody, env) {
  const keyId = request.headers.get("x-shipengine-rsa-sha256-key-id");
  const signature = request.headers.get("x-shipengine-rsa-sha256-signature");
  const timestamp = request.headers.get("x-shipengine-rsa-sha256-timestamp");
  if (!keyId || !signature) return false;

  const jwk = await getPublicJwk(keyId, env);
  if (!jwk) return false;

  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const data = new TextEncoder().encode(`${timestamp}.${rawBody}`);
  const sigBytes = Uint8Array.from(atob(signature), (c) => c.charCodeAt(0));
  return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigBytes, data);
}

async function getPublicJwk(keyId, env) {
  // Cache in KV to avoid refetching the key set on every webhook.
  const cacheKey = `jwk:${keyId}`;
  const cached = await env.RETURNS.get(cacheKey);
  if (cached) return JSON.parse(cached);

  // TODO: confirm ShipStation's JWKS URL for your account, then enable:
  // const res = await fetch("https://api.shipstation.com/v2/.well-known/jwks.json");
  // const { keys } = await res.json();
  // const jwk = keys.find((k) => k.kid === keyId);
  // if (jwk) await env.RETURNS.put(cacheKey, JSON.stringify(jwk), { expirationTtl: 86400 });
  // return jwk || null;
  throw new Error("Set the JWKS URL in getPublicJwk before enabling verification");
}
