/**
 * pvt. Messenger control-plane API (spec §11).
 *
 * MVP scope: identity + directory + device enrollment + offline ciphertext
 * queue, all backed by an in-memory store. The server never sees message
 * plaintext or private keys — it only verifies signed public bundles and
 * relays opaque E2EE envelopes (spec §4.1).
 */

import cors from "@fastify/cors";
import { verifyBundle } from "./crypto/verify.ts";
import Fastify from "fastify";

import {
  isDeviceOnline,
  notifyEnvelopeAvailable,
  registerRealtime,
} from "./realtime.ts";
import {
  ackEnvelope,
  createAccount,
  dequeueEnvelopes,
  enqueueEnvelope,
  enrollDevice,
  getAccount,
  getAccountByNumber,
  getDevicesForAccount,
  newMessageId,
  revokeDevice,
  upsertAccount,
  type PublicBundleDTO,
} from "./store.ts";

const IS_PRODUCTION = process.env.NODE_ENV === "production";
const PORT = Number(process.env.PORT ?? 4000);
// Hosting platforms (Render, Fly, Railway) require binding all interfaces;
// locally we stay on loopback so the API is not exposed on the LAN.
const HOST = process.env.HOST ?? (IS_PRODUCTION ? "0.0.0.0" : "127.0.0.1");
const ENVELOPE_TTL_MS = 1000 * 60 * 60 * 24 * 3; // 3 days (spec §8: short TTL)

const app = Fastify({ logger: { level: process.env.LOG_LEVEL ?? "info" } });

// In production the deployed frontend origin(s) must be supplied explicitly
// via WEB_ORIGIN (comma-separated), e.g. https://your-app.vercel.app
await app.register(cors, {
  origin: process.env.WEB_ORIGIN?.split(",").map((o) => o.trim()) ?? [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
  ],
});

await registerRealtime(app);

app.get("/health", async () => ({ status: "ok", ts: Date.now() }));

/**
 * POST /v1/accounts
 *  - New account: `{ displayName }` -> allocate a fresh 10-digit private ID.
 *  - Restore (self-heal after a server restart): `{ accountId, privateNumber,
 *    identityKey, displayName }` -> re-create the SAME account the client
 *    already owns, so its private number never changes (identity-bound).
 */
app.post("/v1/accounts", async (request, reply) => {
  const body = (request.body ?? {}) as {
    displayName?: string;
    accountId?: string;
    privateNumber?: string;
    identityKey?: string;
  };

  if (body.accountId && body.privateNumber && body.identityKey) {
    if (!/^[1-9]\d{9}$/.test(body.privateNumber)) {
      return reply.code(400).send({ error: "invalid privateNumber" });
    }
    try {
      const account = upsertAccount({
        accountId: body.accountId,
        privateNumber: body.privateNumber,
        displayName: body.displayName?.slice(0, 64),
        identityKey: body.identityKey,
      });
      return reply.code(200).send({
        accountId: account.accountId,
        privateNumber: account.privateNumber,
        displayName: account.displayName,
        createdAt: account.createdAt,
        restored: true,
      });
    } catch (err) {
      const code = (err as { statusCode?: number }).statusCode ?? 500;
      return reply.code(code).send({ error: (err as Error).message });
    }
  }

  const account = createAccount(body.displayName?.slice(0, 64));
  return reply.code(201).send({
    accountId: account.accountId,
    privateNumber: account.privateNumber,
    displayName: account.displayName,
    createdAt: account.createdAt,
  });
});

/**
 * POST /v1/devices — enroll (or restore) a device's public bundle.
 * Pass `deviceId` to keep the same device id across server restarts.
 */
app.post("/v1/devices", async (request, reply) => {
  const body = (request.body ?? {}) as {
    accountId?: string;
    bundle?: PublicBundleDTO;
    deviceId?: string;
  };
  if (!body.accountId || !body.bundle) {
    return reply.code(400).send({ error: "accountId and bundle are required" });
  }
  const account = getAccount(body.accountId);
  if (!account) return reply.code(404).send({ error: "account not found" });

  // The directory must only publish bundles whose prekey is signed by the
  // claimed identity key (spec §7.2).
  const valid = await verifyBundle(body.bundle).catch(() => false);
  if (!valid) return reply.code(400).send({ error: "invalid bundle signature" });

  const device = enrollDevice(account.accountId, body.bundle, body.deviceId);
  return reply.code(201).send({
    deviceId: device.deviceId,
    keyVersion: device.keyVersion,
    createdAt: device.createdAt,
  });
});

/** DELETE /v1/devices/:id — revoke a device. */
app.delete<{ Params: { id: string } }>(
  "/v1/devices/:id",
  async (request, reply) => {
    const ok = revokeDevice(request.params.id);
    if (!ok) return reply.code(404).send({ error: "device not found" });
    return reply.code(204).send();
  },
);

/** GET /v1/directory/:privateId — fetch signed public device bundle(s). */
app.get<{ Params: { privateId: string } }>(
  "/v1/directory/:privateId",
  async (request, reply) => {
    const account = getAccountByNumber(request.params.privateId);
    if (!account) return reply.code(404).send({ error: "not found" });
    const devices = getDevicesForAccount(account.accountId);
    if (devices.length === 0) {
      return reply.code(404).send({ error: "no active devices" });
    }
    return reply.send({
      accountId: account.accountId,
      privateNumber: account.privateNumber,
      displayName: account.displayName,
      devices: devices.map((d) => ({
        deviceId: d.deviceId,
        bundle: d.publicBundle,
      })),
    });
  },
);

/**
 * GET /v1/presence/:privateId — coarse availability only (spec §11.4:
 * "short TTL; coarse availability"). No last-seen timestamps are exposed.
 */
app.get<{ Params: { privateId: string } }>(
  "/v1/presence/:privateId",
  async (request, reply) => {
    const account = getAccountByNumber(request.params.privateId);
    if (!account) return reply.code(404).send({ error: "not found" });
    const online = getDevicesForAccount(account.accountId).some((d) =>
      isDeviceOnline(d.deviceId),
    );
    return reply.send({ online });
  },
);

/** POST /v1/envelopes — upload a recipient-targeted E2EE offline envelope. */
app.post("/v1/envelopes", async (request, reply) => {
  const body = (request.body ?? {}) as {
    recipientDevice?: string;
    ciphertext?: string;
    version?: number;
  };
  if (!body.recipientDevice || !body.ciphertext) {
    return reply
      .code(400)
      .send({ error: "recipientDevice and ciphertext are required" });
  }
  if (body.ciphertext.length > 256 * 1024) {
    return reply.code(413).send({ error: "envelope too large" });
  }
  const messageId = newMessageId();
  enqueueEnvelope({
    messageId,
    recipientDevice: body.recipientDevice,
    ciphertext: body.ciphertext,
    version: body.version ?? 1,
    createdAt: Date.now(),
    expiresAt: Date.now() + ENVELOPE_TTL_MS,
  });
  // Live nudge if the recipient device is connected — content-free, the client
  // fetches the ciphertext over REST (spec §11.4).
  const notified = notifyEnvelopeAvailable(body.recipientDevice);
  return reply.code(202).send({ messageId, delivered: notified > 0 });
});

/** GET /v1/envelopes?recipientDevice=... — fetch queued ciphertext. */
app.get<{ Querystring: { recipientDevice?: string } }>(
  "/v1/envelopes",
  async (request, reply) => {
    const recipient = request.query.recipientDevice;
    if (!recipient) {
      return reply.code(400).send({ error: "recipientDevice is required" });
    }
    return reply.send({ envelopes: dequeueEnvelopes(recipient) });
  },
);

/** DELETE /v1/envelopes/:id — acknowledge and delete an envelope. */
app.delete<{
  Params: { id: string };
  Querystring: { recipientDevice?: string };
}>("/v1/envelopes/:id", async (request, reply) => {
  const recipient = request.query.recipientDevice;
  if (!recipient) {
    return reply.code(400).send({ error: "recipientDevice is required" });
  }
  const ok = ackEnvelope(recipient, request.params.id);
  if (!ok) return reply.code(404).send({ error: "envelope not found" });
  return reply.code(204).send();
});

try {
  await app.listen({ port: PORT, host: HOST });
  app.log.info(`pvt. Messenger API listening on http://${HOST}:${PORT}`);
} catch (err) {
  app.log.error(err);
  process.exit(1);
}
