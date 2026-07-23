/**
 * Realtime WebSocket layer (spec §11.4).
 *
 * Carries presence + delivery notifications. Deliberately content-free: the
 * server tells a device "you have mail" (`envelope.available`) and the client
 * fetches the opaque ciphertext over REST. No sender, body or routing detail is
 * ever put in a notification (spec §8.2, §16 metadata leakage).
 *
 * Kept as a self-contained module so it can be extracted into its own
 * `apps/realtime` service (backed by Redis pub/sub) when horizontal scaling is
 * needed — see spec §4.2. Today it runs in-process with an in-memory registry.
 */

import type { FastifyInstance } from "fastify";

type Socket = {
  send: (data: string) => void;
  close: () => void;
  readyState: number;
  on: (event: string, cb: (...args: unknown[]) => void) => void;
  ping?: () => void;
};

const OPEN = 1;
const HEARTBEAT_MS = 30_000;

/** deviceId -> live sockets (a device may briefly have >1 during reconnect). */
const connections = new Map<string, Set<Socket>>();
/** socket -> liveness flag for the heartbeat sweep. */
const alive = new WeakMap<Socket, boolean>();

function addConnection(deviceId: string, socket: Socket): void {
  const set = connections.get(deviceId) ?? new Set<Socket>();
  set.add(socket);
  connections.set(deviceId, set);
}

function removeConnection(deviceId: string, socket: Socket): void {
  const set = connections.get(deviceId);
  if (!set) return;
  set.delete(socket);
  if (set.size === 0) connections.delete(deviceId);
}

export function isDeviceOnline(deviceId: string): boolean {
  const set = connections.get(deviceId);
  if (!set) return false;
  for (const s of set) if (s.readyState === OPEN) return true;
  return false;
}

function send(deviceId: string, payload: Record<string, unknown>): number {
  const set = connections.get(deviceId);
  if (!set) return 0;
  const data = JSON.stringify(payload);
  let delivered = 0;
  for (const socket of set) {
    if (socket.readyState !== OPEN) continue;
    try {
      socket.send(data);
      delivered += 1;
    } catch {
      /* socket is going away; the close handler will clean it up */
    }
  }
  return delivered;
}

/**
 * Tell a device that ciphertext is waiting. Payload carries no sender/body —
 * only an opaque signal to go fetch (spec §11.4).
 */
export function notifyEnvelopeAvailable(deviceId: string): number {
  return send(deviceId, { type: "envelope.available", at: Date.now() });
}

export async function registerRealtime(app: FastifyInstance): Promise<void> {
  const websocket = (await import("@fastify/websocket")).default;
  await app.register(websocket, {
    options: { maxPayload: 256 * 1024 },
  });

  app.get<{ Querystring: { deviceId?: string } }>(
    "/v1/realtime",
    { websocket: true },
    (socket: Socket, request) => {
      const deviceId = request.query.deviceId;
      // MVP auth: the client asserts its deviceId. This must become a signed
      // session/device-bound token before production (spec §7.3 session theft).
      if (!deviceId) {
        socket.send(
          JSON.stringify({ type: "error", reason: "deviceId required" }),
        );
        socket.close();
        return;
      }

      addConnection(deviceId, socket);
      alive.set(socket, true);
      socket.send(JSON.stringify({ type: "hello", deviceId }));

      socket.on("message", (raw: unknown) => {
        let msg: { type?: string };
        try {
          msg = JSON.parse(String(raw)) as { type?: string };
        } catch {
          return;
        }
        // Short-TTL presence heartbeat; keeps the connection marked live.
        if (msg.type === "presence.lease") {
          alive.set(socket, true);
          socket.send(JSON.stringify({ type: "presence.ack", at: Date.now() }));
        }
      });

      socket.on("pong", () => alive.set(socket, true));
      socket.on("close", () => removeConnection(deviceId, socket));
      socket.on("error", () => removeConnection(deviceId, socket));
    },
  );

  // Drop sockets that stopped answering, so presence does not go stale.
  const sweep = setInterval(() => {
    for (const [deviceId, set] of connections) {
      for (const socket of set) {
        if (alive.get(socket) === false) {
          try {
            socket.close();
          } catch {
            /* already gone */
          }
          removeConnection(deviceId, socket);
          continue;
        }
        alive.set(socket, false);
        socket.ping?.();
      }
    }
  }, HEARTBEAT_MS);

  app.addHook("onClose", async () => clearInterval(sweep));
}
