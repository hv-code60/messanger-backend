/**
 * In-memory control-plane store (spec §11.1/§11.2).
 *
 * This is the MVP stand-in for PostgreSQL + Redis. It intentionally stores only
 * control metadata and already-E2EE ciphertext — never message plaintext or
 * private keys (spec §4.1 trust boundaries). Swap for PostgreSQL/Redis in the
 * persistence phase; the shapes mirror the documented entities.
 */

import { randomUUID } from "node:crypto";

export interface Account {
  accountId: string;
  privateNumber: string; // 10-digit private ID
  displayName?: string;
  status: "active" | "suspended";
  createdAt: number;
}

export interface Device {
  deviceId: string;
  accountId: string;
  keyVersion: number;
  publicBundle: PublicBundleDTO;
  revokedAt?: number;
  createdAt: number;
}

export interface PublicBundleDTO {
  identityKey: string;
  signedPreKey: string;
  signedPreKeySignature: string;
  keyVersion: number;
}

export interface Envelope {
  messageId: string;
  recipientDevice: string;
  ciphertext: string;
  version: number;
  createdAt: number;
  expiresAt: number;
}

const accountsById = new Map<string, Account>();
const accountsByNumber = new Map<string, Account>();
const devicesById = new Map<string, Device>();
const devicesByAccount = new Map<string, Set<string>>();
/** recipientDevice -> queued envelopes (offline ciphertext queue, spec §8). */
const envelopeQueue = new Map<string, Envelope[]>();

/** Generate an abuse-resistant 10-digit private ID (spec §3.1). */
function generatePrivateNumber(): string {
  // First digit 1-9 so the ID is always 10 significant digits.
  const first = 1 + Math.floor(Math.random() * 9);
  let rest = "";
  const buf = new Uint32Array(9);
  crypto.getRandomValues(buf);
  for (let i = 0; i < 9; i++) rest += String(buf[i]! % 10);
  return `${first}${rest}`;
}

export function createAccount(displayName?: string): Account {
  let privateNumber = generatePrivateNumber();
  // Collision-resistant allocation.
  let guard = 0;
  while (accountsByNumber.has(privateNumber)) {
    privateNumber = generatePrivateNumber();
    if (guard++ > 1000) throw new Error("Could not allocate private ID");
  }
  const account: Account = {
    accountId: randomUUID(),
    privateNumber,
    displayName,
    status: "active",
    createdAt: Date.now(),
  };
  accountsById.set(account.accountId, account);
  accountsByNumber.set(account.privateNumber, account);
  return account;
}

export function getAccount(accountId: string): Account | undefined {
  return accountsById.get(accountId);
}

export function getAccountByNumber(privateNumber: string): Account | undefined {
  return accountsByNumber.get(privateNumber);
}

export function enrollDevice(
  accountId: string,
  bundle: PublicBundleDTO,
): Device {
  const device: Device = {
    deviceId: randomUUID(),
    accountId,
    keyVersion: bundle.keyVersion,
    publicBundle: bundle,
    createdAt: Date.now(),
  };
  devicesById.set(device.deviceId, device);
  const set = devicesByAccount.get(accountId) ?? new Set<string>();
  set.add(device.deviceId);
  devicesByAccount.set(accountId, set);
  return device;
}

export function getDevicesForAccount(accountId: string): Device[] {
  const ids = devicesByAccount.get(accountId);
  if (!ids) return [];
  return [...ids]
    .map((id) => devicesById.get(id))
    .filter((d): d is Device => d !== undefined && !d.revokedAt);
}

export function revokeDevice(deviceId: string): boolean {
  const device = devicesById.get(deviceId);
  if (!device) return false;
  device.revokedAt = Date.now();
  return true;
}

export function enqueueEnvelope(env: Envelope): void {
  const q = envelopeQueue.get(env.recipientDevice) ?? [];
  q.push(env);
  envelopeQueue.set(env.recipientDevice, q);
}

export function dequeueEnvelopes(recipientDevice: string): Envelope[] {
  const now = Date.now();
  const q = (envelopeQueue.get(recipientDevice) ?? []).filter(
    (e) => e.expiresAt > now,
  );
  envelopeQueue.set(recipientDevice, q);
  return q;
}

export function ackEnvelope(recipientDevice: string, messageId: string): boolean {
  const q = envelopeQueue.get(recipientDevice);
  if (!q) return false;
  const next = q.filter((e) => e.messageId !== messageId);
  envelopeQueue.set(recipientDevice, next);
  return next.length !== q.length;
}

export function newMessageId(): string {
  return randomUUID();
}
