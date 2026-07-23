/**
 * Public-key bundle verification (backend-local, dependency-free).
 *
 * The backend deliberately contains NO secret-handling cryptography. Its only
 * cryptographic job is to refuse publishing a device bundle whose signed prekey
 * was not actually signed by the claimed identity key (spec §7.2) — a check
 * performed purely over PUBLIC values.
 *
 * The canonical E2EE implementation (key generation, X25519 ECDH, HKDF,
 * AES-GCM, vault wrapping) lives in `frontend/src/lib/crypto/` and is
 * intentionally NOT duplicated here. If you change the bundle shape or the
 * signature scheme, update both this file and `frontend/src/lib/crypto/keys.ts`.
 */

/** Public device bundle as published to the directory. */
export interface PublicBundle {
  /** Ed25519 identity public key (base64url, raw 32 bytes). */
  identityKey: string;
  /** X25519 signed prekey (base64url, raw 32 bytes). */
  signedPreKey: string;
  /** Ed25519 signature over the raw signed prekey bytes (base64url). */
  signedPreKeySignature: string;
  keyVersion: number;
}

function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  return new Uint8Array(Buffer.from(padded, "base64"));
}

function getSubtle(): SubtleCrypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c?.subtle) throw new Error("Web Crypto API unavailable");
  return c.subtle;
}

/**
 * Verify that `bundle.signedPreKey` carries a valid Ed25519 signature from
 * `bundle.identityKey`. Returns false on any malformed input rather than
 * throwing, so callers can treat it as a simple policy check.
 */
export async function verifyBundle(bundle: PublicBundle): Promise<boolean> {
  try {
    if (
      typeof bundle?.identityKey !== "string" ||
      typeof bundle?.signedPreKey !== "string" ||
      typeof bundle?.signedPreKeySignature !== "string"
    ) {
      return false;
    }
    const subtle = getSubtle();
    const key = await subtle.importKey(
      "raw",
      base64UrlToBytes(bundle.identityKey),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await subtle.verify(
      { name: "Ed25519" },
      key,
      base64UrlToBytes(bundle.signedPreKeySignature),
      base64UrlToBytes(bundle.signedPreKey),
    );
  } catch {
    return false;
  }
}
