// Spare's request signature and its ES256 check (Phase 5 slice 5C; Spare's
// docs, quickstart/request-signing; Phase 5 plan F10). Spare signs nothing we
// send unless we do: every write that moves money or makes a consent carries
// `x-signature`, a detached ES256 JWS over the body in Spare's canonical form,
// made with our EC P-256 key (Key Vault holds it from slice 5F). Spare
// recomputes the canonical form from the body it got, so ours must match its
// reference serializer byte for byte:
// - single-line JSON;
// - a property whose value is null or undefined is left out, at every level;
// - every object's keys sorted with `localeCompare`, at every level;
// - arrays keep their order.
// The same ES256 check verifies Spare's webhooks (spare-events.ts), whose
// JWTs carry the signature as raw R‖S (64 bytes), never DER.
import { type KeyObject, sign, verify } from 'node:crypto';

/**
 * Spare's reference sorts keys with `localeCompare` in its own runtime's
 * locale. The locale is pinned here, so the order doesn't move with the
 * machine's language setting; for the ASCII keys Spare's bodies use, every
 * English locale sorts the same (case-insensitively first: `a`, `A`, `b`).
 */
const KEY_ORDER = new Intl.Collator('en');

/** The header every detached signature carries: ES256 and nothing else (Spare's guide). */
const SIGNATURE_HEADER = Buffer.from('{"alg":"ES256"}', 'utf8').toString('base64url');

/** A P-256 signature as JWS carries it: R and S, 32 bytes each. */
const ES256_SIGNATURE_BYTES = 64;

/** The value as Spare's reference serializer rebuilds it: nulls dropped from objects, keys sorted, arrays kept. */
function canonicalValue(value: unknown): unknown {
  if (Array.isArray(value))
    return value.map((item: unknown) => (typeof item === 'object' ? canonicalValue(item) : item));
  if (value === null || typeof value !== 'object') return value;
  const entries = Object.entries(value).filter(([, each]) => each !== null && each !== undefined);
  entries.sort(([a], [b]) => KEY_ORDER.compare(a, b));
  return Object.fromEntries(entries.map(([key, each]) => [key, canonicalValue(each)]));
}

/** A request body in Spare's canonical form: what we sign, and what we send as the body. */
export const canonicalBody = (body: object): string => JSON.stringify(canonicalValue(body));

/** Whether a key is an EC P-256 key of the kind named: what ES256 signs and checks with. */
export const isP256Key = (key: KeyObject, type: 'private' | 'public'): boolean =>
  key.type === type && key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1';

/** The detached JWS of a canonical body (`header..signature`): Spare's `x-signature`. */
export function detachedSignature(canonical: string, key: KeyObject): string {
  const payload = Buffer.from(canonical, 'utf8').toString('base64url');
  const signature = sign('sha256', Buffer.from(`${SIGNATURE_HEADER}.${payload}`, 'utf8'), {
    key,
    dsaEncoding: 'ieee-p1363',
  });
  return `${SIGNATURE_HEADER}..${signature.toString('base64url')}`;
}

/** Whether an ES256 signature (raw R‖S) over `signingInput` holds for `key`. */
export function es256Holds(signingInput: string, signature: Buffer, key: KeyObject): boolean {
  if (signature.length !== ES256_SIGNATURE_BYTES) return false;
  return verify('sha256', Buffer.from(signingInput, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, signature);
}
