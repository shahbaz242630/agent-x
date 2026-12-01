// What the Spare adapter keeps of its own (Phase 5 slice 5C): the links
// between our IDs and Spare's that Spare can't give back. Spare takes no
// idempotency key and echoes none of our IDs on a debit (plan F1), so the
// adapter remembers, per organisation:
// - `link`: our link ID → Spare's payment request, its hosted page, the
//   consent terms asked for, and which of Spare's creditor accounts in it is
//   which of our payees (Spare's creditor IDs are per payment request, so a
//   payee's own reference has to be ours);
// - `source`: the source's reference → the consent it is on now;
// - `consent`: Spare's consent → its link, its mandate, and the status last
//   seen with when (Spare's consent has no "status changed at");
// - `registration`: our registration ID → how the name check ended, so the
//   same ID again answers the same (BEN-6) without asking Spare twice;
// - `instruction`: our instruction ID → Spare's mandate transaction.
//
// Records hold Spare's IDs, our IDs, the terms asked for and the bank's
// masked name and the hint a registration answered with (what Agent X keeps
// of a payee anyway): never an IBAN or an account number (ADR-014 §3). Each
// body is plain JSON, so slice 5F's table under the tenant wall (D2-1's way)
// takes the same bodies; until then they are kept in memory.
import type { ConsentControls, PayeeNameCheck } from '../../domain/rail.ts';

/**
 * The consent terms a link asked for, as a record keeps them: Spare needs
 * every limit, so none is blank; amounts are decimal digits of minor units,
 * JSON having no bigint.
 */
export interface KeptControls {
  readonly currency: string;
  readonly period: NonNullable<ConsentControls['period']>;
  readonly maxPaymentMinor: string;
  readonly maxPeriodMinor: string;
  readonly maxPeriodPayments: number;
}

export interface SpareLinkBody {
  readonly paymentRequestId: string;
  /** Spare's hosted page the person was sent to: given back if the same link is asked for again. */
  readonly authoriseUrl: string;
  readonly expiresAt: string;
  /** When the consent asked for ends (its `endDate`), for a consent read that gives no expiry. */
  readonly consentEndsAt: string;
  readonly controls: KeptControls;
  /** Each of our payee references in the consent → Spare's creditor account ID for it. */
  readonly creditors: Readonly<Record<string, string>>;
}

interface SpareSourceBody {
  readonly consentId: string;
}

export interface SpareConsentBody {
  readonly linkId: string;
  /** The source the consent is for. */
  readonly externalRef: string;
  /** Spare's mandate under the consent, once Spare has made one: what a debit is scheduled on. */
  readonly mandateId: string | null;
  readonly status: string;
  /** When the adapter first saw `status`: the nearest Spare gives to when it changed. */
  readonly statusSeenAt: string;
}

export type SpareRegistrationBody =
  | {
      readonly kind: 'registered';
      readonly beneficiaryRef: string;
      readonly nameCheck: PayeeNameCheck;
      readonly maskedName: string | null;
      readonly hint: string;
      readonly registeredAt: string;
    }
  | { readonly kind: 'refused'; readonly reason: 'invalid_details' | 'account_blocked' };

export interface SpareInstructionBody {
  readonly transactionId: string;
  readonly paymentRequestId: string;
  readonly amountMinor: string;
  readonly currency: string;
  readonly submittedAt: string;
}

interface Bodies {
  readonly link: SpareLinkBody;
  readonly source: SpareSourceBody;
  readonly consent: SpareConsentBody;
  readonly registration: SpareRegistrationBody;
  readonly instruction: SpareInstructionBody;
}

type Kind = keyof Bodies;

/** The adapter's records, each one organisation's: another organisation's key finds nothing. */
export interface SpareRecords {
  get<K extends Kind>(kind: K, organizationId: string, key: string): Promise<Bodies[K] | undefined>;
  /** Keeps `body` unless one is already kept under that key, and gives the one kept: the first wins. */
  add<K extends Kind>(kind: K, organizationId: string, key: string, body: Bodies[K]): Promise<Bodies[K]>;
  /** Replaces a consent's record: its mandate found, or a new status seen. */
  putConsent(organizationId: string, consentId: string, body: SpareConsentBody): Promise<void>;
  /** Our instruction a mandate transaction is, whichever organisation's: what a webhook naming it means. */
  instructionOfTransaction(transactionId: string): Promise<string | undefined>;
}

/** The records in this process's memory, each body copied in and out as JSON so no caller holds a live one. */
export function createMemorySpareRecords(): SpareRecords {
  const kept = new Map<string, string>();
  const instructions = new Map<string, string>();
  const keyOf = (kind: Kind, organizationId: string, key: string): string =>
    `${kind}\u0000${organizationId}\u0000${key}`;

  return {
    get: <K extends Kind>(kind: K, organizationId: string, key: string) => {
      const json = kept.get(keyOf(kind, organizationId, key));
      return Promise.resolve(json === undefined ? undefined : (JSON.parse(json) as Bodies[K]));
    },
    add: <K extends Kind>(kind: K, organizationId: string, key: string, body: Bodies[K]) => {
      const at = keyOf(kind, organizationId, key);
      const first = kept.get(at);
      if (first !== undefined) return Promise.resolve(JSON.parse(first) as Bodies[K]);
      const json = JSON.stringify(body);
      kept.set(at, json);
      if (kind === 'instruction') instructions.set((body as SpareInstructionBody).transactionId, key);
      return Promise.resolve(JSON.parse(json) as Bodies[K]);
    },
    putConsent: (organizationId, consentId, body) => {
      kept.set(keyOf('consent', organizationId, consentId), JSON.stringify(body));
      return Promise.resolve();
    },
    instructionOfTransaction: (transactionId) => Promise.resolve(instructions.get(transactionId)),
  };
}
