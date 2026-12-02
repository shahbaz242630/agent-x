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
// - `attempt`: our instruction ID → the debit as it was about to be sent
//   (mandate, payee's creditor account, day, amount), kept BEFORE the call to
//   Spare (slice 5D), so an answer lost on the way back can still be matched
//   to the transaction Spare made, and so the same instruction is never sent
//   twice;
// - `instruction`: our instruction ID → Spare's mandate transaction, once
//   known: from Spare's answer, or matched later (`claim`). A transaction is
//   ever one instruction's: a second claim of it is refused.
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

/** A debit as it was about to go to Spare: what a lost answer is matched on (slice 5D). */
export interface SpareAttemptBody {
  readonly mandateId: string;
  readonly creditorAccountId: string;
  /** The UAE day it was scheduled for (`YYYY-MM-DD`). */
  readonly executionDate: string;
  readonly amountMinor: string;
  readonly currency: string;
  readonly paymentRequestId: string;
  readonly startedAt: string;
  /** This attempt's own: the call that kept it is the one that sends it, never a second at once. */
  readonly nonce: string;
  /** Spare's code where it refused before making anything: then nothing can be this attempt's. */
  readonly refusedCode: string | null;
}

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
  readonly attempt: SpareAttemptBody;
  readonly instruction: SpareInstructionBody;
}

type Kind = keyof Bodies;

/** An attempt whose transaction isn't known yet: its answer was lost, or it hasn't come back. */
export interface OpenAttempt {
  readonly instructionId: string;
  readonly attempt: SpareAttemptBody;
}

/** What a claim came to: the instruction's transaction (the first kept, if one was), or the transaction already another's. */
export type Claimed =
  { readonly kind: 'claimed'; readonly instruction: SpareInstructionBody } | { readonly kind: 'taken' };

/** The adapter's records, each one organisation's: another organisation's key finds nothing. */
export interface SpareRecords {
  get<K extends Kind>(kind: K, organizationId: string, key: string): Promise<Bodies[K] | undefined>;
  /** Keeps `body` unless one is already kept under that key, and gives the one kept: the first wins. */
  add<K extends Exclude<Kind, 'instruction'>>(
    kind: K,
    organizationId: string,
    key: string,
    body: Bodies[K],
  ): Promise<Bodies[K]>;
  /**
   * Keeps the instruction's transaction, unless that transaction is already
   * another instruction's (`taken`), in one step: two lookups can never both
   * make one of Spare's debits theirs. An instruction already holding one
   * keeps it: the first wins.
   */
  claim(organizationId: string, instructionId: string, body: SpareInstructionBody): Promise<Claimed>;
  /** Replaces an attempt's record: Spare refused it before making anything. */
  putAttempt(organizationId: string, instructionId: string, body: SpareAttemptBody): Promise<void>;
  /** The organisation's attempts on a mandate with no transaction known yet, none refused. */
  openAttempts(organizationId: string, mandateId: string): Promise<readonly OpenAttempt[]>;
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
    add: <K extends Exclude<Kind, 'instruction'>>(kind: K, organizationId: string, key: string, body: Bodies[K]) => {
      const at = keyOf(kind, organizationId, key);
      const first = kept.get(at);
      if (first !== undefined) return Promise.resolve(JSON.parse(first) as Bodies[K]);
      const json = JSON.stringify(body);
      kept.set(at, json);
      return Promise.resolve(JSON.parse(json) as Bodies[K]);
    },
    // One synchronous step, so no other claim runs between the check and the keep (slice 5F's table: a unique key).
    claim: (organizationId, instructionId, body) => {
      const at = keyOf('instruction', organizationId, instructionId);
      const first = kept.get(at);
      if (first !== undefined) {
        return Promise.resolve({ kind: 'claimed', instruction: JSON.parse(first) as SpareInstructionBody } as const);
      }
      if (instructions.has(body.transactionId)) return Promise.resolve({ kind: 'taken' } as const);
      const json = JSON.stringify(body);
      kept.set(at, json);
      instructions.set(body.transactionId, instructionId);
      return Promise.resolve({ kind: 'claimed', instruction: JSON.parse(json) as SpareInstructionBody } as const);
    },
    openAttempts: (organizationId, mandateId) => {
      const prefix = keyOf('attempt', organizationId, '');
      const found: OpenAttempt[] = [];
      for (const [at, json] of kept) {
        if (!at.startsWith(prefix)) continue;
        const instructionId = at.slice(prefix.length);
        const attempt = JSON.parse(json) as SpareAttemptBody;
        const open = attempt.refusedCode === null && !kept.has(keyOf('instruction', organizationId, instructionId));
        if (attempt.mandateId === mandateId && open) {
          found.push({ instructionId, attempt });
        }
      }
      return Promise.resolve(found);
    },
    putAttempt: (organizationId, instructionId, body) => {
      kept.set(keyOf('attempt', organizationId, instructionId), JSON.stringify(body));
      return Promise.resolve();
    },
    putConsent: (organizationId, consentId, body) => {
      kept.set(keyOf('consent', organizationId, consentId), JSON.stringify(body));
      return Promise.resolve();
    },
    instructionOfTransaction: (transactionId) => Promise.resolve(instructions.get(transactionId)),
  };
}
