// The payment side of the partner's adapter (PRD §6, §6.2; ADR-007 §8–§11;
// ADR-014 §1–§2; rail map §3–§4; Phase 4 B2): Agent X hands the licensed
// partner a policy-approved payment intent, and reads back how it stands. The
// partner executes; Agent X never claims to (ADR-014 §1).
//
// - `submitApprovedIntent`: where the partner takes an idempotency key
//   (`RailCapabilities.idempotentSubmission`), our instruction ID is it (≤ 40
//   characters, no spaces: a UUID fits), so the same intent submitted again
//   inside the partner's window answers as the first did and never makes a
//   second payment (BR-14). A partner without one (Spare, plan F1) never sees
//   the same intent twice: Agent X never resends either way (ADR-007 §10),
//   and the unknown outcome is found by other means (Phase 5 slice 5D). It
//   answers accepted (the partner's instruction, as it stands), or refused
//   with the partner's positive proof that no payment was made (a 4xx that
//   creates nothing: `FAILED` alone, ADR-007 §9, §11). Anything else (a timeout, no answer, 409, 429, 5xx) throws
//   RailUnavailable: the outcome is unknown, and the caller never resends; it
//   looks the payment up by our instruction ID, then by its status (rail map
//   §4).
// - `getExecution`: the payment by our instruction ID (the rail's lookup by
//   key), or `not_found`. A "not found" never proves non-acceptance (ADR-007
//   §11): the caller keeps the payment UNKNOWN. Asked with the partner's own
//   ID for the payment that two admins marked it paid by (LP11), the adapter
//   reads that one: claimed for the instruction where the partner can't tell
//   by key (Spare), so a look-alike is no longer in doubt; `ref_mismatch`
//   where the partner's payment named isn't this one.
//
// The partner's own status is kept as it said it (`providerStatus`, PRD §6.2),
// and its adapter maps it to the rail-neutral `state` with its own status map
// (rail map §4; the UAE standard's is uae-payment-status.ts): each partner's
// words stay in its adapter, so moving to another partner touches no other
// module (partner S225, plug and play). Whatever an adapter says,
// `paymentStateOf` never reads a FAILED without the partner's proof that the
// business's account was never debited (STA-4): that one is UNKNOWN.

/** The rail-neutral state a partner's status maps to (PRD §4.3): the transaction's machine decides the rest. */
export type PaymentState = 'PROCESSING' | 'SUCCEEDED' | 'FAILED' | 'UNKNOWN';

/**
 * A policy-approved payment intent, as Agent X hands it to the partner
 * (ADR-014 §1): every field from records Agent X verified at the hand-off,
 * none from the agent's request but the amount and order it asked for.
 */
export interface ApprovedPaymentIntent {
  readonly organizationId: string;
  /** Ours, made before the call and kept (ADR-007 §7): the partner's idempotency key and correlation reference. */
  readonly instructionId: string;
  /** The partner's consent the business approved at its bank (PRD §6.2 `accountConsentId`). */
  readonly accountConsentId: string;
  /** The supplier's payee, from its verified version (PRD §6 "never from the request payload"). */
  readonly beneficiaryRef: string;
  /** Minor units of `currency` (ADR-006): a bounded whole number, never a float. */
  readonly amountMinor: bigint;
  readonly currency: string;
  /** The rail's payment reference (1–35 characters of its set, rail map §5), made at hand-off. */
  readonly paymentReference: string;
  /**
   * The paying organisation's trade licence number as it stands at hand-off (5B3c; plan F6, P5-6): v2.2 of the
   * standard carries it on every payment under a long-lived consent. Null for none set; left out by a caller that
   * has none to give (an adapter's own tests).
   */
  readonly payerTradeLicence?: string | null;
}

/** The payment as the partner holds it now, normalised: its own words kept for evidence (PRD §6.2). */
export interface PaymentExecution {
  readonly organizationId: string;
  readonly instructionId: string;
  /** The partner's reference for its instruction (PRD §6.2 `paymentInstructionRef`). */
  readonly paymentInstructionRef: string;
  /** The partner's own word for the payment's status, as it gave it (PRD §6.2), kept for evidence. */
  readonly providerStatus: string;
  /** What the partner's status means, by its adapter's own status map (rail map §4). */
  readonly state: PaymentState;
  /** The rail the partner says carried it, in its own words (`AANI`, `FTS`, `LFI` on the UAE standard), or null. */
  readonly rail: string | null;
  /** The reject code the partner gave, as it gave it (an `AANI.` code on this rail), or null. */
  readonly rejectCode: string | null;
  /**
   * Whether the partner has proved the business's account was never debited
   * (STA-4, or a reject code that proves it). Only a `Rejected` can carry it;
   * the adapter decides it from the partner's own answer, never the caller.
   */
  readonly noDebitProven: boolean;
  /** When the partner says the status last changed (PRD §6.2 `regulatedEventTimestamp`). */
  readonly statusChangedAt: Date;
  readonly amountMinor: bigint;
  readonly currency: string;
}

/**
 * How a submission ended, when the partner answered:
 * - `accepted`: the partner's instruction, as it stands now
 * - `refused`: the partner's positive proof that no payment was made (a 4xx
 *   that creates nothing), with its code: FAILED, and the reservation may go
 */
export type SubmissionResult =
  | { readonly kind: 'accepted'; readonly execution: PaymentExecution }
  | { readonly kind: 'refused'; readonly code: string };

/** A payment Agent X handed off, by our instruction ID. */
export interface PartnerExecutionRef {
  readonly organizationId: string;
  readonly instructionId: string;
  /**
   * The partner's own ID for the payment, as the payment keeps it once two admins marked it paid by that one (LP11):
   * the lookup reads it as the payment's, or answers `ref_mismatch`. Left out, the lookup is by our key alone.
   */
  readonly partnerRef?: string | undefined;
}

/**
 * The payment as the partner holds it, or:
 * - `not_found`, which proves nothing (ADR-007 §11)
 * - `ambiguous` (slice 5D, plan P5-3): a partner with no idempotency key lost
 *   its answer, and more than one payment it holds could be this one (equal
 *   amount, payee and day). Never guessed: the caller keeps it UNKNOWN for a
 *   person, as `candidates` says how many could be it.
 * - `ref_mismatch` (LP11): asked with `partnerRef`, the partner's payment
 *   named isn't this one (another payee, day or amount; another of ours; or
 *   not the one the partner holds for it): the admins' mark isn't borne out.
 */
export type ExecutionLookup =
  | { readonly kind: 'found'; readonly execution: PaymentExecution }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'ambiguous'; readonly candidates: number }
  | { readonly kind: 'ref_mismatch' };

/**
 * The rail-neutral state of a partner's answer (rail map §4): its adapter's,
 * except a FAILED without the partner's proof of no debit, which is UNKNOWN
 * (ADR-007 §9, §11): a failure gives the money back, so no adapter's map
 * alone can decide one.
 */
export const paymentStateOf = ({
  state,
  noDebitProven,
}: Pick<PaymentExecution, 'state' | 'noDebitProven'>): PaymentState =>
  state === 'FAILED' && !noDebitProven ? 'UNKNOWN' : state;

/** The rail's idempotency key, which our instruction ID is: at most 40 characters, no spaces (rail map §3). */
export const PARTNER_IDEMPOTENCY_KEY = /^[^\s]{1,40}$/;

/** The rail's payment reference: 1–35 characters, ASCII letters, digits, spaces and `/?:().,'+-` (rail map §5). */
export const RAIL_PAYMENT_REFERENCE = /^[A-Za-z0-9 /?:().,'+-]{1,35}$/;
