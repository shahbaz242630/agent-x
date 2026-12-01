// Spare's words, read into Agent X's (Phase 5 slice 5C; partner S225: each
// partner's words stay in its adapter). Nothing outside this folder reads one
// of these words: the core sees only the availability, the name check and the
// rail-neutral payment state they map to.
//
// - A consent: the UAE standard's statuses (uae-consent.ts), plus Spare's own
//   `Finished` (`uae.json` `ConsentsStatus`), which ends a consent for good
//   as `Consumed` does; what it means beside `Consumed` is a question for Spare.
// - A payment: the standard's five (`GET /payments/{id}`'s `Data.Status`),
//   read by the standard's map (uae-payment-status.ts).
// - A mandate transaction before its payment exists (`PENDING`, `PROCESSING`,
//   `COMPLETED`, `FAILED`): `COMPLETED` only means posted to the bank, so the
//   payment is still on its way (`Pending`); `FAILED` reads as the standard's
//   `Rejected`, with no proof of no debit, so it stays UNKNOWN until a person
//   or the bank's own answer settles it (STA-4).
// - A name check (`BeneficiaryVerificationResult`): Spare's five results onto
//   the port's four (plan F8): PROBABLE and REVIEW come from a masked name and
//   both mean "partly".
import { oneOf } from '../../../../shared-kernel/index.ts';
import type { PayeeNameCheck, SourceAvailability } from '../../domain/rail.ts';
import { availabilityOf, CONSENT_STATUSES } from '../../domain/uae-consent.ts';
import {
  UAE_PAYMENT_RAILS,
  UAE_PAYMENT_STATUSES,
  type UaePaymentRail,
  type UaePaymentStatus,
} from '../../domain/uae-payment-status.ts';

/** Spare's consent status beyond the standard's: ended, for good. */
const FINISHED = 'Finished';

/** What a Spare consent status lets its source do, or undefined for a word Spare's contract doesn't name. */
export function spareAvailability(status: string): SourceAvailability | undefined {
  if (status === FINISHED) return 'UNAVAILABLE';
  const standard = oneOf(CONSENT_STATUSES, status);
  return standard === undefined ? undefined : availabilityOf(standard);
}

/** A payment's status as the bank gave it through Spare, or undefined for a word the standard doesn't name. */
export const sparePaymentStatus = (word: string | undefined): UaePaymentStatus | undefined =>
  oneOf(UAE_PAYMENT_STATUSES, word);

/** The standard's word for a mandate transaction that has no payment yet. */
export const transactionPaymentStatus = (status: string): UaePaymentStatus =>
  status === 'FAILED' ? 'Rejected' : 'Pending';

/** The rail the bank says a payment went by, or null where it named none Agent X knows (v2.2's `PaymentRail`). */
export const spareRail = (word: unknown): UaePaymentRail | null =>
  (typeof word === 'string' ? oneOf(UAE_PAYMENT_RAILS, word) : undefined) ?? null;

const NAME_CHECKS: Readonly<Record<string, PayeeNameCheck>> = {
  MATCH: 'match',
  PROBABLE: 'partial',
  REVIEW: 'partial',
  NO_MATCH: 'no_match',
  ERROR: 'unavailable',
};

/**
 * The port's name check for Spare's result. A result Spare's contract doesn't
 * name is `unavailable`: the bank's answer couldn't be read, so nothing is
 * claimed about the name either way.
 */
export const spareNameCheck = (result: unknown): PayeeNameCheck =>
  (typeof result === 'string' ? NAME_CHECKS[result] : undefined) ?? 'unavailable';

/**
 * Whether the receiving bank says the account is blocked (v2.2's
 * `AccountStatus` on a name check; plan F8). Spare's contract types the field
 * as free text, so it is compared without case; which words Spare sends is a
 * question for Spare.
 */
export const accountBlocked = (accountStatus: unknown): boolean =>
  typeof accountStatus === 'string' && accountStatus.trim().toUpperCase() === 'BLOCKED';
