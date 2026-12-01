// A payment's status on the UAE Open Finance standard (rail map §4; the
// standard's `AEPaymentStatus`; Phase 5 plan F3 and P5-4), as an adapter for
// a partner on that standard maps it: Spare's statuses are the standard's own,
// and so are the fake's. A partner with its own words (Lean's `PROCESSED`,
// `FAILED`…) gets its own map beside its adapter; Agent X's core never reads
// a partner's words, only the state its adapter gives (payments.ts).

import type { PaymentState } from './payments.ts';

/** The standard's five payment statuses (`AEPaymentStatus`). */
export const UAE_PAYMENT_STATUSES = [
  'Pending',
  'AcceptedSettlementCompleted',
  'AcceptedWithoutPosting',
  'AcceptedCreditSettlementCompleted',
  'Rejected',
] as const;
export type UaePaymentStatus = (typeof UAE_PAYMENT_STATUSES)[number];

/**
 * The rails a payment may go by (v2.2's optional `PaymentRail`): `AANI` the
 * instant rail, `FTS` the UAE funds transfer system, `LFI` within one bank.
 */
export const UAE_PAYMENT_RAILS = ['AANI', 'FTS', 'LFI'] as const;
export type UaePaymentRail = (typeof UAE_PAYMENT_RAILS)[number];

/**
 * The state a payment's status gives it (rail map §4):
 * - the creditor's account credited (`AcceptedCreditSettlementCompleted`) is
 *   SUCCEEDED on every rail;
 * - `AcceptedWithoutPosting` is AANI's final success status (F3), so it is
 *   SUCCEEDED only where the partner says the payment went by AANI; without a
 *   rail, or on another, it is still on its way (P5-4: never early, and the
 *   bank check keeps reading it);
 * - a `Rejected` is FAILED only with the partner's proof that the business's
 *   account was never debited (STA-4), and UNKNOWN otherwise;
 * - anything else is still on its way.
 */
export function uaePaymentState({
  status,
  rail,
  noDebitProven,
}: {
  readonly status: UaePaymentStatus;
  readonly rail: UaePaymentRail | null;
  readonly noDebitProven: boolean;
}): PaymentState {
  switch (status) {
    case 'AcceptedCreditSettlementCompleted':
      return 'SUCCEEDED';
    case 'AcceptedWithoutPosting':
      return rail === 'AANI' ? 'SUCCEEDED' : 'PROCESSING';
    case 'Rejected':
      return noDebitProven ? 'FAILED' : 'UNKNOWN';
    // Settled at the debtor, or not yet: still on its way (rail map §4; v2.2: "has not failed").
    case 'Pending':
    case 'AcceptedSettlementCompleted':
      return 'PROCESSING';
  }
}
