// Whether the bank's word on a settled payment contradicts our status (rail
// map §4; Phase 4 E1a): the one rule the bank check raises its `contradicted`
// alert by (payment-checks.ts), and the one the team's exception list shows a
// payment by while the word its row keeps still contradicts it, once that
// alert was raised (Phase 6 C1, BR-17; S196 decision, revised: payments-page.ts),
// written once.
import { KEPT_STATUS_WORDS, keptWordState, type PaymentState } from '../../providers/index.ts';
import { isSettled, TRANSACTION, type TransactionStatus } from '../../transactions/index.ts';

/** The subject a payment's alerts are kept under in its audit log (payment-alerts.ts), its ID the transaction's. */
export const PAYMENT_ALERT_SUBJECT = 'payment_alert';

/** The alert the bank check raises as the bank first contradicts a settled payment (payment-alerts.ts). */
export const CONTRADICTED_ALERT = 'payment.contradicted';

/**
 * The alerts the bank check raises on a payment two admins marked paid that the bank hasn't borne out (LP11): its word
 * says otherwise, the partner payment named isn't this one, or it never agreed within the watch. Each puts the payment
 * on the exception list until its supplier's held email is queued, which only the bank's own word that it is paid does.
 */
export const PAID_MARK_DOUBTS = ['payment.paid_contradicted', 'payment.ref_mismatch', 'payment.paid_unconfirmed'];

/** Whether a settled payment's bank state contradicts it: paid and then not, or failed and then paid (rail map §4). */
export const contradicts = (status: TransactionStatus, state: PaymentState): boolean =>
  status === 'SUCCEEDED' || status === 'REVERSED'
    ? state === 'FAILED' || state === 'UNKNOWN'
    : state === 'SUCCEEDED' || state === 'PROCESSING';

/**
 * Whether the bank's word a payment's row keeps (its provider status) still
 * contradicts its status: settled, and that word mapped to its
 * state as its partner's vocabulary reads it (`keptWordState`) contradicting
 * it. The row doesn't keep whether the bank proved no debit, which only splits
 * a `Rejected` between FAILED and UNKNOWN: for every settled status both give
 * the same verdict (SUCCEEDED and REVERSED: both contradict; FAILED and
 * CANCELLED: neither), so it is read as unproven; nor the rail, so an AANI
 * `AcceptedWithoutPosting` reads as on its way, which contradicts only a
 * failure. No word, or one no partner's vocabulary names, contradicts
 * nothing. Once the bank agrees again, it no longer does.
 * Alone, it isn't the exception list's rule: a payment marked failed (or any
 * other move that keeps no facts) keeps the bank's last word from before, which
 * may read as contradicting; the list also asks for the bank check's alert
 * (payments-page.ts, S196 decision, revised).
 */
export function contradictedNow(status: TransactionStatus, providerStatus: string | null): boolean {
  const state = providerStatus === null ? undefined : keptWordState(providerStatus);
  return isSettled(status) && state !== undefined && contradicts(status, state);
}

/**
 * Each settled status with the kept provider statuses that contradict it, for
 * a query to find them by: made from contradictedNow, never a list of its own.
 */
export const CONTRADICTING: readonly (readonly [TransactionStatus, readonly string[]])[] = TRANSACTION.states.flatMap(
  (status) => {
    const words = KEPT_STATUS_WORDS.map(([word]) => word).filter((word) => contradictedNow(status, word));
    return words.length === 0 ? [] : [[status, words] as const];
  },
);
