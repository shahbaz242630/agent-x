// The partners' status words a payment's row may keep (`provider_status`, PRD
// §6.2), each with the state it reads as on its own: no rail named and no
// proof of no debit, as the row keeps neither. The team's exception list and
// the bank check's `contradicted` alert read a kept word by this map
// (contradiction.ts), long after the adapter that gave it answered, and
// whichever partner is plugged in now (partner S225: moving partner leaves
// earlier payments' words readable).
//
// A partner with its own words adds them here beside the standard's; a word
// two partners share must read the same, which the test holds. The adapter
// contract refuses an adapter whose words aren't here (rail-contract).
import type { PaymentState } from './payments.ts';
import { UAE_PAYMENT_STATUSES, uaePaymentState } from './uae-payment-status.ts';

/** Each kept word, from every partner vocabulary, with the state it reads as. */
export const KEPT_STATUS_WORDS: readonly (readonly [string, PaymentState])[] = UAE_PAYMENT_STATUSES.map((status) => [
  status,
  uaePaymentState({ status, rail: null, noDebitProven: false }),
]);

const BY_WORD: ReadonlyMap<string, PaymentState> = new Map(KEPT_STATUS_WORDS);

/** The state a kept word reads as, or undefined for one no partner's vocabulary names. */
export const keptWordState = (word: string): PaymentState | undefined => BY_WORD.get(word);
