// What a reject code on the UAE Open Finance standard says of a block (Phase 5
// slice 5E3, LP10, BR-13; research Documents/Phase-5/Research/
// Reject-Codes-Research-S227.md): the standard has no closed list of codes,
// only `<namespace>.<code>` (`AANI.AC07`, `FTS.AC06`, `LFI.InsufficientFunds`,
// `Consent.AccountTemporarilyBlocked`), and no code for AML or sanctions
// screening. The rail's prefix is dropped (v2.2: it names the rail the payment
// went to, not who refused it), and the code read by its ISO 20022 meaning.
//
// A block is said, never acted on by Agent X beyond telling people: the bank
// already refuses every payment to a blocked account, and Agent X never resends
// (ADR-007 §10), so nothing overrides a partner's block. Codes whose side can't
// be told (AC06 "account blocked", a bank's business rule) are `unknown_block`;
// "transaction forbidden" (AG01, AG03) stays a plain failure, as banks give it
// for ordinary consent refusals too. To confirm with Spare (SPR-13).

/**
 * Who a refusal blocks, by the bank's word:
 * - `payer_blocked`: the business's own account (suspended, dormant, closed)
 * - `payee_blocked`: the supplier's account (closed, or not the named holder's)
 * - `regulatory_block`: a compliance check stopped it (screening, a regulatory reason, fraud)
 * - `unknown_block`: a block whose side the code doesn't say
 */
export const PAYMENT_BLOCKS = ['payer_blocked', 'payee_blocked', 'regulatory_block', 'unknown_block'] as const;
export type PaymentBlock = (typeof PAYMENT_BLOCKS)[number];

const BLOCKS: ReadonlyMap<string, PaymentBlock> = new Map(
  Object.entries({
    // The prescriptive 403s on a payment: the payer's account.
    AccountTemporarilyBlocked: 'payer_blocked',
    PermanentAccountAccessFailure: 'payer_blocked',
    // ISO 20022: debtor account closed, disabled.
    AC05: 'payer_blocked',
    AC13: 'payer_blocked',
    // Creditor account closed; end customer inconsistent with the account, or not known to it.
    AC07: 'payee_blocked',
    BE01: 'payee_blocked',
    BE06: 'payee_blocked',
    // Screening (Nebras's own example code), regulatory reasons, fraud.
    ScreeningRejected: 'regulatory_block',
    RR01: 'regulatory_block',
    RR02: 'regulatory_block',
    RR03: 'regulatory_block',
    RR04: 'regulatory_block',
    FR01: 'regulatory_block',
    // A blocked account, side unsaid; a bank's own business rule.
    AC06: 'unknown_block',
    BusinessRuleViolation: 'unknown_block',
  } satisfies Record<string, PaymentBlock>),
);

/** The block a reject code says, by its code after the namespace; null for none (a plain failure, or no code). */
export function uaeBlockOf(rejectCode: string | null): PaymentBlock | null {
  if (rejectCode === null) return null;
  const code = rejectCode.slice(rejectCode.lastIndexOf('.') + 1);
  // A Map: never a name every object answers to (`constructor`, `toString`).
  return BLOCKS.get(code) ?? null;
}
