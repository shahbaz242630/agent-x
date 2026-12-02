// Payments through Spare (Phase 5 slice 5C; research §3, §4; Spare's docs,
// guides/payments/manage-mandates and reconciliation; ADR-007 §9–§11).
//
// - A payment is a debit scheduled on the consent's mandate,
//   `POST /mandate/schedule` (signed): the mandate, today in the UAE, the
//   amount as Spare's decimal string, and Spare's creditor account for the
//   payee in that consent. Spare takes no idempotency key and no reference of
//   ours on a debit (plan F1), so the adapter records which mandate
//   transaction each of our instructions became, the moment Spare answers.
// - Spare refusing before creating anything (a 4xx `invalid_argument` or
//   `failed_precondition`) is the refusal with its code: nothing was made.
//   Anything else, no answer, a 5xx, 409 or 429, is an outcome nobody knows:
//   RailUnavailable, and never sent again from here (ADR-007 §10). An intent this adapter can't send
//   at all (no record of the consent, a payee the consent doesn't name, an
//   amount Spare's form can't say exactly, no mandate yet) is refused with
//   our own `agentx.` code before anything leaves: nothing was made either.
// - How it stands is read by our record: the payment request's
//   reconciliation finds the transaction and, once Spare has one, its
//   payment; the bank's latest status for that payment is
//   `GET /payments/{id}`. Before a payment exists the transaction's status
//   reads as the standard's (spare-status.ts). Spare documents no proof that
//   a `Rejected` never debited the account, so none is claimed: a rejection
//   stays UNKNOWN until a person settles it (STA-4).
// - A lost answer (slice 5D, plan F1, P5-3): the debit is kept as an
//   `attempt` before Spare is called, and an attempt is never sent twice. Its
//   lookup lists the mandate's transactions and matches on the payee's
//   creditor account, the day and the amount, among those no instruction of
//   ours has claimed. Exactly one, and no other open attempt of ours that
//   could be it: claimed, and read as any other. None: `not_found`, which
//   proves nothing. More, a transaction whose amount, payee or day can't be
//   read, or another open attempt of ours on the same terms: `ambiguous`,
//   never guessed, for a person. A debit Spare hasn't approved yet has no
//   amount: alone it is not yet known (asked again), and beside one clear match
//   it is another payment's on its way. The hand-off sends one payment alike
//   (payee and amount) at a time on a consent for a rail like this (handoff.ts,
//   `alike_in_flight`), so a match is normally clear; the rule above is the
//   safety if it isn't.
// - Named by a person (LP11): two admins marked a lost answer paid, naming
//   Spare's transaction, and the bank check asks with it (`partnerRef`). With
//   none claimed yet, the named one is claimed if it is on the attempt's
//   mandate, no other instruction's, and its payee, day and amount are the
//   attempt's, beyond doubt; one not yet approved is not yet known (asked
//   again); any other is `ref_mismatch`. Claimed, it is no longer a
//   look-alike's rival, so another lost answer alike can be matched. An
//   instruction already holding another transaction is `ref_mismatch` too.
import { randomUUID } from 'node:crypto';

import type {
  ApprovedPaymentIntent,
  ExecutionLookup,
  PartnerExecutionRef,
  PaymentExecution,
  SubmissionResult,
} from '../../domain/payments.ts';
import { RailUnavailable } from '../../domain/rail.ts';
import { type UaePaymentRail, type UaePaymentStatus, uaePaymentState } from '../../domain/uae-payment-status.ts';
import { decimalOf, uaeDayOf } from './spare-amounts.ts';
import { dataOf, refusedBeforeCreating, type SpareHttp } from './spare-http.ts';
import { isRecord, isText, timeIn } from './spare-json.ts';
import type { SpareAttemptBody, SpareConsentBody, SpareInstructionBody, SpareRecords } from './spare-records.ts';
import { spareRail, sparePaymentStatus, transactionPaymentStatus } from './spare-status.ts';

/** Our own refusals: the intent never left Agent X, so nothing was made. */
export const NOT_SENT = {
  consent: 'agentx.consent_not_linked',
  payee: 'agentx.payee_not_in_consent',
  amount: 'agentx.amount_not_sendable',
  mandate: 'agentx.no_mandate_yet',
} as const;

export interface SparePaymentOptions {
  readonly http: SpareHttp;
  readonly records: SpareRecords;
  readonly clock: { now(): Date };
  /** Spare's mandate under a consent, or null where Spare has none yet. */
  readonly mandateOf: (paymentRequestId: string, consentId: string) => Promise<string | null>;
  /** How long a send may still be on its way: an attempt younger is never matched (its own answer may yet come). */
  readonly inFlightMs: number;
}

/** What Spare says of a payment now: its status in the standard's words, the rail, the reject code and when. */
interface Reading {
  readonly status: UaePaymentStatus;
  readonly rail: UaePaymentRail | null;
  readonly rejectCode: string | null;
  readonly statusChangedAt: Date;
}

const executionOf = (
  organizationId: string,
  instructionId: string,
  held: SpareInstructionBody,
  { status, rail, rejectCode, statusChangedAt }: Reading,
): PaymentExecution => ({
  organizationId,
  instructionId,
  paymentInstructionRef: held.transactionId,
  providerStatus: status,
  // Spare documents no proof of no debit on a `Rejected` (research §4): none is claimed.
  state: uaePaymentState({ status, rail, noDebitProven: false }),
  rail,
  rejectCode,
  noDebitProven: false,
  statusChangedAt,
  amountMinor: BigInt(held.amountMinor),
  currency: held.currency,
});

/** A JSON number of dirhams as minor units, or undefined where it isn't a whole number of fils a float holds exactly. */
const minorOfNumber = (amount: unknown): bigint | undefined => {
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0) return undefined;
  const minor = Math.round(amount * 100);
  return Number.isSafeInteger(minor) && Math.abs(minor - amount * 100) < 1e-6 ? BigInt(minor) : undefined;
};

/**
 * The UAE days a transaction's `executionDate` could name, or none it can't be read as. A date (`yyyy-MM-dd`) is its
 * day. `uae.json` also allows a date-time, and Spare doesn't say whether one is our day written at UTC midnight or
 * Dubai's midnight written in UTC (`…T20:00:00Z`, the day before on its face): such a value could be either reading.
 */
function daysOf(value: unknown): readonly string[] {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}(?:$|T)/.test(value)) return [];
  const written = value.slice(0, 10);
  if (value.length === 10) return [written];
  const at = new Date(value);
  return Number.isNaN(at.getTime()) ? [] : [...new Set([written, uaeDayOf(at)])];
}

/**
 * How a transaction listed on the mandate stands to an attempt:
 * - `exact`: its payee, its day beyond doubt, and its amount
 * - `unapproved`: its payee and day, with no amount yet (Spare's `approvedAmount` is 0 until the debit is approved):
 *   this attempt's, perhaps, read again once approved
 * - `maybe`: one that could be it but can't be told (a payee, day or amount that can't be read; a day that could be
 *   ours or the one beside it)
 * - `other`
 */
function likeness(row: Record<string, unknown>, attempt: SpareAttemptBody): 'exact' | 'unapproved' | 'maybe' | 'other' {
  const creditor = isRecord(row.creditorAccount) && isText(row.creditorAccount.id) ? row.creditorAccount.id : undefined;
  const days = daysOf(row.executionDate);
  if (creditor === undefined || days.length === 0) return 'maybe';
  if (creditor !== attempt.creditorAccountId || !days.includes(attempt.executionDate)) return 'other';
  if (row.isApproved === false || row.approvedAmount === 0) return 'unapproved';
  const amount = minorOfNumber(row.approvedAmount);
  if (amount !== undefined && amount !== BigInt(attempt.amountMinor)) return 'other';
  return amount !== undefined && days.length === 1 ? 'exact' : 'maybe';
}

/**
 * How a transaction a person named stands to an attempt (LP11): its payee, a day that is the attempt's and its amount
 * all read and the attempt's (`is`); its payee and day with no amount yet (`unapproved`); or not this attempt's, or not
 * one that can be told to be (`not`).
 */
function namedLikeness(row: Record<string, unknown>, attempt: SpareAttemptBody): 'is' | 'unapproved' | 'not' {
  const creditor = isRecord(row.creditorAccount) && isText(row.creditorAccount.id) ? row.creditorAccount.id : undefined;
  if (creditor !== attempt.creditorAccountId || !daysOf(row.executionDate).includes(attempt.executionDate))
    return 'not';
  if (row.isApproved === false || row.approvedAmount === 0) return 'unapproved';
  return minorOfNumber(row.approvedAmount) === BigInt(attempt.amountMinor) ? 'is' : 'not';
}

/** Whether two attempts are on the same terms: one couldn't be told from the other at Spare. */
const sameTerms = (one: SpareAttemptBody, other: SpareAttemptBody): boolean =>
  one.creditorAccountId === other.creditorAccountId &&
  one.executionDate === other.executionDate &&
  one.amountMinor === other.amountMinor;

/** The transaction's reading before its payment exists. */
const beforePayment = (status: unknown, held: SpareInstructionBody): Reading => ({
  status: transactionPaymentStatus(typeof status === 'string' ? status : ''),
  rail: null,
  rejectCode: null,
  statusChangedAt: new Date(held.submittedAt),
});

export function createSparePayments({ http, records, clock, mandateOf, inFlightMs }: SparePaymentOptions) {
  /** The mandate a consent's debits go on: our record of it, or Spare's reconciliation, kept once found. */
  async function mandateFor(
    organizationId: string,
    consentId: string,
    consent: SpareConsentBody,
    paymentRequestId: string,
  ): Promise<string | null> {
    if (consent.mandateId !== null) return consent.mandateId;
    const mandateId = await mandateOf(paymentRequestId, consentId);
    if (mandateId !== null) await records.putConsent(organizationId, consentId, { ...consent, mandateId });
    return mandateId;
  }

  /** The payment Spare recorded for a transaction, read from the bank's latest answer. */
  async function paymentReading(paymentId: string, held: SpareInstructionBody): Promise<Reading> {
    const envelope = dataOf(await http.call({ method: 'GET', path: `/payments/${encodeURIComponent(paymentId)}` }));
    const message = isRecord(envelope) && isRecord(envelope.message) ? envelope.message : {};
    const data = isRecord(message.Data) ? message.Data : {};
    const status = sparePaymentStatus(typeof data.Status === 'string' ? data.Status : undefined);
    // A status the standard doesn't name is an answer Agent X can't read: ask again later.
    if (status === undefined) throw new RailUnavailable();
    const [reason] = Array.isArray(data.RejectReasonCode) ? (data.RejectReasonCode as unknown[]) : [];
    const rejectCode = isRecord(reason) && isText(reason.Code) ? reason.Code : null;
    return {
      status,
      rail: spareRail(data.PaymentRail),
      rejectCode,
      statusChangedAt: timeIn(data.StatusUpdateDateTime) ?? new Date(held.submittedAt),
    };
  }

  /** How a recorded instruction stands at Spare now. */
  async function readingOf(held: SpareInstructionBody): Promise<Reading> {
    const snapshot = dataOf(
      await http.call({
        method: 'GET',
        path: `/payment-requests/${encodeURIComponent(held.paymentRequestId)}/reconciliation`,
      }),
    );
    const mandates = isRecord(snapshot) && Array.isArray(snapshot.mandates) ? (snapshot.mandates as unknown[]) : [];
    const transaction = mandates
      .filter(isRecord)
      .flatMap((mandate) => (Array.isArray(mandate.transactions) ? (mandate.transactions as unknown[]) : []))
      .filter(isRecord)
      .find((each) => each.id === held.transactionId);
    // Our record says Spare took it; an answer without it isn't one Agent X can read: ask again later.
    if (transaction === undefined) throw new RailUnavailable();
    const payment = isRecord(transaction.payment) ? transaction.payment : undefined;
    return isText(payment?.id) ? paymentReading(payment.id, held) : beforePayment(transaction.status, held);
  }

  /**
   * A lost answer's transaction, found among the mandate's (the top of this file says how) and claimed; or why none
   * was: `not_found`, `ambiguous`.
   */
  async function matchOf(
    organizationId: string,
    instructionId: string,
    attempt: SpareAttemptBody,
  ): Promise<SpareInstructionBody | Exclude<ExecutionLookup, { kind: 'found' }>> {
    // Its send may still be on its way: its own answer names its debit, and a look-alike must not be taken first.
    if (clock.now().getTime() - new Date(attempt.startedAt).getTime() < inFlightMs) return { kind: 'not_found' };
    const listed = dataOf(
      await http.call({ method: 'GET', path: `/mandate/${encodeURIComponent(attempt.mandateId)}/transactions` }),
    );
    // A list Agent X can't read is no answer: asked again later.
    if (!Array.isArray(listed)) throw new RailUnavailable();
    const exact: string[] = [];
    let maybe = 0;
    let unapproved = 0;
    for (const row of listed as unknown[]) {
      // A row with no ID could be anything, this attempt's among them.
      if (!isRecord(row) || !isText(row.id)) {
        maybe += 1;
        continue;
      }
      if ((await records.instructionOfTransaction(row.id)) !== undefined) continue;
      const like = likeness(row, attempt);
      if (like === 'exact') exact.push(row.id);
      else if (like === 'maybe') maybe += 1;
      else if (like === 'unapproved') unapproved += 1;
    }
    // Only debits not yet approved could be it: not yet known, read again once they are, never a person's yet.
    if (exact.length + maybe === 0) return { kind: 'not_found' };
    const candidates = exact.length + maybe + unapproved;
    const rivals = (await records.openAttempts(organizationId, attempt.mandateId)).filter(
      (other) => other.instructionId !== instructionId && sameTerms(other.attempt, attempt),
    );
    const [only] = exact;
    // One clear match and nothing else that could be it: a debit not yet approved beside it is another of ours on its
    // way (each of ours is claimed, or open as an attempt: an alike one a rival), never a reason to call a person.
    if (only === undefined || exact.length + maybe > 1 || rivals.length > 0) return { kind: 'ambiguous', candidates };
    const claimed = await records.claim(organizationId, instructionId, {
      transactionId: only,
      paymentRequestId: attempt.paymentRequestId,
      amountMinor: attempt.amountMinor,
      currency: attempt.currency,
      submittedAt: attempt.startedAt,
    });
    // Claimed by another lookup between the list and now: the next check reads the list again.
    if (claimed.kind === 'taken') throw new RailUnavailable();
    return claimed.instruction;
  }

  /**
   * The transaction two admins named for a lost answer (LP11), claimed if the top of this file's rule holds; or why
   * not: `not_found` (not approved yet: asked again) or `ref_mismatch`.
   */
  async function namedOf(
    organizationId: string,
    instructionId: string,
    attempt: SpareAttemptBody,
    partnerRef: string,
  ): Promise<SpareInstructionBody | Exclude<ExecutionLookup, { kind: 'found' }>> {
    const listed = dataOf(
      await http.call({ method: 'GET', path: `/mandate/${encodeURIComponent(attempt.mandateId)}/transactions` }),
    );
    // A list Agent X can't read is no answer: asked again later.
    if (!Array.isArray(listed)) throw new RailUnavailable();
    const row = (listed as unknown[]).find((each) => isRecord(each) && each.id === partnerRef);
    // Not on the mandate. One another instruction holds is refused by the claim below, in one step (mutation, LP11).
    if (!isRecord(row)) return { kind: 'ref_mismatch' };
    const like = namedLikeness(row, attempt);
    if (like === 'unapproved') return { kind: 'not_found' };
    if (like === 'not') return { kind: 'ref_mismatch' };
    const claimed = await records.claim(organizationId, instructionId, {
      transactionId: partnerRef,
      paymentRequestId: attempt.paymentRequestId,
      amountMinor: attempt.amountMinor,
      currency: attempt.currency,
      submittedAt: attempt.startedAt,
    });
    // Another instruction's since the read, or this one holding another by now: not the one named.
    if (claimed.kind === 'taken' || claimed.instruction.transactionId !== partnerRef) return { kind: 'ref_mismatch' };
    return claimed.instruction;
  }

  /**
   * How an instruction already sent answers, never sent twice from here (ADR-007 §10): as it was taken, or refused as
   * it was; or, its answer lost, unknown (which only a lookup finds, slice 5D). Undefined for one never sent.
   */
  async function sentBefore(organizationId: string, instructionId: string): Promise<SubmissionResult | undefined> {
    const sent = await records.get('instruction', organizationId, instructionId);
    if (sent !== undefined) {
      return { kind: 'accepted', execution: executionOf(organizationId, instructionId, sent, beforePayment('', sent)) };
    }
    const tried = await records.get('attempt', organizationId, instructionId);
    if (tried === undefined) return undefined;
    if (tried.refusedCode !== null) return { kind: 'refused', code: tried.refusedCode };
    throw new RailUnavailable();
  }

  return {
    async submit(intent: ApprovedPaymentIntent): Promise<SubmissionResult> {
      const { organizationId, instructionId, accountConsentId, beneficiaryRef, amountMinor, currency } = intent;
      const before = await sentBefore(organizationId, instructionId);
      if (before !== undefined) return before;
      const consent = await records.get('consent', organizationId, accountConsentId);
      const link = consent === undefined ? undefined : await records.get('link', organizationId, consent.linkId);
      if (consent === undefined || link === undefined) return { kind: 'refused', code: NOT_SENT.consent };
      // Only the link's own payees: never a name every object answers to (`constructor`, `toString`).
      const creditorAccountId = Object.hasOwn(link.creditors, beneficiaryRef)
        ? link.creditors[beneficiaryRef]
        : undefined;
      if (!isText(creditorAccountId)) return { kind: 'refused', code: NOT_SENT.payee };
      const amount = decimalOf(amountMinor, currency);
      if (amount === undefined) return { kind: 'refused', code: NOT_SENT.amount };
      const mandateId = await mandateFor(organizationId, accountConsentId, consent, link.paymentRequestId);
      if (mandateId === null) return { kind: 'refused', code: NOT_SENT.mandate };
      const now = clock.now();
      const attempt: SpareAttemptBody = {
        mandateId,
        creditorAccountId,
        executionDate: uaeDayOf(now),
        amountMinor: amountMinor.toString(),
        currency,
        paymentRequestId: link.paymentRequestId,
        startedAt: now.toISOString(),
        nonce: randomUUID(),
        refusedCode: null,
      };
      // Kept before the call, the first keep winning: a second call for the instruction at once sends nothing.
      if ((await records.add('attempt', organizationId, instructionId, attempt)).nonce !== attempt.nonce) {
        throw new RailUnavailable();
      }
      const answer = await http.call({
        method: 'POST',
        path: '/mandate/schedule',
        signed: true,
        body: { mandateId, executionDate: attempt.executionDate, amount: { amount, currency }, creditorAccountId },
      });
      if (!answer.ok) {
        if (!refusedBeforeCreating(answer)) throw new RailUnavailable();
        await records.putAttempt(organizationId, instructionId, { ...attempt, refusedCode: answer.code });
        return { kind: 'refused', code: answer.code };
      }
      // Taken, but with no transaction ID only a lookup can find it: the outcome is as unknown as no answer.
      if (!isRecord(answer.data) || !isText(answer.data.id)) throw new RailUnavailable();
      const claimed = await records.claim(organizationId, instructionId, {
        transactionId: answer.data.id,
        paymentRequestId: link.paymentRequestId,
        amountMinor: amountMinor.toString(),
        currency,
        submittedAt: now.toISOString(),
      });
      // Spare's new transaction already another instruction's, or this instruction already holding another: records and
      // Spare disagree, so nothing is believed (a lookup never matches a send still on its way, `inFlightMs`).
      if (claimed.kind === 'taken' || claimed.instruction.transactionId !== answer.data.id) throw new RailUnavailable();
      const held = claimed.instruction;
      return {
        kind: 'accepted',
        execution: executionOf(organizationId, instructionId, held, beforePayment(answer.data.status, held)),
      };
    },

    async lookup({ organizationId, instructionId, partnerRef }: PartnerExecutionRef): Promise<ExecutionLookup> {
      let held: SpareInstructionBody | undefined = await records.get('instruction', organizationId, instructionId);
      if (held === undefined) {
        // Nothing sent to be found: no attempt, or one Spare refused before making anything.
        const attempt = await records.get('attempt', organizationId, instructionId);
        if (attempt?.refusedCode !== null) return { kind: 'not_found' };
        const matched =
          partnerRef === undefined
            ? await matchOf(organizationId, instructionId, attempt)
            : await namedOf(organizationId, instructionId, attempt, partnerRef);
        if ('kind' in matched) return matched;
        held = matched;
      }
      // LP11: the admins named another transaction than the one this instruction holds.
      if (partnerRef !== undefined && held.transactionId !== partnerRef) return { kind: 'ref_mismatch' };
      return { kind: 'found', execution: executionOf(organizationId, instructionId, held, await readingOf(held)) };
    },
  };
}
