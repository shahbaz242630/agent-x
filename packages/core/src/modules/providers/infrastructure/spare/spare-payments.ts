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
//   RailUnavailable, and never sent again from here (ADR-007 §10; slice 5D
//   finds such a payment by other means). An intent this adapter can't send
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
import type { SpareConsentBody, SpareInstructionBody, SpareRecords } from './spare-records.ts';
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

/** The transaction's reading before its payment exists. */
const beforePayment = (status: unknown, held: SpareInstructionBody): Reading => ({
  status: transactionPaymentStatus(typeof status === 'string' ? status : ''),
  rail: null,
  rejectCode: null,
  statusChangedAt: new Date(held.submittedAt),
});

export function createSparePayments({ http, records, clock, mandateOf }: SparePaymentOptions) {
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

  return {
    async submit(intent: ApprovedPaymentIntent): Promise<SubmissionResult> {
      const { organizationId, instructionId, accountConsentId, beneficiaryRef, amountMinor, currency } = intent;
      // Never sent twice from here: an instruction already at Spare answers as it was taken (ADR-007 §10).
      // Read then add is not atomic: it relies on the hand-off's per-instruction lock; 5F's table must reserve the row before the POST.
      const sent = await records.get('instruction', organizationId, instructionId);
      if (sent !== undefined) {
        return {
          kind: 'accepted',
          execution: executionOf(organizationId, instructionId, sent, beforePayment('', sent)),
        };
      }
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
      const answer = await http.call({
        method: 'POST',
        path: '/mandate/schedule',
        signed: true,
        body: { mandateId, executionDate: uaeDayOf(now), amount: { amount, currency }, creditorAccountId },
      });
      if (!answer.ok) {
        if (refusedBeforeCreating(answer)) return { kind: 'refused', code: answer.code };
        throw new RailUnavailable();
      }
      // Taken, but with no transaction ID nothing can find it again: the outcome is as unknown as no answer.
      if (!isRecord(answer.data) || !isText(answer.data.id)) throw new RailUnavailable();
      const held = await records.add('instruction', organizationId, instructionId, {
        transactionId: answer.data.id,
        paymentRequestId: link.paymentRequestId,
        amountMinor: amountMinor.toString(),
        currency,
        submittedAt: now.toISOString(),
      });
      return {
        kind: 'accepted',
        execution: executionOf(organizationId, instructionId, held, beforePayment(answer.data.status, held)),
      };
    },

    async lookup({ organizationId, instructionId }: PartnerExecutionRef): Promise<ExecutionLookup> {
      const held = await records.get('instruction', organizationId, instructionId);
      if (held === undefined) return { kind: 'not_found' };
      return { kind: 'found', execution: executionOf(organizationId, instructionId, held, await readingOf(held)) };
    },
  };
}
