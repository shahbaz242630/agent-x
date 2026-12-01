// Linking a business's account through Spare (Phase 5 slice 5C; research §2,
// §3; Spare's docs, guides/payments/deep-dives/variable-on-demand and
// user-journeys/multiple-beneficiaries).
//
// - A link is a Spare payment request of type `VariableOnDemand`, made with
//   our link ID as its `merchantReference` and the consent terms from the
//   adapter's configuration. Spare answers with its hosted page
//   (`redirectUrl`): the person goes there, then to their bank. Spare's
//   variable consent names the payees it may pay, at most 10 (P5-5), fixed
//   once the bank approves: so a link names its payees up front. A first link
//   before any supplier names the configured opening creditor, as Spare
//   requires one (`creditorAccount`); slice 5B3b's renewal raises the next
//   consent with the business's suppliers.
// - Spare takes no idempotency key, so the same link ID again answers from
//   our record of it and never asks Spare twice. An answer lost on the way
//   leaves a payment request at Spare nobody is sent to: no money moves
//   without the bank's approval, and it lapses.
// - How it ended is read server to server: Spare's consents for our link ID
//   (`GET /consent/payment/list?externalReference=`), never anything the
//   browser brings back. Waiting at the bank, rejected, expired, or linked.
// - The source is then read by its consent (`GET /consent/payment/{id}`).
//   Spare's consent doesn't carry its terms, its payees beyond the first, the
//   account's type or when its status changed, so those come from our own
//   record of what was asked (the terms, the payees Spare gave IDs to), the
//   configuration, and when the adapter first saw the status.
import { DAY_MS } from '../../../../shared-kernel/index.ts';
import { accountHint, withoutAccountNumbers } from '../../domain/account-numbers.ts';
import { PARTNER_IDEMPOTENCY_KEY } from '../../domain/payments.ts';
import {
  type ConsentControls,
  type FundingSourceState,
  isPartnerPage,
  type LinkContext,
  type LinkOutcome,
  type PartnerLinkSession,
  type PayeeDetails,
  RailUnavailable,
  type SourceLookup,
  type SourceRef,
  type SourceSummary,
} from '../../domain/rail.ts';
import { decimalOf, uaeDayOf } from './spare-amounts.ts';
import { dataOf, type SpareHttp } from './spare-http.ts';
import { compacted, isRecord, isText, timeIn } from './spare-json.ts';
import type { KeptControls, SpareConsentBody, SpareLinkBody, SpareRecords } from './spare-records.ts';
import { spareAvailability } from './spare-status.ts';

/** The most payees one Spare variable consent names, the first among them (research §2). */
const SPARE_MOST_PAYEES = 10;
/** The longest account holder's name Agent X keeps (the `funding_sources` table's limit). */
const MOST_HOLDER_NAME = 140;

/**
 * The terms each consent asks the bank for (Spare's `periodicSchedule`), from
 * the adapter's configuration. Spare needs every one: a limit per payment,
 * and per period both an amount and a count, each period's amount strictly
 * above the payment's (Spare's VOD rules).
 */
export interface SpareConsentTerms {
  readonly currency: string;
  readonly period: NonNullable<ConsentControls['period']>;
  readonly maxPaymentMinor: bigint;
  readonly maxPeriodMinor: bigint;
  readonly maxPeriodPayments: number;
  /** How many days a consent lasts from its link (its `endDate`). */
  readonly days: number;
  /** The payments' purpose, an AANI three-letter code (Spare's `purpose`, required). */
  readonly purpose: string;
}

/** A payee a link names, with the details a person typed: held in this request's memory only. */
export interface SparePayee {
  readonly beneficiaryRef: string;
  readonly payee: PayeeDetails;
}

export interface SpareLinkOptions {
  readonly http: SpareHttp;
  readonly records: SpareRecords;
  readonly clock: { now(): Date };
  readonly terms: SpareConsentTerms;
  readonly openingCreditor: PayeeDetails;
  readonly authoriseOrigin: string;
  readonly linkMinutes: number;
  readonly accountType: SourceSummary['accountType'];
}

const FREQUENCIES = { day: 'Day', week: 'Week', month: 'Month', year: 'Year' } as const;

/** The terms checked once, when the adapter is made, as Spare's wire writes them; a RangeError names what is wrong. */
function termsOnWire(terms: SpareConsentTerms) {
  const { currency, period, maxPaymentMinor, maxPeriodMinor, maxPeriodPayments, days, purpose } = terms;
  const perPayment = decimalOf(maxPaymentMinor, currency);
  const perPeriod = decimalOf(maxPeriodMinor, currency);
  if (perPayment === undefined || perPeriod === undefined) {
    throw new RangeError("The consent's limits must be amounts Spare takes, in dirhams");
  }
  if (maxPeriodMinor <= maxPaymentMinor) throw new RangeError("Spare needs a period's limit above a payment's");
  if (!Number.isSafeInteger(maxPeriodPayments) || maxPeriodPayments < 1) {
    throw new RangeError('The payments a period allows must be a whole number from 1');
  }
  if (!Number.isSafeInteger(days) || days < 1 || days > 3650) throw new RangeError('A consent lasts 1 to 3650 days');
  if (!/^[A-Z]{3}$/.test(purpose)) throw new RangeError('The purpose is an AANI three-letter code');
  return {
    frequency: FREQUENCIES[period],
    maxAmount: { amount: perPayment, currency },
    controls: {
      maxCumulativeAmountPerPeriod: { amount: perPeriod, currency },
      maxCumulativeNumberOfPaymentsPerPeriod: maxPeriodPayments,
    },
  };
}

const keptControls = ({ currency, period, maxPaymentMinor, maxPeriodMinor, maxPeriodPayments }: SpareConsentTerms) => ({
  currency,
  period,
  maxPaymentMinor: maxPaymentMinor.toString(),
  maxPeriodMinor: maxPeriodMinor.toString(),
  maxPeriodPayments,
});

const controlsOf = ({ maxPaymentMinor, maxPeriodMinor, ...rest }: KeptControls): ConsentControls => ({
  ...rest,
  maxPaymentMinor: BigInt(maxPaymentMinor),
  maxPeriodMinor: BigInt(maxPeriodMinor),
});

/** An account as Spare's payment request names a creditor. */
const creditorOf = ({ name, iban }: PayeeDetails) => ({ schemeName: 'IBAN', identification: compacted(iban), name });

/** The country and last four characters of an account, as much as Spare shows of it (which may be masked). */
function hintOf(identification: string): string {
  try {
    return accountHint(identification);
  } catch {
    return `…${compacted(identification)
      .replaceAll(/[^A-Z\d]/g, '')
      .slice(-4)}`;
  }
}

/** Partner keys are ours: at most 40 characters with no spaces (the rail's key form, kept on every partner). */
function ourKey(id: string): void {
  if (!PARTNER_IDEMPOTENCY_KEY.test(id)) throw new RangeError('A link ID is 1 to 40 characters, with no spaces');
}

export function createSpareLinks(options: SpareLinkOptions) {
  const { http, records, clock, terms, openingCreditor, authoriseOrigin, linkMinutes, accountType } = options;
  const wire = termsOnWire(terms);

  const sessionOf = (linkId: string, link: SpareLinkBody): PartnerLinkSession => ({
    linkId,
    sessionRef: link.paymentRequestId,
    authoriseUrl: link.authoriseUrl,
    expiresAt: new Date(link.expiresAt),
  });

  /** Which of Spare's creditor accounts in its answer is which of our payees, by the account (never kept). */
  function creditorsIn(answer: Record<string, unknown>, payees: readonly SparePayee[]): Record<string, string> {
    const extra = Array.isArray(answer.additionalCreditorAccounts)
      ? (answer.additionalCreditorAccounts as unknown[])
      : [];
    const accounts = [answer.creditorAccount, ...extra].filter(isRecord);
    const idOf = (iban: string): string | undefined => {
      const found = accounts.find(
        ({ identification, id }) =>
          typeof identification === 'string' && compacted(identification) === compacted(iban) && isText(id),
      );
      return found?.id as string | undefined;
    };
    return Object.fromEntries(
      payees.flatMap(({ beneficiaryRef, payee }) => {
        const id = idOf(payee.iban);
        return id === undefined ? [] : [[beneficiaryRef, id]];
      }),
    );
  }

  /** A link: our record of it, or a new payment request at Spare naming `payees` (or the opening creditor). */
  async function start(
    { organizationId, linkId }: LinkContext,
    payees: readonly SparePayee[],
  ): Promise<PartnerLinkSession> {
    ourKey(linkId);
    if (payees.length > SPARE_MOST_PAYEES) {
      throw new RangeError(`A Spare consent names at most ${String(SPARE_MOST_PAYEES)} payees`);
    }
    const held = await records.get('link', organizationId, linkId);
    if (held !== undefined) return sessionOf(linkId, held);
    const now = clock.now();
    const consentEndsAt = new Date(now.getTime() + terms.days * DAY_MS);
    const [first, ...rest] = (payees.length === 0 ? [openingCreditor] : payees.map(({ payee }) => payee)).map(
      creditorOf,
    );
    const answer = dataOf(
      await http.call({
        method: 'POST',
        path: '/payment-requests',
        signed: true,
        body: {
          type: 'VariableOnDemand',
          // Spare's own example; who the "merchant" is when Agent X is the platform is a question for Spare.
          creditorType: 'MERCHANT',
          creditorAccount: first,
          additionalCreditorAccounts: rest.length === 0 ? undefined : rest,
          merchantReference: linkId,
          purpose: terms.purpose,
          channel: 'hosted_web',
          instructions: {
            periodicSchedule: { ...wire, startDate: uaeDayOf(now), endDate: uaeDayOf(consentEndsAt) },
          },
        },
      }),
    );
    if (!isRecord(answer) || !isText(answer.id) || typeof answer.redirectUrl !== 'string') throw new RailUnavailable();
    // The S68 audit: a page that isn't Spare's own, over HTTPS, is never where a person is sent.
    if (!isPartnerPage(answer.redirectUrl, authoriseOrigin)) throw new RailUnavailable();
    const kept = await records.add('link', organizationId, linkId, {
      paymentRequestId: answer.id,
      authoriseUrl: answer.redirectUrl,
      expiresAt: new Date(now.getTime() + linkMinutes * 60_000).toISOString(),
      consentEndsAt: consentEndsAt.toISOString(),
      controls: keptControls(terms),
      creditors: creditorsIn(answer, payees),
    });
    return sessionOf(linkId, kept);
  }

  /** Spare's mandate under a consent, from the payment request's reconciliation; null where none is made yet. */
  async function mandateOf(paymentRequestId: string, consentId: string): Promise<string | null> {
    const answer = await http.call({
      method: 'GET',
      path: `/payment-requests/${encodeURIComponent(paymentRequestId)}/reconciliation`,
    });
    const snapshot = answer.ok && isRecord(answer.data) ? answer.data : {};
    const mandates = Array.isArray(snapshot.mandates) ? (snapshot.mandates as unknown[]) : [];
    const mandate = mandates.filter(isRecord).find((each) => each.consentId === consentId && isText(each.id));
    return (mandate?.id as string | undefined) ?? null;
  }

  /** The source as Spare's consent and our records say, checked for account numbers last (ADR-014 §3). */
  async function stateOf(
    organizationId: string,
    consentId: string,
    consent: Record<string, unknown>,
    link: SpareLinkBody,
    record: SpareConsentBody,
  ): Promise<FundingSourceState> {
    const { status, debtorAccount, expiresAt, creditorAccount } = consent;
    const availability = typeof status === 'string' ? spareAvailability(status) : undefined;
    if (availability === undefined || typeof status !== 'string') throw new RailUnavailable();
    const debtor = isRecord(debtorAccount) ? debtorAccount : {};
    if (!isText(debtor.identification) || !isText(debtor.name, MOST_HOLDER_NAME)) throw new RailUnavailable();
    let seen = record;
    if (record.status !== status) {
      seen = { ...record, status, statusSeenAt: clock.now().toISOString() };
      await records.putConsent(organizationId, consentId, seen);
    }
    const creditor = isRecord(creditorAccount) && typeof creditorAccount.identification === 'string';
    return withoutAccountNumbers(
      {
        organizationId,
        externalRef: record.externalRef,
        accountConsentId: consentId,
        // 5B3b: a renewal names the consent it replaces; until then each source has its first.
        replacesConsentId: null,
        availability,
        consentStatus: status,
        statusChangedAt: new Date(seen.statusSeenAt),
        consentExpiresAt: timeIn(expiresAt) ?? new Date(link.consentEndsAt),
        controls: controlsOf(link.controls),
        payees: { kind: 'listed', limit: SPARE_MOST_PAYEES, beneficiaryRefs: Object.keys(link.creditors) },
        // Spare gives no account type or currency: the configured type, and the limits' currency (UAE: AED).
        summary: {
          holderName: debtor.name,
          accountType,
          currency: link.controls.currency,
          hint: hintOf(debtor.identification),
        },
      },
      [debtor.identification, ...(creditor ? [creditorAccount.identification as string] : [])],
    );
  }

  /** How a link ended, read from Spare's consents for our link ID. */
  async function confirm({ organizationId, linkId }: LinkContext): Promise<LinkOutcome> {
    const link = await records.get('link', organizationId, linkId);
    if (link === undefined) return { kind: 'refused', reason: 'unknown' };
    const listed = dataOf(
      await http.call({ method: 'GET', path: '/consent/payment/list', query: { externalReference: linkId } }),
    );
    // Only a consent naming this link exactly: every consent at Spare is Agent X's, so a loose match could be another organisation's.
    const consents = (Array.isArray(listed) ? (listed as unknown[]) : [])
      .filter(isRecord)
      .filter((each) => each.externalReference === linkId && isText(each.consentId));
    // A consent the bank approved, else one still waiting there (a person who tried again), else the first.
    const consent =
      consents.find((each) => each.status === 'Authorized') ??
      consents.find((each) => each.status === 'AwaitingAuthorization') ??
      consents[0];
    if (consent === undefined) {
      return clock.now() >= new Date(link.expiresAt) ? { kind: 'refused', reason: 'expired' } : { kind: 'waiting' };
    }
    const consentId = consent.consentId as string;
    if (consent.status === 'AwaitingAuthorization') return { kind: 'waiting' };
    if (consent.status === 'Rejected') return { kind: 'refused', reason: 'rejected' };
    if (consent.status === 'Expired') return { kind: 'refused', reason: 'expired' };
    const record =
      (await records.get('consent', organizationId, consentId)) ??
      (await records.add('consent', organizationId, consentId, {
        linkId,
        externalRef: link.paymentRequestId,
        mandateId: await mandateOf(link.paymentRequestId, consentId),
        status: String(consent.status),
        statusSeenAt: clock.now().toISOString(),
      }));
    await records.add('source', organizationId, record.externalRef, { consentId });
    return { kind: 'linked', source: await stateOf(organizationId, consentId, consent, link, record) };
  }

  /** The source by its reference, for its own organisation only. */
  async function state({ organizationId, externalRef }: SourceRef): Promise<SourceLookup> {
    const source = await records.get('source', organizationId, externalRef);
    if (source === undefined) return { kind: 'not_found' };
    const record = await records.get('consent', organizationId, source.consentId);
    const link = record === undefined ? undefined : await records.get('link', organizationId, record.linkId);
    if (record === undefined || link === undefined) throw new Error("A Spare source's records are incomplete");
    const consent = dataOf(
      await http.call({ method: 'GET', path: `/consent/payment/${encodeURIComponent(source.consentId)}` }),
    );
    if (!isRecord(consent) || consent.consentId !== source.consentId) throw new RailUnavailable();
    return { kind: 'found', source: await stateOf(organizationId, source.consentId, consent, link, record) };
  }

  return { start, confirm, state, mandateOf };
}
