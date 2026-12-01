// Funding sources (0029): a business's bank account, linked through the
// partner. An authority table (ADR-012 §2), so the partner and its reference,
// Agent X's status, the partner's availability and word for the consent, the
// consent and the one it renewed, its expiry, the bank's controls and what
// may be shown of the account must equal the source's latest signed event,
// and every read goes through the audit module's verifiedState with the
// description below. The description is on the product's authority-table
// list (packages/core/src/authority-tables.ts), at the funding source's level
// in the lock order (ADR-006 §6: 5).
//
// A source is added in one transaction, withSignedStates' for its
// organisation, with the link that made it: its row, then its first signed
// state. The insert is the one query on this table outside the audit
// module's steps, as for an agent's row (agents.ts says why a plain insert is
// safe). The seal is a MAC over the fields, so the holder's name is never put
// in an event.
import type { SignedStateTable } from '@agentx/platform/db';
import type { Logger } from '@agentx/platform/observability';
import type { Transaction } from 'kysely';

import {
  type AuditActor,
  type AuditDetails,
  type AuditTables,
  type PageAsked,
  type RecordedState,
  type SignedStates,
  type TamperSign,
  verifiedPage,
  type VerifiedState,
} from '../../audit/index.ts';
import { type FundingSourceState, PARTNER_NAME, SOURCE_AVAILABILITIES } from '../../providers/index.ts';
import { FUNDING_SOURCE, type SourceRecord } from '../domain/source.ts';
import { keepConsentPayees } from './consent-payees.ts';
import type { FundingSourcesTables } from './tables.ts';

/** A source's row, as the signed state reads, records and moves it. */
export const SOURCES = {
  table: 'funding_sources.sources',
  subject: 'funding_source',
  fields: [
    { column: 'link_id', type: 'uuid' },
    { column: 'partner', type: 'text' },
    { column: 'external_ref', type: 'text' },
    { column: 'status', type: 'text' },
    { column: 'availability', type: 'text' },
    { column: 'consent_status', type: 'text' },
    { column: 'account_consent_id', type: 'text' },
    { column: 'replaces_consent_id', type: 'text' },
    { column: 'consent_expires_at', type: 'timestamptz' },
    { column: 'currency', type: 'text' },
    { column: 'limit_period', type: 'text' },
    { column: 'max_payment_minor', type: 'integer' },
    { column: 'max_period_minor', type: 'integer' },
    { column: 'max_period_payments', type: 'integer' },
    { column: 'holder_name', type: 'text' },
    { column: 'account_type', type: 'text' },
    { column: 'hint', type: 'text' },
    { column: 'partner_changed_at', type: 'timestamptz' },
  ],
  rules: FUNDING_SOURCE,
  // The actions a request's authority reads from its history (state-trail.ts, TR-3 residual 75): CANCEL_BRAKES,
  // PAUSE_EVENTS and the rest in apps/api, held to these by its tracked-actions test.
  // A reactivation since E6-P6: a fresh start chosen on it cancels.
  tracks: [
    'funding_source.suspended',
    'funding_source.consent_lapsed',
    'funding_source.consent_expiry_chosen',
    'funding_source.reactivated',
  ],
} as const satisfies SignedStateTable & { readonly rules: typeof FUNDING_SOURCE };

/** A transaction on the tables sources are added and read in, opened by withSignedStates for their organisation. */
export type FundingSourcesTransaction = Transaction<FundingSourcesTables & AuditTables>;

/** What the partner says of a source: its answer, or what a source holds of the last one. */
type PartnerWord = Pick<
  FundingSourceState,
  'availability' | 'consentStatus' | 'accountConsentId' | 'replacesConsentId' | 'consentExpiresAt' | 'statusChangedAt'
> & {
  readonly controls: SourceRecord['controls'];
  readonly summary: SourceRecord['summary'];
};

/** The fields the partner's answer sets, sealed: everything but the link, the partner, its reference and Agent X's status. */
const partnerFields = (state: PartnerWord) => ({
  availability: state.availability,
  consent_status: state.consentStatus,
  account_consent_id: state.accountConsentId,
  replaces_consent_id: state.replacesConsentId,
  consent_expires_at: state.consentExpiresAt,
  currency: state.controls.currency,
  limit_period: state.controls.period,
  max_payment_minor: state.controls.maxPaymentMinor,
  max_period_minor: state.controls.maxPeriodMinor,
  max_period_payments: state.controls.maxPeriodPayments,
  holder_name: state.summary.holderName,
  account_type: state.summary.accountType,
  hint: state.summary.hint,
  partner_changed_at: state.statusChangedAt,
});

/** The facts of the partner's answer an event names: never the holder's name. */
const partnerDetails = (state: FundingSourceState): AuditDetails => ({
  availability: state.availability,
  consentStatus: state.consentStatus,
  accountConsentId: state.accountConsentId,
  consentExpiresAt: state.consentExpiresAt.toISOString(),
});

const sameOrganisation = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

export interface NewSource {
  readonly orgId: string;
  /** Its ID, made by the server. */
  readonly id: string;
  /** The link that made it, read with `change` and settled in the same transaction. */
  readonly linkId: string;
  readonly partner: string;
  /** The source as the partner confirmed it, server to server, for this organisation. */
  readonly state: FundingSourceState;
  readonly createdAt: Date;
  /** Who is linking it. */
  readonly actor: AuditActor;
  /** More facts for its event. */
  readonly details?: AuditDetails;
}

/**
 * Adds the source, ACTIVE, in the caller's transaction, which must be
 * withSignedStates' for its organisation. Refused before any SQL runs: a
 * partner's answer for another organisation, one the partner says is gone
 * for good (a new link is needed), and a partner's name that isn't one.
 */
export async function addSource(
  tx: FundingSourcesTransaction,
  states: SignedStates,
  { orgId, id, linkId, partner, state, createdAt, actor, details = {} }: NewSource,
): Promise<RecordedState> {
  if (!sameOrganisation(state.organizationId, orgId))
    throw new RangeError("The partner's answer is another organisation's");
  if (state.availability === 'UNAVAILABLE') throw new RangeError('A source the partner says is gone is never added');
  if (!PARTNER_NAME.test(partner)) throw new RangeError('A partner is named in lower-case words');
  const fields = {
    link_id: linkId,
    partner,
    external_ref: state.externalRef,
    status: FUNDING_SOURCE.initial,
    ...partnerFields(state),
  };
  await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a new row, a plain insert, signed by record('new') just below (see the top of this file)
    .insertInto(SOURCES.table)
    .values({ org_id: orgId, id, ...fields, created_at: createdAt })
    .execute();
  // Whom its consent lets the business pay, kept beside it (0124, 5B).
  await keepConsentPayees(tx, { orgId, sourceId: id, consentId: state.accountConsentId }, state);
  return states.record(tx, SOURCES, { orgId, id }, 'new', fields, {
    actor,
    action: 'funding_source.linked',
    details: { ...details, linkId, partner, ...partnerDetails(state) },
  });
}

/** A source read by its ID and verified, with the state a change records from; missing; or tampered with. */
export type SourceCheck =
  | { readonly outcome: 'found'; readonly source: SourceRecord; readonly state: VerifiedState }
  | { readonly outcome: 'missing' }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign };

const WHOLE = /^[1-9][0-9]{0,18}$/;

/** One of `words`, or undefined. */
const oneOf = <const Word extends string>(words: readonly Word[], value: string | undefined): Word | undefined =>
  words.find((word) => word === value);

/** The source's record from its verified fields, or undefined when one isn't of its kind. */
function recordOf(id: string, fields: ReadonlyMap<string, string | null>): SourceRecord | undefined {
  const text = (column: string): string | undefined => fields.get(column) ?? undefined;
  /** A whole number above nothing, null for none set (5A2), or undefined when it isn't one. */
  const whole = (column: string): string | null | undefined => {
    const value = fields.get(column);
    if (value === null) return null;
    return value !== undefined && WHOLE.test(value) ? value : undefined;
  };
  const time = (column: string): Date | undefined => {
    const value = new Date(text(column) ?? Number.NaN);
    return Number.isNaN(value.getTime()) ? undefined : value;
  };
  const linkId = text('link_id');
  const partner = text('partner');
  const externalRef = text('external_ref');
  const status = oneOf(FUNDING_SOURCE.states, text('status'));
  const availability = oneOf(SOURCE_AVAILABILITIES, text('availability'));
  const consentStatus = text('consent_status');
  const accountConsentId = text('account_consent_id');
  const consentExpiresAt = time('consent_expires_at');
  const currency = text('currency');
  const periodText = fields.get('limit_period');
  const period = periodText === null ? null : oneOf(['day', 'week', 'month', 'year'], periodText);
  const [maxPayment, maxPeriod, maxPayments] = [
    whole('max_payment_minor'),
    whole('max_period_minor'),
    whole('max_period_payments'),
  ];
  const holderName = text('holder_name');
  const accountType = oneOf(['retail', 'sme', 'corporate'], text('account_type'));
  const hint = text('hint');
  const partnerChangedAt = time('partner_changed_at');
  if (
    linkId === undefined ||
    partner === undefined ||
    externalRef === undefined ||
    status === undefined ||
    availability === undefined ||
    consentStatus === undefined ||
    accountConsentId === undefined ||
    consentExpiresAt === undefined ||
    currency === undefined ||
    period === undefined ||
    maxPayment === undefined ||
    maxPeriod === undefined ||
    maxPayments === undefined ||
    holderName === undefined ||
    accountType === undefined ||
    hint === undefined ||
    partnerChangedAt === undefined
  ) {
    return undefined;
  }
  return {
    id,
    linkId,
    partner,
    externalRef,
    status,
    availability,
    consentStatus,
    accountConsentId,
    replacesConsentId: fields.get('replaces_consent_id') ?? null,
    consentExpiresAt,
    controls: {
      currency,
      period,
      maxPaymentMinor: maxPayment === null ? null : BigInt(maxPayment),
      maxPeriodMinor: maxPeriod === null ? null : BigInt(maxPeriod),
      maxPeriodPayments: maxPayments === null ? null : Number(maxPayments),
    },
    summary: { holderName, accountType, hint },
    partnerChangedAt,
  };
}

/**
 * The source, by its ID, read and verified in the caller's transaction, which
 * must be withSignedStates' for its organisation: `share` for a decision,
 * `change` for a change (its state then what `record` takes). Tampered with,
 * the alarm is raised and the organisation held; anything but `found` grants
 * nothing, and a found source funds nothing but as `mayFund` says.
 */
export async function sourceOf(
  tx: FundingSourcesTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  lock: 'share' | 'change',
): Promise<SourceCheck> {
  const state = await states.verifiedState(tx, SOURCES, key, lock);
  if (state.outcome !== 'verified') return state;
  return { outcome: 'found', source: sourceFrom(key.id, state), state };
}

/** The source its verified state holds. */
function sourceFrom(id: string, state: VerifiedState): SourceRecord {
  const source = recordOf(id.toLowerCase(), state.fields);
  // The table's checks hold each field to its kind, and the seal to what was written.
  if (source === undefined) throw new Error(`A verified funding source holds a field that isn't one of its own: ${id}`);
  return source;
}

/**
 * Ends the source the partner no longer knows by its reference (D2-4), in the
 * caller's transaction, which read it with `change` (`found`): it funds
 * nothing again, and using the account again means a new link. An ENDED
 * source is left as it is. Gives the source as it now stands.
 */
export async function endUnknownToPartner(
  tx: FundingSourcesTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  found: { readonly source: SourceRecord },
  actor: AuditActor,
): Promise<SourceRecord> {
  if (found.source.status === 'ENDED') return found.source;
  const ended = await states.changeStatus(tx, SOURCES, key, 'end', {
    actor,
    action: 'funding_source.ended',
    details: { unknownToPartner: true },
  });
  // Verified and locked for change by the caller, in this transaction: it ends, or something past the app is at work.
  if (ended.outcome !== 'changed') throw new Error(`A funding source the partner doesn't know didn't end: ${key.id}`);
  return { ...found.source, status: 'ENDED' };
}

/** The most sources a page holds (D2-4). */
export const MOST_SOURCES_A_PAGE = 50;

/**
 * A page of the organisation's sources, in order of ID, after `after` (null
 * from the start), in the caller's transaction, which must be
 * withSignedStates' for the organisation: read together through their signed
 * states (`share`, verifiedPage), so a page holds nothing that can't be
 * believed, in the same few statements however many it holds. Tampered with,
 * the page is refused, the alarm raised and the organisation held, as for
 * one source. `next` is the ID to ask the page after, or null at the end.
 */
export async function sourcesPage(
  tx: FundingSourcesTransaction,
  states: SignedStates,
  orgId: string,
  page: PageAsked,
): Promise<
  | {
      readonly outcome: 'listed';
      readonly sources: readonly SourceRecord[];
      readonly next: string | null;
      readonly unchecked: readonly string[];
    }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign }
> {
  const listed = await verifiedPage(
    tx,
    states,
    SOURCES,
    orgId,
    page,
    { most: MOST_SOURCES_A_PAGE, rows: 'sources' },
    (verified) => ({ outcome: 'shown', items: verified.map(({ id, state }) => sourceFrom(id, state)) }),
  );
  return listed.outcome === 'tampered'
    ? listed
    : { outcome: 'listed', sources: listed.items, next: listed.next, unchecked: listed.unchecked };
}

/** The partner's answer names another source than the one it was asked about. */
export class NotThisSource extends Error {
  constructor() {
    super("The partner's answer is for another source");
    this.name = 'NotThisSource';
  }
}

/** A field's value as two are compared: a time by its instant, anything else as it is. */
const comparable = (value: unknown): unknown => (value instanceof Date ? value.getTime() : value);

/**
 * Whether the partner's answer says anything of the source other than it
 * holds: every field the answer sets, compared one by one, so a field added
 * to the answer is compared with the rest.
 */
function partnerChanged(source: SourceRecord, state: FundingSourceState): boolean {
  const held: Readonly<Record<string, unknown>> = partnerFields({
    ...source,
    statusChangedAt: source.partnerChangedAt,
  });
  return Object.entries(partnerFields(state)).some(([column, value]) => comparable(value) !== comparable(held[column]));
}

/**
 * Whether the partner's answer that the consent is gone is its running out:
 * gone at or after its end, by the answer's own times, never its word for
 * the status (a consent revoked, consumed or rejected before its end isn't).
 */
export const expiredOnly = (state: FundingSourceState): boolean =>
  state.availability === 'UNAVAILABLE' && state.statusChangedAt >= state.consentExpiresAt;

/**
 * Whether the partner's answer ends the source (updateFromPartner): not
 * older than the answer it holds, and gone for good, of one not ENDED
 * already; but consent run out on a source whose admin chose to hold its
 * requests until it is renewed (`holdsExpired`, decision 21, E7) is left
 * standing, unable to fund until a renewal is refreshed. Known before
 * anything is signed, so a caller voids the source's pending requests first
 * (Phase 3 C3, decision 7: an ended source always cancels).
 */
export function partnerEnds(source: SourceRecord, state: FundingSourceState, holdsExpired = false): boolean {
  return (
    state.statusChangedAt >= source.partnerChangedAt &&
    state.availability === 'UNAVAILABLE' &&
    source.status !== 'ENDED' &&
    !(holdsExpired && expiredOnly(state))
  );
}

/**
 * Brings the source up to the partner's latest answer, in the caller's
 * transaction, which read it with `change` (`found`): the fields the partner
 * sets, recorded only when one of them changed; and when the partner says it
 * is gone for good, the source ENDED, so it funds nothing again, unless its
 * consent ran out and its admin chose to hold (`holdsExpired`, partnerEnds). An answer
 * for another organisation's source, or another source, is refused
 * (`NotThisSource`) before any SQL runs. Gives the source as it now stands.
 */
export async function updateFromPartner(
  tx: FundingSourcesTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  found: { readonly source: SourceRecord; readonly state: VerifiedState },
  answer: {
    readonly state: FundingSourceState;
    readonly actor: AuditActor;
    readonly holdsExpired?: boolean;
    /** Where a kept consent's payees differing from the answer's are told (keepConsentPayees). */
    readonly logger: Logger;
  },
): Promise<SourceRecord> {
  const { source } = found;
  const { state, actor, holdsExpired = false, logger } = answer;
  if (!sameOrganisation(state.organizationId, key.orgId) || state.externalRef !== source.externalRef) {
    throw new NotThisSource();
  }
  // An answer older than the one the source holds (two refreshes crossing, the later written first) changes nothing.
  if (state.statusChangedAt < source.partnerChangedAt) return source;
  // Whom the consent lets the business pay, kept once a consent (0124, 5B): a renewal's new consent, a new row.
  const consent = { orgId: key.orgId, sourceId: key.id, consentId: state.accountConsentId };
  if ((await keepConsentPayees(tx, consent, state)).differs) {
    logger.warn('funding_sources.consent_payees_differ', { sourceId: key.id, consentId: state.accountConsentId });
  }
  if (partnerChanged(source, state)) {
    await states.record(tx, SOURCES, key, found.state, partnerFields(state), {
      actor,
      action: 'funding_source.partner_changed',
      details: partnerDetails(state),
    });
  }
  const ends = partnerEnds(source, state, holdsExpired);
  if (ends) {
    const ended = await states.changeStatus(tx, SOURCES, key, 'end', {
      actor,
      action: 'funding_source.ended',
      details: { consentStatus: state.consentStatus },
    });
    // Verified and locked for change just above, in this transaction: it ends, or something past the app is at work.
    if (ended.outcome !== 'changed') throw new Error(`A funding source the partner says is gone didn't end: ${key.id}`);
  }
  return {
    ...source,
    status: ends ? 'ENDED' : source.status,
    availability: state.availability,
    consentStatus: state.consentStatus,
    accountConsentId: state.accountConsentId,
    replacesConsentId: state.replacesConsentId,
    consentExpiresAt: new Date(state.consentExpiresAt),
    controls: { ...state.controls },
    summary: {
      holderName: state.summary.holderName,
      accountType: state.summary.accountType,
      hint: state.summary.hint,
    },
    partnerChangedAt: new Date(state.statusChangedAt),
  };
}
