// Renewals (0126, Phase 5 slice 5B3b): a request Agent X started through the
// partner for a new bank consent naming the business's suppliers, and how it
// ended. Like a link (links.ts), it grants nothing: the source moves to the
// new consent through its signed state, from the partner's own answer, so a
// renewal is a plain tenant table, added when the partner gives its session
// and settled once. At most one is open a source (0126's partial key), read
// under the source's lock (ADR-006 §6: 5), so two starts at once can't both
// find none open.
import type { Transaction } from 'kysely';

import { PARTNER_NAME } from '../../providers/index.ts';
import { LINK_OUTCOMES, type LinkOutcomeKind } from '../domain/source.ts';
import type { FundingSourcesTables } from './tables.ts';

/** A transaction on the funding sources' tables, withTenant's (or withSignedStates') for their organisation. */
type RenewalsTransaction = Transaction<FundingSourcesTables>;

/** A supplier a renewal names, and the partner's reference of its payee as it was sent. */
export interface RenewalPayee {
  readonly supplierId: string;
  readonly beneficiaryRef: string;
}

export interface NewRenewal {
  readonly orgId: string;
  /** Our renewal ID, made by the server: the partner's idempotency key for it. */
  readonly id: string;
  readonly sourceId: string;
  /** The consent in force when it was started: the one the new consent replaces. */
  readonly replacesConsentId: string;
  /** The membership of the admin who started it, checked active by the use case. */
  readonly startedBy: string;
  readonly partner: string;
  /** The partner's session for it. */
  readonly sessionRef: string;
  /** Every supplier the new consent is to name: a renewal replaces the whole list. */
  readonly payees: readonly RenewalPayee[];
  readonly expiresAt: Date;
  readonly createdAt: Date;
}

/** A renewal, and how it ended: `open` until it is settled. */
export interface RenewalRecord extends Omit<NewRenewal, 'orgId'> {
  readonly outcome: 'open' | LinkOutcomeKind;
  /** The new consent, once `linked`. */
  readonly consentId: string | null;
  readonly settledAt: Date | null;
}

/** Whether a renewal's insert found its ID taken: the same key, used again once its record was swept. */
export const isRenewalTaken = (error: unknown): boolean =>
  typeof error === 'object' &&
  error !== null &&
  (error as { code?: unknown }).code === '23505' &&
  (error as { constraint?: unknown }).constraint === 'renewals_pkey';

/**
 * Adds the renewal, not yet settled, in the caller's transaction, which holds
 * its source locked for change. A partner's name that isn't one, and a list
 * naming no supplier, are refused before any SQL runs; a second open renewal
 * of the source is refused by 0126's key, behind the use case's own check.
 */
export async function addRenewal(tx: RenewalsTransaction, renewal: NewRenewal): Promise<void> {
  if (!PARTNER_NAME.test(renewal.partner)) throw new RangeError('A partner is named in lower-case words');
  if (renewal.payees.length === 0) throw new RangeError('A renewal names at least one supplier');
  await tx
    .insertInto('funding_sources.renewals')
    .values({
      org_id: renewal.orgId,
      id: renewal.id,
      source_id: renewal.sourceId,
      replaces_consent_id: renewal.replacesConsentId,
      started_by: renewal.startedBy,
      partner: renewal.partner,
      session_ref: renewal.sessionRef,
      supplier_ids: renewal.payees.map((payee) => payee.supplierId),
      beneficiary_refs: renewal.payees.map((payee) => payee.beneficiaryRef),
      expires_at: renewal.expiresAt,
      created_at: renewal.createdAt,
    })
    .execute();
}

const COLUMNS = [
  'id',
  'source_id',
  'replaces_consent_id',
  'started_by',
  'partner',
  'session_ref',
  'supplier_ids',
  'beneficiary_refs',
  'expires_at',
  'created_at',
  'outcome',
  'consent_id',
  'settled_at',
] as const;

type RenewalRow = Pick<FundingSourcesTables['funding_sources.renewals'], (typeof COLUMNS)[number]>;

const isOutcome = (value: string): value is LinkOutcomeKind => LINK_OUTCOMES.some((outcome) => outcome === value);

/** A row as a renewal: the table's checks hold its outcome to its words and its two lists to one length. */
function renewalFrom(row: RenewalRow): RenewalRecord {
  const outcome = row.outcome ?? 'open';
  if (outcome !== 'open' && !isOutcome(outcome))
    throw new Error(`A renewal holds an outcome that isn't one: ${row.id}`);
  return {
    id: row.id,
    sourceId: row.source_id,
    replacesConsentId: row.replaces_consent_id,
    startedBy: row.started_by,
    partner: row.partner,
    sessionRef: row.session_ref,
    payees: row.supplier_ids.map((supplierId, index) => ({
      supplierId,
      beneficiaryRef: row.beneficiary_refs[index] ?? '',
    })),
    expiresAt: row.expires_at,
    createdAt: row.created_at,
    outcome,
    consentId: row.consent_id,
    settledAt: row.settled_at,
  };
}

/** The source's renewals, as each read below narrows them: one query, so they can't part. */
const ofSource = (
  tx: RenewalsTransaction,
  { orgId, sourceId }: { readonly orgId: string; readonly sourceId: string },
) =>
  tx
    .selectFrom('funding_sources.renewals')
    .select(COLUMNS)
    .where('org_id', '=', orgId)
    .where('source_id', '=', sourceId);

/** A row read, as a renewal; undefined for none. */
const renewalOrNone = (row: RenewalRow | undefined): RenewalRecord | undefined =>
  row === undefined ? undefined : renewalFrom(row);

/**
 * The renewal, by its ID, of the source named, in the caller's transaction
 * for its organisation, locked to its end: `share` to read it, `change` to
 * settle it. Undefined when the source has none of that ID.
 */
export async function renewalOf(
  tx: RenewalsTransaction,
  key: { readonly orgId: string; readonly sourceId: string; readonly id: string },
  lock: 'share' | 'change',
): Promise<RenewalRecord | undefined> {
  const query = ofSource(tx, key).where('id', '=', key.id);
  return renewalOrNone(await (lock === 'share' ? query.forShare() : query.forNoKeyUpdate()).executeTakeFirst());
}

/** The most renewals a source's read shows: its open one, and those settled before it, newest first. */
export const MOST_RENEWALS_SHOWN = 10;

/** The source's latest renewals, newest first, at most MOST_RENEWALS_SHOWN: an open one, if any, is the newest. */
export async function renewalsOf(
  tx: RenewalsTransaction,
  source: { readonly orgId: string; readonly sourceId: string },
): Promise<readonly RenewalRecord[]> {
  const rows = await ofSource(tx, source)
    .orderBy('created_at', 'desc')
    .orderBy('id', 'desc')
    .limit(MOST_RENEWALS_SHOWN)
    .execute();
  return rows.map(renewalFrom);
}

/** The renewal that made the source's consent, if one did (none for a link's first consent), in the caller's transaction. */
export async function renewalThatMade(
  tx: RenewalsTransaction,
  consent: { readonly orgId: string; readonly sourceId: string; readonly consentId: string },
): Promise<RenewalRecord | undefined> {
  return renewalOrNone(
    await ofSource(tx, consent)
      .where('outcome', '=', 'linked')
      .where('consent_id', '=', consent.consentId)
      .orderBy('settled_at', 'desc')
      .limit(1)
      .executeTakeFirst(),
  );
}

/** The source's open renewal, if it has one, in the caller's transaction. */
export async function openRenewalOf(
  tx: RenewalsTransaction,
  source: { readonly orgId: string; readonly sourceId: string },
): Promise<RenewalRecord | undefined> {
  return renewalOrNone(await ofSource(tx, source).where('outcome', 'is', null).executeTakeFirst());
}

/** The renewal can't be settled: it is settled already, or there is no such renewal. */
export class RenewalNotOpen extends Error {
  constructor() {
    super('The renewal is settled already, or there is no such renewal');
    this.name = 'RenewalNotOpen';
  }
}

/**
 * Settles the renewal once, in the caller's transaction, which has read it
 * with `change`: `linked` names the new consent, any other end names none. A
 * renewal settled already is refused (`RenewalNotOpen`), so an end is never
 * rewritten.
 */
export async function settleRenewal(
  tx: RenewalsTransaction,
  { orgId, id }: { readonly orgId: string; readonly id: string },
  end:
    | { readonly outcome: 'linked'; readonly consentId: string }
    | { readonly outcome: Exclude<LinkOutcomeKind, 'linked'> },
  settledAt: Date,
): Promise<void> {
  const settled = await tx
    .updateTable('funding_sources.renewals')
    .set({ outcome: end.outcome, consent_id: end.outcome === 'linked' ? end.consentId : null, settled_at: settledAt })
    .where('org_id', '=', orgId)
    .where('id', '=', id)
    .where('outcome', 'is', null)
    .executeTakeFirst();
  if (settled.numUpdatedRows !== 1n) throw new RenewalNotOpen();
}
