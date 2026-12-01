// Re-approving a bank consent with a new list of suppliers (Phase 5 slice
// 5B3b; plan F2, P5-5; BR-13..BR-17): on a listed consent the bank pays only
// the payees it approved in it, so a payment to a supplier it doesn't name
// waits at the hand-off (bank_approval, #827) until the business approves a
// new consent that names it. Composed in the API, as linking is: the partner
// is the providers module's adapter, read only through the port and its
// capabilities (partner S225: plug and play).
//
// 1. `ask` (`funding-sources.renewal`), an admin: the suppliers chosen, by
//    their IDs, each resolved here to its verified current payee (never a
//    reference from the request); refused for a partner that can't renew
//    (RENEWAL_NOT_OFFERED), a source ended, a consent that lists no payees
//    (CONSENT_PAYEES_OPEN), more suppliers than the consent may name
//    (CONSENT_PAYEE_LIMIT), a supplier not payable
//    (RENEWAL_SUPPLIER_NOT_PAYABLE) or a renewal open already
//    (RENEWAL_ALREADY_OPEN). Answers a step-up (a passkey, ADR-003 §8) bound
//    to the source, its consent in force and the exact list, payees and all.
// 2. `start` (`funding-sources.renewal.confirm`), with the step-up and the
//    same list: the same checks read first, so a renewal that would be
//    refused opens no session at the partner; our renewal ID made from the
//    write's idempotency key and the exact change (linkIdFor), the partner's
//    key for it, so a retry asks for the same session, and the same key used
//    again for another list or consent never reaches an earlier one (the
//    5B3b review); the partner asked OUTSIDE any transaction, and its page
//    held to its own origin (onPartnerPage); then, in one transaction, the
//    key claimed, the source's brake, the step-up's challenge held, the admin
//    and the source read again (for change), the checks again
//    (RENEWAL_CHANGED when the list or consent the partner was asked for
//    moved meanwhile), the step-up used for exactly this list, the renewal
//    added (one open a source, checked under the source's lock, 0126's key
//    behind it), an event on the source's chain and a notice to every admin.
//    201 with the partner's page, kept with the renewal. A retry with a key
//    that holds an answer replays it before anything else, the renewal's own
//    kept page with it, and never asks the partner (the 5B3b review: a retry
//    after the consent moved would otherwise open a session nothing keeps).
//    A step-up refused after the partner was asked leaves a session at the
//    partner nobody is sent to: no money moves without the bank's approval,
//    and it lapses.
// 3. The business approves at its bank. The old consent stays in force until
//    then; nothing that comes back through the browser is believed.
// 4. `refresh` (`funding-sources.renewal.refresh`), an admin: the renewal
//    must be the source's; the partner asked, server to server, how it
//    ended; then, in one transaction, the key claimed, the source's brake,
//    the admin, the source and the renewal read for change, and: still
//    waiting, left open (202), nothing kept; linked but naming other payees
//    than were sent, settled `unknown`, the source left as it is, told;
//    linked, the source brought up to the new consent through the same
//    signed path a refresh takes (funding-source-answers.ts: whom it lets the
//    business pay kept beside it), the renewal settled with it only once the
//    source stands on that consent (an answer older than the source's leaves
//    it open, to be read again), an event and a notice; turned down,
//    run out or unknown, settled so, nothing else changed, an event and a
//    notice. A payment waiting for the bank's approval goes by itself at the
//    hand-off's next pass once the new consent names its payee. A renewal
//    settled already answers as it stands.
// 5. `list`, every member: the source's latest renewals, and whom its consent
//    in force lets the business pay (`used` of `limit`, and the suppliers
//    whose verified payee in force it names, however it was made).
//
// No background job settles an open renewal: none polls a link or a consent
// today, so a renewal is settled by its refresh, as a link by its confirm.
//
// Lock order (ADR-006 §6): the idempotency key, the source's brake, the
// step-up challenge (0b), the member's membership (2a), the source and its
// renewal (5), the suppliers and their versions (6), a refresh's voids of an
// ended source's requests (8, 11), the chain head last.
import type { SignedStates } from '@agentx/core/modules/audit';
import {
  addRenewal,
  consentPayeesOf,
  isRenewalTaken,
  openRenewalOf,
  type RenewalPayee,
  renewalOf,
  type RenewalRecord,
  renewalsOf,
  settleRenewal,
  SOURCES,
  type SourceRecord,
} from '@agentx/core/modules/funding-sources';
import { changeHashOf, type StepUpChallenges, stepUpDetails } from '@agentx/core/modules/identity';
import type { NoticeKind, NotificationsTables, Outbox } from '@agentx/core/modules/notifications';
import {
  type ConsentPayees,
  ConsentRenewalRefused,
  type FinancialRailAdapter,
  type FundingSourceState,
  limitsInAccountCurrency,
  type LinkOutcome,
  type PartnerLinkSession,
  type RenewalContext,
} from '@agentx/core/modules/providers';
import type { PendingChoice } from '@agentx/core/modules/spend-requests';
import { supplierOf, suppliersPaidTo, type SuppliersTables, versionOf } from '@agentx/core/modules/suppliers';
import type { Clock, IdGenerator } from '@agentx/core/shared-kernel';
import {
  type Database,
  type DatabaseTransaction,
  holdBrake,
  type IdempotentRequest,
  isUnwritten,
  SOURCE_BRAKE,
} from '@agentx/platform/db';
import type { KeyProvider } from '@agentx/platform/keys';
import type { Logger } from '@agentx/platform/observability';

import { consentExpiryOf } from './consent-expiry-choice.ts';
import { createSourceAnswers } from './funding-source-answers.ts';
import { linkIdFor } from './funding-source-links.ts';
import {
  asked,
  createFundingSourceWork,
  FundingSourceRefused,
  type FundingSourceTables,
  onPartnerPage,
  orStillWaiting,
  PARTNER_UNAVAILABLE,
  StillWaiting,
} from './funding-source-work.ts';
import { type Refused, refused, type StepUpAsked } from './refused.ts';
import { createStepUps, type Member, type SessionMember } from './use-case-work.ts';

/** Asking to renew a source's consent with a new list of suppliers: its operation, which the step-up names too. */
export const RENEWAL_OPERATION = 'funding-sources.renewal';
/** Starting it at the partner, once stepped up. */
export const RENEWAL_CONFIRM_OPERATION = 'funding-sources.renewal.confirm';
/** Asking the partner how it ended, once back from the bank. */
export const RENEWAL_REFRESH_OPERATION = 'funding-sources.renewal.refresh';

/** Who may renew the organisation's bank consent: its admins, who link it (PRD §7.3). */
export const RENEWING_ROLES = ['admin'] as const;

/** The most suppliers one renewal may name: well past any bank's consent known (10 on the variable consent). */
export const MOST_RENEWAL_SUPPLIERS = 50;

/** Each audit action a renewal records on its source's chain. */
const RENEWAL_ACTIONS = {
  started: 'funding_source.renewal_started',
  approved: 'funding_source.renewal_approved',
  refused: 'funding_source.renewal_refused',
} as const;

/** The notice each tells every admin (0126), `aboutId` the source. */
const RENEWAL_NOTICES = {
  started: 'consent_renewal_started',
  approved: 'consent_renewal_approved',
  refused: 'consent_renewal_refused',
} as const satisfies Record<keyof typeof RENEWAL_ACTIONS, NoticeKind>;

/** The tables renewing works on: the suppliers it names and the outbox it tells the admins through, beside a source's. */
export type RenewalTables = FundingSourceTables & SuppliersTables & NotificationsTables;
type RenewalTx = DatabaseTransaction<RenewalTables>;

/** Whom the source's consent in force lets the business pay, as the console shows it. */
interface ConsentCoverage {
  /** `listed`: only the payees it names; `open`: any; `unknown`: none kept (linked before 5B), the bank still decides. */
  readonly kind: 'listed' | 'open' | 'unknown';
  /** The most payees it may name, and how many it does; null unless listed. */
  readonly limit: number | null;
  readonly used: number | null;
  /** The suppliers whose verified payee in force it names. */
  readonly coveredSupplierIds: readonly string[];
}

type Unwritten = Refused | { readonly outcome: 'conflict' } | { readonly outcome: 'busy' };

type RenewalAskWrite = StepUpAsked | Unwritten;
type RenewalStartWrite =
  { readonly outcome: 'started'; readonly renewal: RenewalRecord; readonly authoriseUrl: string } | Unwritten;
type RenewalRefreshWrite =
  | {
      readonly outcome: 'refreshed';
      readonly renewal: RenewalRecord;
      readonly source: SourceRecord;
      readonly consentExpiry: PendingChoice | null;
    }
  | Unwritten;
type RenewalsRead =
  | { readonly outcome: 'read'; readonly renewals: readonly RenewalRecord[]; readonly consent: ConsentCoverage }
  | Refused;

export interface FundingSourceRenewals {
  ask(
    member: SessionMember,
    idempotent: IdempotentRequest,
    sourceId: string,
    supplierIds: readonly string[],
    correlationId: string,
  ): Promise<RenewalAskWrite>;
  start(
    member: SessionMember,
    idempotent: IdempotentRequest,
    sourceId: string,
    confirmed: { readonly stepUpChallengeId: string; readonly supplierIds: readonly string[] },
    correlationId: string,
  ): Promise<RenewalStartWrite>;
  refresh(
    member: Member,
    idempotent: IdempotentRequest,
    sourceId: string,
    renewalId: string,
    correlationId: string,
  ): Promise<RenewalRefreshWrite>;
  list(orgId: string, sourceId: string, correlationId: string): Promise<RenewalsRead>;
}

/**
 * The renewal's change, SHA-256: the source, its consent in force and every
 * supplier with the payee it resolved to, in order of supplier, so the step-up
 * starts exactly this list on exactly this consent and no other (a payee
 * changed since, or a consent renewed, makes it another change's).
 */
const renewalHash = (source: SourceRecord, payees: readonly RenewalPayee[]): Buffer =>
  changeHashOf([
    RENEWAL_OPERATION,
    source.id.toLowerCase(),
    source.accountConsentId,
    ...payees.map((payee) => `${payee.supplierId} ${payee.beneficiaryRef}`).sort(),
  ]);

/**
 * Whether a consent names exactly the payees a renewal sent, in any order: a
 * partner answering with another list (an earlier session's, or its own
 * change) is never taken as this renewal's (the 5B3b review).
 */
function namesAsSent(payees: ConsentPayees, renewal: RenewalRecord): boolean {
  if (payees.kind !== 'listed') return false;
  const sent = new Set(renewal.payees.map((payee) => payee.beneficiaryRef));
  const named = new Set(payees.beneficiaryRefs);
  return named.size === sent.size && [...named].every((ref) => sent.has(ref));
}

/**
 * Whether the partner's linked answer can't be taken for the source, which
 * then stays on its consent: an answer about another source or organisation,
 * or limits in another currency than the account's (the partner's fault, as
 * at a link's confirm: told), a consent already gone, or a source ENDED since.
 */
function answerRefused(source: SourceRecord, orgId: string, answer: FundingSourceState, log: Logger): boolean {
  if (answer.organizationId.toLowerCase() !== orgId.toLowerCase() || answer.externalRef !== source.externalRef) {
    log.error('funding_sources.partner_answer_mismatch', { sourceId: source.id });
    return true;
  }
  if (!limitsInAccountCurrency(answer)) {
    log.error('funding_sources.currency_mismatch', { sourceId: source.id });
    return true;
  }
  return answer.availability === 'UNAVAILABLE' || source.status === 'ENDED';
}

export function createFundingSourceRenewals({
  database,
  keys,
  ids,
  clock,
  rail,
  partner,
  challenges,
  outbox,
  logger,
}: {
  readonly database: Database<RenewalTables>;
  readonly keys: KeyProvider;
  readonly ids: IdGenerator;
  readonly clock: Clock;
  /** The partner's rail, or undefined where none is set up (config.partner): then every change answers PARTNER_UNAVAILABLE. */
  readonly rail: FinancialRailAdapter | undefined;
  /** The partner's name, as a renewal keeps it. */
  readonly partner: string;
  readonly challenges: StepUpChallenges;
  readonly outbox: Outbox;
  readonly logger: Logger;
}): FundingSourceRenewals {
  const work = createFundingSourceWork({ database, keys, ids, logger });
  const stepUps = createStepUps({ challenges, Refusal: FundingSourceRefused });
  const { brought } = createSourceAnswers({ sourceIn: work.sourceIn, keys, clock });

  /** The partner, when it can renew a consent with a new list: else why not, nothing asked of it. */
  const renewing = async (): Promise<FinancialRailAdapter | Refused> => {
    if (rail === undefined) return PARTNER_UNAVAILABLE;
    const can = await asked(() => rail.capabilities());
    if (can === 'unavailable') return PARTNER_UNAVAILABLE;
    return can.consentRenewal ? rail : refused(409, 'RENEWAL_NOT_OFFERED');
  };

  /** The supplier's verified current payee's reference, or null: unknown, another's, not VERIFIED or no payee yet. */
  const currentPayeeRef = async (
    tx: RenewalTx,
    states: SignedStates,
    orgId: string,
    supplierId: string,
  ): Promise<string | null> => {
    const read = await supplierOf(tx, states, { orgId, id: supplierId }, 'share');
    if (read.outcome === 'tampered') throw new FundingSourceRefused(503, 'INTEGRITY_FAILED');
    if (read.outcome === 'missing' || read.supplier.status !== 'VERIFIED') return null;
    const { supplier } = read;
    const version = await versionOf(tx, states, { orgId, id: supplier.currentVersionId }, supplier.id);
    if (version.outcome === 'tampered') throw new FundingSourceRefused(503, 'INTEGRITY_FAILED');
    return version.outcome === 'found' ? version.version.beneficiaryRef : null;
  };

  /** Each supplier named, with its verified current payee: RENEWAL_SUPPLIER_NOT_PAYABLE for one that has none. */
  const payeesOf = async (
    tx: RenewalTx,
    states: SignedStates,
    orgId: string,
    supplierIds: readonly string[],
  ): Promise<RenewalPayee[]> => {
    const payees: RenewalPayee[] = [];
    for (const supplierId of supplierIds) {
      const beneficiaryRef = await currentPayeeRef(tx, states, orgId, supplierId);
      if (beneficiaryRef === null) throw new FundingSourceRefused(409, 'RENEWAL_SUPPLIER_NOT_PAYABLE');
      payees.push({ supplierId, beneficiaryRef });
    }
    return payees;
  };

  /**
   * What a renewal of the source rests on, read and checked as the top of this
   * file says (`lock`: `share` to ask, `change` to start): the admin, the
   * source, its consent's terms, each supplier's payee, and no other renewal
   * open (the one `idempotent` names for this change, a retry's own, is no
   * other); with the change its step-up binds and our ID for it.
   */
  const renewalPlan = async (
    tx: RenewalTx,
    states: SignedStates,
    member: Member,
    {
      sourceId,
      supplierIds,
      idempotent,
    }: { sourceId: string; supplierIds: readonly string[]; idempotent: IdempotentRequest },
    lock: 'share' | 'change',
  ) => {
    const { orgId } = member;
    const { id: startedBy } = await work.memberIn(tx, states, member, RENEWING_ROLES);
    const found = await work.sourceIn(tx, states, { orgId, id: sourceId }, lock);
    const { source } = found;
    if (source.status === 'ENDED') throw new FundingSourceRefused(409, 'SOURCE_NOT_USABLE');
    const terms = await consentPayeesOf(tx, { orgId, sourceId: source.id, consentId: source.accountConsentId });
    if (terms?.kind !== 'listed') throw new FundingSourceRefused(409, 'CONSENT_PAYEES_OPEN');
    if (supplierIds.length > terms.limit) throw new FundingSourceRefused(409, 'CONSENT_PAYEE_LIMIT');
    const payees = await payeesOf(tx, states, orgId, supplierIds);
    const changeHash = renewalHash(source, payees);
    const renewalId = linkIdFor(idempotent, changeHash.toString('hex'));
    const open = await openRenewalOf(tx, { orgId, sourceId: source.id });
    if (open !== undefined && open.id !== renewalId) throw new FundingSourceRefused(409, 'RENEWAL_ALREADY_OPEN');
    return { startedBy, found, payees, changeHash, renewalId };
  };

  /** The early check's plan, thrown out of a write whose key no request holds yet, so nothing of the write is kept. */
  class FirstWithKey extends Error {
    readonly plan: Awaited<ReturnType<typeof renewalPlan>>;

    constructor(plan: Awaited<ReturnType<typeof renewalPlan>>) {
      super('the first request with its key');
      this.name = 'FirstWithKey';
      this.plan = plan;
    }
  }

  /**
   * The start's early check, run inside a write as the start's own would be (its key claimed first), then undone: a
   * key holding an answer replays it (`replayed`), another request's key its refusal (`conflict`, `busy`), a refused
   * check its refusal; the first request with the key gets the plan, with nothing kept.
   */
  const earlyOrReplay = async (
    member: SessionMember,
    idempotent: IdempotentRequest,
    correlationId: string,
    asking: Parameters<typeof renewalPlan>[3],
  ) => {
    try {
      return await work.write(member, idempotent, correlationId, async (tx, states) => {
        throw new FirstWithKey(await renewalPlan(tx, states, member, asking, 'share'));
      });
    } catch (error) {
      if (error instanceof FirstWithKey) return error.plan;
      throw error;
    }
  };

  /** A start's answer: the renewal its key names, with the partner's page it was started with, as kept. */
  const startedAnswer = async (
    orgId: string,
    sourceId: string,
    renewalId: string,
    correlationId: string,
  ): Promise<RenewalStartWrite> => {
    const read = await work.answered(orgId, correlationId, (tx) =>
      renewalIn(tx, { orgId, sourceId, id: renewalId }, 'share'),
    );
    if (read.outcome === 'refused') return read;
    return { outcome: 'started', renewal: read, authoriseUrl: read.authoriseUrl };
  };

  /** The partner's session for the renewal, on its own page; or why not, with nothing started there. */
  const sessionFor = async (
    partnerRail: FinancialRailAdapter,
    renewal: RenewalContext,
    log: Logger,
  ): Promise<PartnerLinkSession | Refused> => {
    try {
      const session = await asked(() => partnerRail.startConsentRenewal(renewal));
      if (session === 'unavailable') return PARTNER_UNAVAILABLE;
      return onPartnerPage(session.authoriseUrl, partnerRail, log) ? session : PARTNER_UNAVAILABLE;
    } catch (error) {
      if (!(error instanceof ConsentRenewalRefused)) throw error;
      log.warn('funding_sources.renewal_refused_by_partner', { reason: error.reason });
      return refused(409, error.reason === 'not_offered' ? 'RENEWAL_NOT_OFFERED' : 'RENEWAL_REFUSED_BY_PARTNER');
    }
  };

  /** The renewal of the source, read: NOT_FOUND for one not the source's. */
  const renewalIn = async (
    tx: RenewalTx,
    key: { readonly orgId: string; readonly sourceId: string; readonly id: string },
    lock: 'share' | 'change',
  ): Promise<RenewalRecord> => {
    const renewal = await renewalOf(tx, key, lock);
    if (renewal === undefined) throw new FundingSourceRefused(404, 'NOT_FOUND');
    return renewal;
  };

  /**
   * What the renewal did, on the source's chain and to every admin: the
   * source read again for change, as its signed state may have just moved.
   */
  const told = async (
    tx: RenewalTx,
    states: SignedStates,
    member: Member,
    sourceId: string,
    what: keyof typeof RENEWAL_ACTIONS,
    details: Record<string, string>,
  ): Promise<void> => {
    const key = { orgId: member.orgId, id: sourceId };
    const { state } = await work.sourceIn(tx, states, key, 'change');
    await states.record(
      tx,
      SOURCES,
      key,
      state,
      {},
      {
        actor: { type: 'user', id: member.userId },
        action: RENEWAL_ACTIONS[what],
        details,
      },
    );
    await outbox.add(tx, [
      {
        orgId: member.orgId,
        recipientUserId: null,
        kind: RENEWAL_NOTICES[what],
        membershipId: null,
        role: null,
        aboutId: sourceId,
      },
    ]);
  };

  /** Settles the open renewal from the partner's answer, as the top of this file says. */
  const settle = async (
    tx: RenewalTx,
    states: SignedStates,
    member: Member,
    found: Awaited<ReturnType<typeof work.sourceIn>>,
    renewal: RenewalRecord,
    { outcome, log }: { readonly outcome: LinkOutcome; readonly log: Logger },
  ): Promise<void> => {
    if (outcome.kind === 'waiting') throw new StillWaiting();
    const key = { orgId: member.orgId, id: renewal.id };
    const sourceId = found.source.id;
    const ended = async (reason: 'rejected' | 'expired' | 'unknown') => {
      await settleRenewal(tx, key, { outcome: reason }, clock.now());
      await told(tx, states, member, sourceId, 'refused', { renewalId: renewal.id, outcome: reason });
    };
    if (outcome.kind === 'refused') return ended(outcome.reason);
    if (answerRefused(found.source, member.orgId, outcome.source, log)) return ended('rejected');
    if (!namesAsSent(outcome.source.payees, renewal)) {
      log.error('funding_sources.renewal_payees_mismatch', { renewalId: renewal.id, sourceId });
      return ended('unknown');
    }
    await brought(tx, states, member, { found, lookup: { kind: 'found', source: outcome.source }, logger: log });
    const consentId = outcome.source.accountConsentId;
    // An answer older than the one the source holds moves nothing (updateFromPartner): left open, read again later.
    const { source: now } = await work.sourceIn(tx, states, { orgId: member.orgId, id: sourceId }, 'change');
    if (now.accountConsentId !== consentId) {
      log.warn('funding_sources.renewal_answer_older', { renewalId: renewal.id, sourceId });
      return;
    }
    await settleRenewal(tx, key, { outcome: 'linked', consentId }, clock.now());
    await told(tx, states, member, sourceId, 'approved', {
      renewalId: renewal.id,
      accountConsentId: consentId,
      replacesConsentId: renewal.replacesConsentId,
    });
  };

  /**
   * Whom the consent in force lets the business pay, and the suppliers whose
   * verified payee in force it names, however the consent was made (a link's
   * or a renewal's): the versions naming its payees found first, each
   * supplier then read through its signed state.
   */
  const coverageOf = async (
    tx: RenewalTx,
    states: SignedStates,
    orgId: string,
    source: SourceRecord,
  ): Promise<ConsentCoverage> => {
    const terms = await consentPayeesOf(tx, { orgId, sourceId: source.id, consentId: source.accountConsentId });
    if (terms?.kind !== 'listed') {
      return { kind: terms?.kind ?? 'unknown', limit: null, used: null, coveredSupplierIds: [] };
    }
    const coveredSupplierIds: string[] = [];
    for (const supplierId of await suppliersPaidTo(tx, orgId, terms.beneficiaryRefs)) {
      const ref = await currentPayeeRef(tx, states, orgId, supplierId);
      if (ref !== null && terms.beneficiaryRefs.includes(ref)) coveredSupplierIds.push(supplierId);
    }
    return { kind: 'listed', limit: terms.limit, used: terms.beneficiaryRefs.length, coveredSupplierIds };
  };

  return {
    async ask(member, idempotent, sourceId, supplierIds, correlationId) {
      const partnerRail = await renewing();
      if ('outcome' in partnerRail) return partnerRail;
      const named = supplierIds.map((id) => id.toLowerCase());
      const done = await work.write(member, idempotent, correlationId, async (tx, states) => {
        const asking = { sourceId, supplierIds: named, idempotent };
        const { changeHash } = await renewalPlan(tx, states, member, asking, 'share');
        return stepUps.ask(tx, member, { action: RENEWAL_OPERATION, changeHash });
      });
      if (isUnwritten(done)) return done;
      return { outcome: 'asked', stepUpChallengeId: done.result.resourceId };
    },

    async start(member, idempotent, sourceId, { stepUpChallengeId, supplierIds }, correlationId) {
      const partnerRail = await renewing();
      if ('outcome' in partnerRail) return partnerRail;
      const named = supplierIds.map((id) => id.toLowerCase());
      const asking = { sourceId, supplierIds: named, idempotent };
      const answer = (resourceId: string) => startedAnswer(member.orgId, sourceId, resourceId, correlationId);
      // Before the partner is asked: a key answered already replays that answer, nothing asked of the partner (the
      // 5B3b review); a renewal that would be refused opens no session there.
      const early = await earlyOrReplay(member, idempotent, correlationId, asking);
      if ('outcome' in early) return isUnwritten(early) ? early : answer(early.result.resourceId);
      const { renewalId } = early;
      const log = logger.child({ correlationId, orgId: member.orgId });
      const session = await sessionFor(
        partnerRail,
        {
          organizationId: member.orgId,
          linkId: renewalId,
          externalRef: early.found.source.externalRef,
          payeeRefs: early.payees.map((payee) => payee.beneficiaryRef),
        },
        log,
      );
      if ('outcome' in session) return session;
      const hold = (tx: RenewalTx) => holdBrake(tx, SOURCE_BRAKE, member.orgId, sourceId);
      const done = await work.brakeWrite(member, idempotent, correlationId, hold, async (tx, states) => {
        const held = await challenges.hold(tx, member.sessionId);
        const plan = await renewalPlan(tx, states, member, asking, 'change');
        // The list and consent the partner was asked for, still: else its session is for another change.
        if (!plan.changeHash.equals(early.changeHash)) throw new FundingSourceRefused(409, 'RENEWAL_CHANGED');
        const { source } = plan.found;
        const change = { action: RENEWAL_OPERATION, changeHash: plan.changeHash };
        const consumed = await stepUps.consumed(tx, member, held, stepUpChallengeId, change, { passkeyRequired: true });
        try {
          await addRenewal(tx, {
            orgId: member.orgId,
            id: renewalId,
            sourceId: source.id,
            replacesConsentId: source.accountConsentId,
            startedBy: plan.startedBy,
            partner,
            sessionRef: session.sessionRef,
            authoriseUrl: session.authoriseUrl,
            payees: plan.payees,
            expiresAt: session.expiresAt,
            createdAt: clock.now(),
          });
        } catch (error) {
          if (isRenewalTaken(error)) throw new FundingSourceRefused(409, 'IDEMPOTENCY_KEY_REUSED');
          throw error;
        }
        await told(tx, states, member, source.id, 'started', {
          renewalId,
          suppliers: String(plan.payees.length),
          replacesConsentId: source.accountConsentId,
          ...stepUpDetails(consumed),
        });
        return { status: 201, resourceId: renewalId };
      });
      if (isUnwritten(done)) return done;
      // A request with the key answered meanwhile replays its renewal, whose page is its own, never this call's.
      return answer(done.result.resourceId);
    },

    async refresh(member, idempotent, sourceId, renewalId, correlationId) {
      if (rail === undefined) return PARTNER_UNAVAILABLE;
      const key = { orgId: member.orgId, sourceId, id: renewalId };
      // Only a renewal of the organisation's own source is asked about, never an ID from anywhere else.
      const known = await work.answered(member.orgId, correlationId, (tx) => renewalIn(tx, key, 'share'));
      if (known.outcome === 'refused') return known;
      const outcome =
        known.outcome === 'open'
          ? await asked(() => rail.confirmSourceLink({ organizationId: member.orgId, linkId: renewalId }))
          : undefined;
      if (outcome === 'unavailable') return PARTNER_UNAVAILABLE;
      const log = logger.child({ correlationId, orgId: member.orgId });
      const hold = (tx: RenewalTx) => holdBrake(tx, SOURCE_BRAKE, member.orgId, sourceId);
      const done = await orStillWaiting(() =>
        work.brakeWrite(member, idempotent, correlationId, hold, async (tx, states) => {
          await work.memberIn(tx, states, member, RENEWING_ROLES);
          const found = await work.sourceIn(tx, states, { orgId: member.orgId, id: sourceId }, 'change');
          const renewal = await renewalIn(tx, key, 'change');
          // Settled already, by this write's retry or another refresh: answered as it stands.
          if (renewal.outcome === 'open' && outcome !== undefined) {
            await settle(tx, states, member, found, renewal, { outcome, log });
          }
          return { status: 200, resourceId: renewalId };
        }),
      );
      // Still waiting leaves nothing written: answered with the renewal as it stands, open.
      if (isUnwritten(done)) return done;
      const read = await work.answered(member.orgId, correlationId, async (tx, states) => {
        const renewal = await renewalIn(tx, key, 'share');
        const { source } = await work.sourceIn(tx, states, { orgId: member.orgId, id: sourceId }, 'share');
        return { renewal, source, consentExpiry: await consentExpiryOf(tx, states, member.orgId, source.id) };
      });
      if ('outcome' in read) return read;
      return { outcome: 'refreshed', ...read };
    },

    async list(orgId, sourceId, correlationId) {
      const read = await work.answered(orgId, correlationId, async (tx, states) => {
        const { source } = await work.sourceIn(tx, states, { orgId, id: sourceId }, 'share');
        return {
          renewals: await renewalsOf(tx, { orgId, sourceId: source.id }),
          consent: await coverageOf(tx, states, orgId, source),
        };
      });
      if ('outcome' in read) return read;
      return { outcome: 'read', ...read };
    },
  };
}
