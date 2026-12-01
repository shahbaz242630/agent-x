// What every funding-source use case does the same way (D2-3b, D2-4), on
// use-case-work.ts's shared transaction, write, read and member check: a
// source read and verified, and the partner's answer told apart from its
// silence.
import { type FundingSourcesTables, sourceOf, type SourceRecord } from '@agentx/core/modules/funding-sources';
import type { SignedStates } from '@agentx/core/modules/audit';
import type { LimitReservationsTables } from '@agentx/core/modules/limit-reservations';
import { type FinancialRailAdapter, isPartnerPage, RailUnavailable } from '@agentx/core/modules/providers';
import type { SpendRequestsTables } from '@agentx/core/modules/spend-requests';
import type { IdGenerator } from '@agentx/core/shared-kernel';
import type { Database, DatabaseTransaction } from '@agentx/platform/db';
import type { KeyProvider } from '@agentx/platform/keys';
import type { Logger } from '@agentx/platform/observability';
import { refused } from './refused.ts';
import { createUseCaseWork, type Member, UseCaseRefused, type UseCaseTables } from './use-case-work.ts';

/** The tables the funding-source use cases work on: the requests and holdings a suspend's or an end's cascade ends too (C3). */
export type FundingSourceTables = UseCaseTables & FundingSourcesTables & SpendRequestsTables & LimitReservationsTables;
export type FundingSourceTx = DatabaseTransaction<FundingSourceTables>;

/** Who is acting: a signed-in member, in the organisation the access hook verified. */
export type FundingSourceMember = Member;

export const PARTNER_UNAVAILABLE = refused(503, 'PARTNER_UNAVAILABLE');

/** The sources' UseCaseRefused: the only refusal their work answers. */
export class FundingSourceRefused extends UseCaseRefused {}

/**
 * The partner says the person hasn't finished yet (at their bank, or at its
 * payee form): thrown inside the write, so nothing of it is kept, the key's
 * claim included, and asking again with the same key asks the partner again.
 */
export class StillWaiting extends Error {
  constructor() {
    super('still waiting at the partner');
    this.name = 'StillWaiting';
  }
}

/** A write's outcome, or `waiting` when the partner said StillWaiting inside it: nothing of it kept, the key's claim included. */
export async function orStillWaiting<T>(run: () => Promise<T>): Promise<T | { readonly outcome: 'waiting' }> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof StillWaiting) return { outcome: 'waiting' };
    throw error;
  }
}

/** The partner's answer, or `unavailable` when it didn't give one. */
export async function asked<T>(call: () => Promise<T>): Promise<T | 'unavailable'> {
  try {
    return await call();
  } catch (error) {
    if (error instanceof RailUnavailable) return 'unavailable';
    throw error;
  }
}

/** The most a partner's page may be, as 0126 keeps a renewal's (authorise_url): no longer than 2048 characters. */
const PARTNER_PAGE_MOST = 2048;
/** What 0126 keeps of it: printable ASCII only, no raw space or control character (`^https://[!-~]+$`). */
const PARTNER_PAGE_CHARACTERS = /^https:\/\/[!-~]+$/;

/**
 * Whether a page the partner gave may be sent to a person's browser: its own,
 * over HTTPS (the S68 audit, isPartnerPage), and one Agent X can keep as given
 * (0126's check on a renewal's page: at most 2048 printable ASCII characters,
 * no raw space), so a page that can't be kept is refused here, never a failed
 * write after the partner was asked. A link's page is held to the same rule.
 * Anything else is told, and the caller answers PARTNER_UNAVAILABLE, sending no
 * one anywhere.
 */
export function onPartnerPage(url: string, rail: FinancialRailAdapter, log: Logger): boolean {
  const keepable = url.length <= PARTNER_PAGE_MOST && PARTNER_PAGE_CHARACTERS.test(url);
  if (keepable && isPartnerPage(url, rail.authoriseOrigin)) return true;
  log.error('funding_sources.partner_page_refused', {
    partner: rail.identity.partner,
    why: keepable ? 'not_its_origin' : 'not_keepable',
  });
  return false;
}

/** The work, over the source's tables and any more its use case needs (a renewal's suppliers and outbox, 5B3b). */
export function createFundingSourceWork<Tables extends FundingSourceTables>(services: {
  readonly database: Database<Tables>;
  readonly keys: KeyProvider;
  readonly ids: IdGenerator;
  readonly logger: Logger;
}) {
  return {
    ...createUseCaseWork({ ...services, Refusal: FundingSourceRefused }),

    /** The source, read and verified: NOT_FOUND, or INTEGRITY_FAILED for one that can't be believed. */
    sourceIn: async (
      tx: FundingSourceTx,
      states: SignedStates,
      key: { readonly orgId: string; readonly id: string },
      lock: 'share' | 'change',
    ) => {
      const read = await sourceOf(tx, states, key, lock);
      if (read.outcome === 'tampered') throw new FundingSourceRefused(503, 'INTEGRITY_FAILED');
      if (read.outcome === 'missing') throw new FundingSourceRefused(404, 'NOT_FOUND');
      return read satisfies { source: SourceRecord };
    },
  };
}
