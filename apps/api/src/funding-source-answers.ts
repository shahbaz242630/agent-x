// Bringing a funding source up to the partner's answer about it (D2-4, E7):
// one copy for a refresh (funding-source-changes.ts) and a renewal's settle
// (funding-source-renewals.ts, Phase 5 5B3b), so a consent the partner moved
// is taken the same way whichever asked. In the caller's transaction, which
// read the source for change:
// - an answer that ends it (unknown to the partner, or gone for good:
//   partnerEnds) first DENIES its pending requests (voidPendingOf, Phase 3
//   C3; decision 7), unless its consent only ran out and its admin chose to
//   hold them (decision 21);
// - then its consent's lapse, if the answer says it ran out, logged once
//   (E7c, consent-lapses.ts), after the requests' locks (ADR-006 §6);
// - then the answer recorded through its signed state (updateFromPartner:
//   only what changed, never an answer older than the one it holds, and whom
//   the new consent lets the business pay kept beside it), or the source
//   ENDED when the partner no longer knows it.
import type { SignedStates } from '@agentx/core/modules/audit';
import { endUnknownToPartner, partnerEnds, updateFromPartner } from '@agentx/core/modules/funding-sources';
import type { SourceLookup } from '@agentx/core/modules/providers';
import { voidPendingOf } from '@agentx/core/modules/spend-requests';
import type { Clock } from '@agentx/core/shared-kernel';
import type { KeyProvider } from '@agentx/platform/keys';
import type { Logger } from '@agentx/platform/observability';

import { holdsOverExpiry } from './consent-expiry-choice.ts';
import { lapseAnswered, type LapsedConsent, lapseRecorded } from './consent-lapses.ts';
import type { createFundingSourceWork, FundingSourceMember, FundingSourceTx } from './funding-source-work.ts';

type SourceIn = ReturnType<typeof createFundingSourceWork>['sourceIn'];
type FoundSource = Awaited<ReturnType<SourceIn>>;

export function createSourceAnswers({
  sourceIn,
  keys,
  clock,
}: {
  /** The work's own read of a source (funding-source-work.ts). */
  readonly sourceIn: SourceIn;
  readonly keys: KeyProvider;
  readonly clock: Clock;
}) {
  /**
   * The source read for change, after its consent's lapse is recorded when one
   * is given and not logged yet (E7c): recorded, its signed state moved on, so
   * read again for what follows to record from (each verified state used once).
   */
  const afterLapse = async (
    tx: FundingSourceTx,
    states: SignedStates,
    key: { readonly orgId: string; readonly id: string },
    found: FoundSource,
    lapsed: LapsedConsent | undefined,
  ) =>
    lapsed !== undefined && (await lapseRecorded(tx, states, found, key.orgId, lapsed))
      ? sourceIn(tx, states, key, 'change')
      : found;

  /** The source, read for change (`found`), brought up to the partner's answer (`lookup`) as the top of this file says. */
  const brought = async (
    tx: FundingSourceTx,
    states: SignedStates,
    member: FundingSourceMember,
    { found, lookup, logger }: { readonly found: FoundSource; readonly lookup: SourceLookup; readonly logger: Logger },
  ): Promise<void> => {
    const key = { orgId: member.orgId, id: found.source.id };
    const actor = { type: 'user' as const, id: member.userId };
    // Consent run out on a source whose admin chose to hold its requests until it is renewed (decision 21, E7)
    // neither ends it nor voids them: its choice is read only when the partner says the consent is gone.
    const holdsExpired =
      lookup.kind === 'found' &&
      lookup.source.availability === 'UNAVAILABLE' &&
      (await holdsOverExpiry(tx, states, member.orgId, key.id, found.state));
    if (lookup.kind === 'not_found' || partnerEnds(found.source, lookup.source, holdsExpired)) {
      const braked = { fundingSourceId: key.id };
      await voidPendingOf(tx, states, keys, member.orgId, braked, 'SOURCE_NOT_USABLE', clock.now());
    }
    // The lapse (E7c), after the requests' locks (ADR-006 §6), before the source ends or takes a renewal.
    const answered = lookup.kind === 'found' ? lookup.source : undefined;
    const current = await afterLapse(tx, states, key, found, lapseAnswered(found.source, answered, clock.now()));
    if (lookup.kind === 'not_found') await endUnknownToPartner(tx, states, key, current, actor);
    else await updateFromPartner(tx, states, key, current, { state: lookup.source, actor, holdsExpired, logger });
  };

  return { afterLapse, brought };
}
