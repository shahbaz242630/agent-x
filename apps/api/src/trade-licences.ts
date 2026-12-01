// The organisation's trade licence number (Phase 5 slice 5B3c; plan F6,
// P5-6; Rule Book §1.9): v2.2 of the UAE Open Finance standard carries the
// payer's on every payment under a long-lived consent, so the hand-off puts
// the newest one on each intent (handoff.ts). Kept as insert-only versions
// (0125), unsealed: the bank checks the number against the business it
// knows.
//
// - `read`: the number standing now, for every member; null for none set.
// - `ask` (`organization.trade-licence`), an admin, with the number: the key
//   claimed; the admin read again; the number standing, which must differ
//   (TRADE_LICENCE_UNCHANGED: a step-up for nothing); a challenge bound to
//   the version standing and the new number, so the passkey confirms exactly
//   that change.
// - `confirm` (`organization.trade-licence.confirm`), with the challenge and
//   the same number: the brake of the organisation's trade licence, so two
//   admins confirming at once take turns; the same reads; the challenge
//   consumed with a passkey (SEC-HA-12); then the new version, and
//   `organization.trade_licence_set` on the organisation's audit chain with
//   the number and the step-up's evidence (partner S119: everything logged),
//   and `organization_trade_licence_changed` written for every admin, in the
//   same transaction: the number goes to the bank on every payment.
//
// Account types: Agent X keeps no personal or organisation type yet (the
// Personal-mode proposal, partner S113, is undecided), so no account is
// refused here for being a person's; that refusal comes with the type.
//
// Lock order (ADR-006 §6): the idempotency key, the brake (1a), the step-up
// challenge's session, the admin's membership (2a), the versions (a plain
// read), the challenge consumed, the new version, the chain head, then the
// notice, a new row that waits on nothing.
import { createAuditTrail, type SignedStates } from '@agentx/core/modules/audit';
import { changeHashOf, type StepUpChallenges, stepUpDetails } from '@agentx/core/modules/identity';
import type { NotificationsTables, Outbox } from '@agentx/core/modules/notifications';
import {
  addTradeLicence,
  type OrganizationsTables,
  tradeLicenceOf,
  type TradeLicenceVersion,
} from '@agentx/core/modules/organizations';
import type { Clock, IdGenerator } from '@agentx/core/shared-kernel';
import {
  type Database,
  type DatabaseTransaction,
  type IdempotentRequest,
  isUnwritten,
  lockName,
} from '@agentx/platform/db';
import type { KeyProvider } from '@agentx/platform/keys';
import type { Logger } from '@agentx/platform/observability';

import type { Refused, StepUpAsked } from './refused.ts';
import {
  createStepUps,
  createUseCaseWork,
  type Member,
  type SessionMember,
  UseCaseRefused,
  type UseCaseTables,
  type Written,
} from './use-case-work.ts';

/** Asking to set the trade licence number: its operation, which the step-up names as its action too. */
export const TRADE_LICENCE_OPERATION = 'organization.trade-licence';
/** Setting it, once stepped up. */
export const TRADE_LICENCE_CONFIRM_OPERATION = 'organization.trade-licence.confirm';

/** Who may set it: the admins, who answer for the organisation's details. */
export const TRADE_LICENCE_ROLES = ['admin'] as const;

/** The brake two admins' confirms take turns at, so each confirms from the version standing. */
const TRADE_LICENCE_BRAKE = 'trade-licence';

type TradeLicenceTables = UseCaseTables & OrganizationsTables & NotificationsTables;
type TradeLicenceTx = DatabaseTransaction<TradeLicenceTables>;

/** Refused inside a trade licence's work, so its transaction ends there. */
class TradeLicenceRefused extends UseCaseRefused {}

/** The number standing now, read: null for none set. */
export type TradeLicenceRead =
  { readonly outcome: 'read'; readonly tradeLicence: TradeLicenceVersion | null } | Refused;

/** A step-up asked, the number set (the version standing once it was), or the write's refusal. */
export type TradeLicenceWrite =
  | { readonly outcome: 'set'; readonly tradeLicence: TradeLicenceVersion | null }
  | StepUpAsked
  | Refused
  | { readonly outcome: 'conflict' }
  | { readonly outcome: 'busy' };

export interface TradeLicences {
  read(member: Member, correlationId: string): Promise<TradeLicenceRead>;
  ask(
    member: SessionMember,
    idempotent: IdempotentRequest,
    licence: string,
    correlationId: string,
  ): Promise<TradeLicenceWrite>;
  confirm(
    member: SessionMember,
    idempotent: IdempotentRequest,
    confirmed: { readonly stepUpChallengeId: string; readonly licence: string },
    correlationId: string,
  ): Promise<TradeLicenceWrite>;
}

/**
 * The change's SHA-256: the organisation, the version standing (none for a number never set), so a change confirmed
 * is exactly the one asked from where it stood, and the new number.
 */
const changeHash = (orgId: string, standing: TradeLicenceVersion | null, licence: string): Buffer =>
  changeHashOf([TRADE_LICENCE_OPERATION, orgId.toLowerCase(), standing?.id.toLowerCase() ?? 'unset', licence]);

export function createTradeLicences({
  database,
  keys,
  ids,
  clock,
  challenges,
  outbox,
  logger,
}: {
  readonly database: Database<TradeLicenceTables>;
  readonly keys: KeyProvider;
  readonly ids: IdGenerator;
  readonly clock: Clock;
  readonly challenges: StepUpChallenges;
  readonly outbox: Outbox;
  readonly logger: Logger;
}): TradeLicences {
  const work = createUseCaseWork({ database, keys, ids, logger, Refusal: TradeLicenceRefused });
  const stepUps = createStepUps({ challenges, Refusal: TradeLicenceRefused });

  /** The admin read again, and the change's hash from the version standing; TRADE_LICENCE_UNCHANGED for the same number. */
  const changeable = async (tx: TradeLicenceTx, states: SignedStates, member: SessionMember, licence: string) => {
    await work.memberIn(tx, states, member, TRADE_LICENCE_ROLES);
    const standing = await tradeLicenceOf(tx, member.orgId);
    if (standing?.licence === licence) throw new TradeLicenceRefused(409, 'TRADE_LICENCE_UNCHANGED');
    return changeHash(member.orgId, standing, licence);
  };

  /** The number standing once the write is done, or the write's own answer. */
  const setAfter = async (orgId: string, correlationId: string, done: Written): Promise<TradeLicenceWrite> => {
    if (isUnwritten(done)) return done;
    return work.answered(orgId, correlationId, async (tx) => ({
      outcome: 'set' as const,
      tradeLicence: await tradeLicenceOf(tx, orgId),
    }));
  };

  return {
    read: (member, correlationId) =>
      work.answered(member.orgId, correlationId, async (tx) => ({
        outcome: 'read' as const,
        tradeLicence: await tradeLicenceOf(tx, member.orgId),
      })),

    async ask(member, idempotent, licence, correlationId) {
      const done = await work.write(member, idempotent, correlationId, async (tx, states) => {
        const hash = await changeable(tx, states, member, licence);
        return stepUps.ask(tx, member, { action: TRADE_LICENCE_OPERATION, changeHash: hash });
      });
      return isUnwritten(done) ? done : { outcome: 'asked', stepUpChallengeId: done.result.resourceId };
    },

    async confirm(member, idempotent, { stepUpChallengeId, licence }, correlationId) {
      const brake = lockName(TRADE_LICENCE_BRAKE, member.orgId);
      const done = await work.routineBrakeWrite(member, idempotent, correlationId, brake, async (tx, states) => {
        const held = await challenges.hold(tx, member.sessionId);
        const hash = await changeable(tx, states, member, licence);
        const consumed = await stepUps.consumed(
          tx,
          member,
          held,
          stepUpChallengeId,
          { action: TRADE_LICENCE_OPERATION, changeHash: hash },
          { passkeyRequired: true },
        );
        const version = { id: ids.next(), licence, setBy: member.userId, setAt: clock.now() };
        await addTradeLicence(tx, member.orgId, version);
        await createAuditTrail({ keys, ids, correlationId }).record(tx, member.orgId, {
          actor: { type: 'user', id: member.userId },
          action: 'organization.trade_licence_set',
          subject: { type: 'trade_licence', id: version.id, version: 1 },
          details: { tradeLicence: licence, ...stepUpDetails(consumed) },
        });
        // Every admin told, the one who set it too: found as it is sent (the outbox's fan-out).
        await outbox.add(tx, [
          {
            orgId: member.orgId,
            recipientUserId: null,
            kind: 'organization_trade_licence_changed',
            membershipId: null,
            role: null,
            aboutId: member.orgId,
          },
        ]);
        return { status: 200, resourceId: version.id };
      });
      return setAfter(member.orgId, correlationId, done);
    },
  };
}
