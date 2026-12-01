// The mandates' database tests' shared world (Phase 2 B4; S89's simplify
// review): an organisation with an admin, an active agent, a funding source
// linked through the fake partner and two signed suppliers, the people and
// keys the use cases take, a mandate drafted and accepted, the step-up's
// sign-in, and the reads the tests make of them. Its organisation's monthly
// cap is chosen, AED 20,000 (E2: no agent spends until it is), unless a test
// asks for none chosen. A helper,
// not a test: Vitest leaves `*.helper.test.ts` out (vitest.config.ts), and
// the name keeps it with the tests, which alone may import @agentx/testing.
import { createHash, randomBytes } from 'node:crypto';

import {
  addAgent,
  addAgentKey,
  agentKeyText,
  type AgentsTables,
  keySecretMessage,
  type Scope,
} from '@agentx/core/modules/agents';
import { type AuditTables, withSignedStates } from '@agentx/core/modules/audit';
import type { DirectoryTables } from '@agentx/core/modules/directory';
import {
  addLink,
  addSource,
  type FundingSourcesTables,
  settleLink,
  sourceOf,
  updateFromPartner,
} from '@agentx/core/modules/funding-sources';
import {
  addMembership,
  createSessions,
  createStepUpChallenges,
  deactivateMembership,
  grantsBelieved,
  grantsToChange,
  type IdentityTables,
  memberOf,
  type Role,
  userForSubject,
} from '@agentx/core/modules/identity';
import type { LimitReservationsTables } from '@agentx/core/modules/limit-reservations';
import { acceptDraft, mandateOf, MANDATES, type MandatesTables, setPolicy } from '@agentx/core/modules/mandates';
import type { NotificationsTables } from '@agentx/core/modules/notifications';
import { createOrganization, ORGANIZATIONS, type OrganizationsTables } from '@agentx/core/modules/organizations';
import { registerOrganization } from '@agentx/core/modules/directory';
import { createFakeRail, type FakeRail, type FundingSourceState } from '@agentx/core/modules/providers';
import type { SpendRequestsTables } from '@agentx/core/modules/spend-requests';
import { addSupplier, supplierOf, type SuppliersTables, verifySupplier } from '@agentx/core/modules/suppliers';
import { DAY_MS, type IdGenerator, money } from '@agentx/core/shared-kernel';
import { type Database, type IdempotentRequest, withTenant } from '@agentx/platform/db';
import { createKeyProvider, type KeyProvider, PURPOSES } from '@agentx/platform/keys';
import { type FixedClock, SequentialIds, testLogger } from '@agentx/testing';

import { DRAFT_OPERATION, type MandateDraft, type MandateRegistry, type MandateWrite } from './mandate-registry.ts';
import { capChoiceDetails, SUGGESTED_MONTHLY_CAP_MINOR } from './monthly-cap-choice.ts';
import type { SessionMember } from './use-case-work.ts';

export type MandateWorldTables = IdentityTables &
  MandatesTables &
  AgentsTables &
  FundingSourcesTables &
  SuppliersTables &
  OrganizationsTables &
  DirectoryTables &
  NotificationsTables &
  AuditTables &
  SpendRequestsTables &
  LimitReservationsTables;

export const keys = createKeyProvider(
  Object.fromEntries(
    PURPOSES.map((purpose, index) => [purpose, { current: 1, versions: new Map([[1, Buffer.alloc(32, index + 1)]]) }]),
  ),
);
export const OPERATOR = { type: 'system' as const, id: 'test-operator' };
export const PASSKEY = ['pwd', 'user', 'mfa'] as const;
const ACCOUNT = 'sme-rak-trading-emirati-acct-01';

export type Member = SessionMember & { readonly membershipId: string };

export interface World {
  readonly org: string;
  readonly admin: Member;
  readonly agent: string;
  readonly source: string;
  /** The source's consent per payment, in fils. */
  readonly maxPayment: bigint;
  /** The source as the partner answered it when linked. */
  readonly state: FundingSourceState;
  readonly suppliers: readonly string[];
  /** The world's own fake partner, holding its source's consent: what a hand-off pays through (Phase 4 B4). */
  readonly rail: FakeRail;
}

export const AED = (minor: bigint) => money(minor, 'AED');

/** What an organisation made before one of GM-1a, GM-1b and TR-2 was born counting, as its `organization.created` said. */
const bornCounting = ({
  madeBeforeMonthTotals,
  madeBeforePayeeWindows,
}: {
  readonly madeBeforeMonthTotals: boolean;
  readonly madeBeforePayeeWindows: boolean;
}): Record<string, string> => {
  if (madeBeforeMonthTotals) return {};
  if (madeBeforePayeeWindows) return { monthTotals: 'signed' };
  return { monthTotals: 'signed', payeeWindows: 'signed' };
};

export const refused = (status: number, code: string) => ({ outcome: 'refused', status, code });

/** The step-up an ask answered with. */
export const askedFor = (write: { readonly outcome: string; readonly stepUpChallengeId?: string }): string => {
  if (write.outcome !== 'asked' || write.stepUpChallengeId === undefined) {
    throw new Error(`not asked: ${JSON.stringify(write)}`);
  }
  return write.stepUpChallengeId;
};

export const draftedOf = (write: MandateWrite) => {
  if (write.outcome !== 'drafted') throw new Error(`not drafted: ${JSON.stringify(write)}`);
  return write;
};

/**
 * The world's makers and reads for one test file: `app` and `clock` are read
 * at each call, as the file sets them in its hooks; `name` keeps its people's
 * subjects apart from another file's. The load test (tooling/load) seeds a
 * running stack with it: its own IDs, and `keyring`, the keys the stack's API
 * reads, so the API believes what it signs.
 */
export function mandateWorld({
  app,
  clock,
  ids,
  name,
  keyring = keys,
}: {
  readonly app: () => Database<MandateWorldTables>;
  readonly clock: () => FixedClock;
  readonly ids: IdGenerator;
  readonly name: string;
  readonly keyring?: KeyProvider;
}) {
  const quiet = () => ({ keys: keyring, ids, logger: testLogger() });
  let people = 0;
  let keysUsed = 0;

  /** The person's membership in the organisation, with this role, added by the operator. */
  async function joined(org: string, userId: string, role: Role): Promise<string> {
    const membershipId = ids.next();
    await withSignedStates(app(), org, quiet(), (tx, states) =>
      addMembership(tx, states, {
        orgId: org,
        id: membershipId,
        userId,
        role,
        joinedAt: clock().now(),
        actor: OPERATOR,
      }),
    );
    return membershipId;
  }

  /**
   * A person with a session (signed in with a passkey) and a membership in the
   * organisation, and the session's cookie: the tamper pass (tooling/e2e)
   * sends it to a running stack, as a browser would.
   */
  async function signedInMember(org: string, role: Role): Promise<Member & { readonly cookie: string }> {
    people += 1;
    const userId = await userForSubject(
      app(),
      { issuer: 'https://auth.example.test', subject: `${name}-${String(people)}` },
      { ids, clock: clock(), keys: keyring, logger: testLogger() },
    );
    const sessions = createSessions({
      ids,
      clock: clock(),
      timeouts: { idleSeconds: 1800, absoluteSeconds: 43_200 },
      // The stack's own keys in the tamper pass, so the API believes the session's MAC.
      keys: keyring,
      logger: testLogger(),
    });
    const { sessionId, cookie } = await sessions.open(app(), userId, {
      idpSessionId: 'V1_1',
      authTime: clock().now(),
      amr: [...PASSKEY],
    });
    return { orgId: org, userId, sessionId, membershipId: await joined(org, userId, role), cookie };
  }

  /** A person with a session (signed in with a passkey) and a membership in the organisation. */
  async function member(org: string, role: Role): Promise<Member> {
    const { orgId, userId, sessionId, membershipId } = await signedInMember(org, role);
    return { orgId, userId, sessionId, membershipId };
  }

  /**
   * An organisation with an admin, an active agent, a source linked through
   * the fake partner, and two suppliers (or `suppliers`); its monthly cap
   * chosen, AED 20,000, as its admin's policy change records it (E2), unless
   * `capChosen` is false: no organisation policy at all. `orgName` lets the
   * load test's organisations on staging be told apart from anyone else's.
   */
  async function world({
    capChosen = true,
    suppliers: supplierCount = 2,
    scopes = ['requests:write'],
    supplierName = 'Gulf Office Supplies LLC',
    orgName = 'Acme Trading LLC',
    madeBeforeMonthTotals = false,
    madeBeforePayeeWindows = false,
    madeBeforeOrderSlots = false,
  }: {
    readonly capChosen?: boolean;
    readonly suppliers?: number;
    readonly scopes?: readonly Scope[];
    readonly supplierName?: string;
    readonly orgName?: string;
    /** Made as an organisation was before GM-1a: its `organization.created` says nothing of month totals, so it waits for its cutover. */
    readonly madeBeforeMonthTotals?: boolean;
    /** Made as one was between GM-1a and GM-1b: born counting month totals, its payee windows waiting for their cutover. */
    readonly madeBeforePayeeWindows?: boolean;
    /** Made as one was between GM-1b and TR-2: born counting totals and windows, its order slots waiting for their cutover. */
    readonly madeBeforeOrderSlots?: boolean;
  } = {}): Promise<World> {
    const now = clock().now();
    const org = ids.next();
    await withSignedStates(app(), org, quiet(), async (tx, states) => {
      if (!madeBeforeMonthTotals && !madeBeforePayeeWindows && !madeBeforeOrderSlots)
        return createOrganization(tx, states, { id: org, name: orgName, actor: OPERATOR });
      await registerOrganization(tx, org);
      await tx
        .insertInto(ORGANIZATIONS.table)
        .values({ org_id: org, id: org, name: orgName, status: 'ACTIVE' })
        .execute();
      const recorded = await states.record(
        tx,
        ORGANIZATIONS,
        { orgId: org, id: org },
        'new',
        { status: 'ACTIVE' },
        {
          actor: OPERATOR,
          action: 'organization.created',
          details: bornCounting({ madeBeforeMonthTotals, madeBeforePayeeWindows }),
        },
      );
      await states.startIntegrityHold(tx, org, OPERATOR);
      return recorded;
    });
    const admin = await member(org, 'admin');
    if (capChosen) {
      await withSignedStates(app(), org, quiet(), (tx, states) =>
        setPolicy(tx, states, {
          orgId: org,
          existing: null,
          scope: 'organization',
          mandateId: null,
          versionId: ids.next(),
          rules: {
            currency: 'AED',
            perOrderCap: null,
            monthlyCap: AED(BigInt(SUGGESTED_MONTHLY_CAP_MINOR)),
            approvalThreshold: null,
            supplierIds: null,
          },
          madeBy: admin.membershipId,
          madeAt: now,
          actor: { type: 'user', id: admin.userId },
          details: capChoiceDetails('amount'),
        }),
      );
    }
    const agent = ids.next();
    await withSignedStates(app(), org, quiet(), (tx, states) =>
      addAgent(tx, states, {
        orgId: org,
        id: agent,
        name: 'Purchasing agent',
        owner: admin.membershipId,
        scopes,
        createdAt: now,
        actor: OPERATOR,
      }),
    );
    // Each world's partner is a fake of its own, so its IDs may repeat another world's.
    const rail = createFakeRail({ clock: clock(), ids: new SequentialIds(0xfa0_0000_0000) });
    const linkId = ids.next();
    const session = await rail.startSourceLink({ organizationId: org, linkId });
    await rail.bank.approve(org, session.sessionRef, ACCOUNT);
    const answer = await rail.confirmSourceLink({ organizationId: org, linkId });
    if (answer.kind !== 'linked') throw new Error(`not linked: ${answer.kind}`);
    await withTenant(app(), org, (tx) =>
      addLink(tx, {
        orgId: org,
        id: linkId,
        startedBy: ids.next(),
        partner: 'fake',
        sessionRef: session.sessionRef,
        expiresAt: session.expiresAt,
        createdAt: now,
      }),
    );
    const source = ids.next();
    await withSignedStates(app(), org, quiet(), async (tx, states) => {
      await addSource(tx, states, {
        orgId: org,
        id: source,
        linkId,
        partner: 'fake',
        state: answer.source,
        createdAt: now,
        actor: OPERATOR,
      });
      await settleLink(tx, { orgId: org, id: linkId }, { outcome: 'linked', sourceId: source }, now);
    });
    const suppliers = Array.from({ length: supplierCount }, () => ids.next());
    for (const id of suppliers) {
      await withSignedStates(app(), org, quiet(), (tx, states) =>
        addSupplier(tx, states, keyring, {
          orgId: org,
          id,
          versionId: ids.next(),
          supplier: {
            displayName: supplierName,
            contacts: { phone: '+971501234567', email: null, tradeLicence: null },
            source: { kind: 'registry', ref: 'DED-123456' },
          },
          enteredBy: ids.next(),
          remittanceEmail: 'on',
          createdAt: now,
          actor: OPERATOR,
        }),
      );
    }
    const maxPayment = answer.source.controls.maxPaymentMinor;
    // The world's bank sets every limit (USUAL_CONTROLS, or a test's own); blank ones are tested where they're made.
    if (maxPayment === null) throw new Error('the mandate world needs a bank limit per payment');
    return { org, admin, agent, source, maxPayment, state: answer.source, suppliers, rail };
  }

  /** Terms within the source's consent: the per-order limit what it allows per payment. */
  const termsOf = (w: World, overrides: Partial<MandateDraft['terms']> = {}): MandateDraft['terms'] => ({
    purpose: 'Office supplies',
    perOrderLimit: AED(w.maxPayment),
    monthlyLimit: AED(w.maxPayment * 2n),
    approvalThreshold: AED(w.maxPayment / 2n),
    supplierIds: [...w.suppliers].sort(),
    fundingSourceId: w.source,
    splitCheck: true,
    consentLimits: 'strict',
    endsAt: null,
    ...overrides,
  });

  /** A write's idempotency key: a fresh one unless named. */
  const keyed = (who: SessionMember | Member, operation: string, key?: string): IdempotentRequest => {
    keysUsed += 1;
    return {
      orgId: who.orgId,
      client: { kind: 'user', id: who.userId },
      operation,
      key: key ?? `key-${String(keysUsed)}`,
      payload: '{}',
    };
  };

  /** The source brought up to the partner's answer changed by `change`, as a refresh would. */
  async function partnerSays(w: World, change: Partial<FundingSourceState>): Promise<void> {
    const key = { orgId: w.org, id: w.source };
    await withSignedStates(app(), w.org, quiet(), async (tx, states) => {
      const read = await sourceOf(tx, states, key, 'change');
      if (read.outcome !== 'found') throw new Error('the source was not found');
      await updateFromPartner(tx, states, key, read, {
        state: { ...w.state, statusChangedAt: clock().now(), ...change },
        actor: OPERATOR,
        logger: testLogger(),
      });
    });
  }

  /** The object's events (a mandate's unless named), oldest first, with their details read. */
  const eventsAbout = async (org: string, objectId: string, subject = 'mandate') =>
    (
      await withTenant(app(), org, (tx) =>
        tx
          .selectFrom('audit.events')
          .select(['action', 'actor_type', 'details'])
          .where('subject_type', '=', subject)
          .where('subject_id', '=', objectId)
          .orderBy('seq')
          .execute(),
      )
    ).map(({ action, actor_type, details }) => ({
      action,
      actorType: actor_type,
      details: JSON.parse(details) as Record<string, unknown>,
    }));

  /** The organisation's notices, as the outbox holds them. */
  const noticesOf = (org: string) =>
    withTenant(app(), org, (tx) =>
      tx.selectFrom('notifications.outbox').select(['kind', 'about_id', 'recipient_user_id']).orderBy('id').execute(),
    );

  /** A mandate drafted by the registry for the world's agent: its ID and its draft's. */
  async function drafted(
    registry: MandateRegistry,
    w: World,
    overrides: Partial<MandateDraft['terms']> = {},
    overLimit: MandateDraft['overLimit'] = 'refuse',
  ) {
    const write = draftedOf(
      await registry.draft(
        w.admin,
        keyed(w.admin, DRAFT_OPERATION),
        { agentId: w.agent, timeZone: 'Asia/Dubai', splitWindowHours: 24, terms: termsOf(w, overrides), overLimit },
        '0199a0f0-0000-7000-8000-00000000c0aa',
      ),
    );
    return { id: write.mandate.id, versionId: write.pending?.version.id ?? '' };
  }

  /** The draft waiting made the version in force (B3's acceptDraft, past the use case): ACTIVE, for a first. */
  async function acceptedPastTheUseCase(w: World, mandateId: string): Promise<void> {
    const key = { orgId: w.org, id: mandateId };
    await withSignedStates(app(), w.org, quiet(), async (tx, states) => {
      const read = await mandateOf(tx, states, key, 'change');
      if (read.outcome !== 'found') throw new Error('the mandate was not found');
      const versionId = read.mandate.pendingVersionId;
      if (versionId === null) throw new Error('no draft waiting');
      await acceptDraft(tx, states, read, {
        orgId: w.org,
        versionId,
        acceptedBy: w.admin.membershipId,
        acceptedAt: clock().now(),
        actor: OPERATOR,
        details: {},
      });
    });
  }

  /** A mandate drafted for the world's agent and accepted: ACTIVE. Its ID. */
  async function inForce(
    registry: MandateRegistry,
    w: World,
    overrides: Partial<MandateDraft['terms']> = {},
    overLimit: MandateDraft['overLimit'] = 'refuse',
  ) {
    const { id } = await drafted(registry, w, overrides, overLimit);
    await acceptedPastTheUseCase(w, id);
    return id;
  }

  /** The supplier verified by the world's admin, as E3 does. */
  const verified = (w: World, id: string) =>
    withSignedStates(app(), w.org, quiet(), async (tx, states) => {
      const found = await supplierOf(tx, states, { orgId: w.org, id }, 'change');
      if (found.outcome !== 'found') throw new Error(`not found: ${found.outcome}`);
      await verifySupplier(tx, states, { orgId: w.org, id }, found, {
        verifiedBy: w.admin.membershipId,
        actor: OPERATOR,
      });
    });

  /** The world as another agent of its organisation, owned by its admin, with no mandate yet. */
  async function anotherAgent(w: World): Promise<World> {
    const agent = ids.next();
    await withSignedStates(app(), w.org, quiet(), (tx, states) =>
      addAgent(tx, states, {
        orgId: w.org,
        id: agent,
        name: 'Second purchasing agent',
        owner: w.admin.membershipId,
        scopes: ['requests:write'],
        createdAt: clock().now(),
        actor: OPERATOR,
      }),
    );
    return { ...w, agent };
  }

  /** A second agent of the world's organisation with a mandate in force on `terms` and a key: acting as it. */
  async function secondAgent(registry: MandateRegistry, w: World, terms: Partial<MandateDraft['terms']> = {}) {
    const theirs = await anotherAgent(w);
    await inForce(registry, theirs, terms);
    return agentKey(theirs);
  }

  /** The mandate moved by `event`, past the use cases. */
  const movedPastTheUseCase = (w: World, id: string, event: 'suspend' | 'resume' | 'revoke' | 'expire') =>
    withSignedStates(app(), w.org, quiet(), (tx, states) =>
      states.changeStatus(tx, MANDATES, { orgId: w.org, id }, event, {
        actor: OPERATOR,
        action: `mandate.${event}`,
        details: {},
      }),
    );

  /**
   * A key of the agent (the world's unless named), live for 90 days: as the
   * agent's key check finds it, with its text as the agent sends it.
   */
  async function agentKey(
    w: Pick<World, 'org' | 'agent'>,
    agentId = w.agent,
    scopes: readonly Scope[] = ['requests:write'],
  ): Promise<{ orgId: string; agentId: string; keyId: string; text: string }> {
    const keyId = ids.next();
    const secret = randomBytes(32);
    const { mac, keyVersion } = keyring.mac('agent-key-pepper', keySecretMessage(keyId, secret));
    await withSignedStates(app(), w.org, quiet(), (tx, states) =>
      addAgentKey(tx, states, {
        orgId: w.org,
        id: keyId,
        agentId,
        scopes,
        secretMac: mac,
        secretKeyVersion: keyVersion,
        expiresAt: new Date(clock().now().getTime() + 90 * DAY_MS),
        createdAt: clock().now(),
        actor: OPERATOR,
      }),
    );
    return { orgId: w.org, agentId, keyId, text: agentKeyText(keyId, secret) };
  }

  /** The member signs in again for the step-up, by `amr`: a passkey unless named. */
  const stepUp = (who: Member, challengeId: string, amr: readonly string[] = PASSKEY) =>
    createStepUpChallenges({ ids, clock: clock(), keys: keyring, logger: testLogger() }).recordEvidence(
      app(),
      challengeId,
      who.sessionId,
      {
        authTime: clock().now(),
        amr,
        idpSessionId: 'V1_2',
        idTokenHash: createHash('sha256').update('an ID token').digest(),
      },
    );

  /** The member removed from their organisation by the operator, as membership-changes.ts records a removal. */
  const removed = (who: Member) =>
    withSignedStates(app(), who.orgId, quiet(), async (tx, states) => {
      const key = { orgId: who.orgId, id: who.membershipId };
      const read = await memberOf(tx, states, key, 'change');
      if (read.outcome !== 'found') throw new Error(`not found: ${read.outcome}`);
      const grants = grantsBelieved(await grantsToChange(tx, states, key));
      await deactivateMembership(tx, states, {
        key,
        member: read.member,
        grants,
        actor: OPERATOR,
        evidence: {},
      });
    });

  return {
    quiet,
    joined,
    member,
    removed,
    signedInMember,
    world,
    termsOf,
    keyed,
    partnerSays,
    eventsAbout,
    noticesOf,
    drafted,
    acceptedPastTheUseCase,
    inForce,
    movedPastTheUseCase,
    agentKey,
    verified,
    anotherAgent,
    secondAgent,
    stepUp,
  };
}
