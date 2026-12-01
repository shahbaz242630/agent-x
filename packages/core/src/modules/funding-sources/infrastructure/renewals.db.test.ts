// Phase 5 slice 5B3b: renewals (0126) on the real migrated schema, as the app
// role: a renewal added open and settled once; at most one open a source, the
// database's own key backing the use case's check; read back by its source;
// the renewal that made a consent found by it; another organisation's seen
// by no one; and what the app may not do. What a row planted or changed past
// the app can do (nothing to a source) is shown with the owner's rights.
import { createDatabase, type Database, withTenant } from '@agentx/platform/db';
import { createKeyProvider, PURPOSES } from '@agentx/platform/keys';
import { createTestDatabase, FixedClock, SequentialIds, type TestDatabase, testLogger } from '@agentx/testing';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';

import { type AuditTables, withSignedStates } from '../../audit/index.ts';
import type { DirectoryTables } from '../../directory/index.ts';
import { createOrganization, type OrganizationsTables } from '../../organizations/index.ts';
import { createFakeRail } from '../../providers/index.ts';
import { addLink, settleLink } from './links.ts';
import {
  addRenewal,
  isRenewalTaken,
  MOST_RENEWALS_SHOWN,
  type NewRenewal,
  openRenewalOf,
  RenewalNotOpen,
  renewalOf,
  renewalsOf,
  settleRenewal,
} from './renewals.ts';
import { addSource, sourceOf } from './sources.ts';
import type { FundingSourcesTables } from './tables.ts';

type Tables = FundingSourcesTables & OrganizationsTables & DirectoryTables & AuditTables;

const server = inject('postgres');
let database: TestDatabase;
let app: Database<Tables>;

const keys = createKeyProvider(
  Object.fromEntries(
    PURPOSES.map((purpose, index) => [purpose, { current: 1, versions: new Map([[1, Buffer.alloc(32, index + 1)]]) }]),
  ),
);
const ids = new SequentialIds(0x5b3b_0000_0000);
const clock = new FixedClock(new Date('2026-12-01T08:00:00Z'));
const OPERATOR = { type: 'system' as const, id: 'test-operator' };
const MINUTE = 60_000;
const quiet = () => ({ keys, ids, logger: testLogger() });
const rail = createFakeRail({ clock, ids: new SequentialIds(0xfb3b_0000) });

/** An organisation with a source linked through the fake partner: their IDs and its consent. */
async function sourceOfAnOrganisation() {
  const orgId = ids.next();
  await withSignedStates(app, orgId, quiet(), (tx, states) =>
    createOrganization(tx, states, { id: orgId, name: 'Acme Trading LLC', actor: OPERATOR }),
  );
  const linkId = ids.next();
  const session = await rail.startSourceLink({ organizationId: orgId, linkId });
  await rail.bank.approve(orgId, session.sessionRef, 'sme-rak-trading-emirati-acct-01');
  const outcome = await rail.confirmSourceLink({ organizationId: orgId, linkId });
  if (outcome.kind !== 'linked') throw new Error(`not linked: ${outcome.kind}`);
  const sourceId = ids.next();
  await withSignedStates(app, orgId, quiet(), async (tx, states) => {
    await addLink(tx, {
      orgId,
      id: linkId,
      startedBy: ids.next(),
      partner: 'fake',
      sessionRef: session.sessionRef,
      expiresAt: session.expiresAt,
      createdAt: clock.now(),
    });
    await addSource(tx, states, {
      orgId,
      id: sourceId,
      linkId,
      partner: 'fake',
      state: outcome.source,
      createdAt: clock.now(),
      actor: OPERATOR,
    });
    await settleLink(tx, { orgId, id: linkId }, { outcome: 'linked', sourceId }, clock.now());
  });
  return { orgId, sourceId, consentId: outcome.source.accountConsentId };
}

/** A renewal of the source, naming two suppliers, unless a test says otherwise. */
const renewalOfSource = (
  { orgId, sourceId, consentId }: Awaited<ReturnType<typeof sourceOfAnOrganisation>>,
  overrides: Partial<NewRenewal> = {},
): NewRenewal => ({
  orgId,
  id: ids.next(),
  sourceId,
  replacesConsentId: consentId,
  startedBy: ids.next(),
  partner: 'fake',
  sessionRef: `fake-renewal-${ids.next()}`,
  authoriseUrl: 'https://bank.fake-partner.invalid/authorise/fake-renewal',
  payees: [
    { supplierId: ids.next(), beneficiaryRef: 'fake-beneficiary-1' },
    { supplierId: ids.next(), beneficiaryRef: 'fake-beneficiary-2' },
  ],
  expiresAt: new Date(clock.now().getTime() + 15 * MINUTE),
  createdAt: clock.now(),
  ...overrides,
});

const added = (renewal: NewRenewal) => withTenant(app, renewal.orgId, (tx) => addRenewal(tx, renewal));

/** What adding it threw, or undefined. */
const thrownAdding = async (renewal: NewRenewal): Promise<unknown> => {
  try {
    await added(renewal);
    return undefined;
  } catch (error) {
    return error;
  }
};

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  app = createDatabase<Tables>({ ...database.connection('app'), maxConnections: 4 }, testLogger());
});

afterAll(async () => {
  await app.destroy();
  await database.drop();
});

describe(`a renewal of a bank consent (5B3b, 0126, Postgres ${server.version})`, () => {
  it('is added open, read back by its source alone, and settled once', async () => {
    const source = await sourceOfAnOrganisation();
    const renewal = renewalOfSource(source);
    await added(renewal);
    const key = { orgId: source.orgId, sourceId: source.sourceId, id: renewal.id };

    const open = await withTenant(app, source.orgId, (tx) => renewalOf(tx, key, 'share'));
    expect(open).toEqual({
      id: renewal.id,
      sourceId: source.sourceId,
      replacesConsentId: source.consentId,
      startedBy: renewal.startedBy,
      partner: 'fake',
      sessionRef: renewal.sessionRef,
      authoriseUrl: renewal.authoriseUrl,
      payees: renewal.payees,
      expiresAt: renewal.expiresAt,
      createdAt: renewal.createdAt,
      outcome: 'open',
      consentId: null,
      settledAt: null,
    });
    expect(await withTenant(app, source.orgId, (tx) => openRenewalOf(tx, source))).toEqual(open);
    // Another source's ID, or another organisation's, finds none.
    expect(
      await withTenant(app, source.orgId, (tx) => renewalOf(tx, { ...key, sourceId: ids.next() }, 'share')),
    ).toBeUndefined();

    await withTenant(app, source.orgId, async (tx) => {
      expect(await renewalOf(tx, key, 'change')).toMatchObject({ outcome: 'open' });
      await settleRenewal(
        tx,
        { orgId: source.orgId, id: renewal.id },
        { outcome: 'linked', consentId: 'fake-c-2' },
        clock.now(),
      );
    });
    await expect(
      withTenant(app, source.orgId, (tx) =>
        settleRenewal(tx, { orgId: source.orgId, id: renewal.id }, { outcome: 'rejected' }, clock.now()),
      ),
    ).rejects.toThrow(RenewalNotOpen);

    const settled = await withTenant(app, source.orgId, (tx) => renewalOf(tx, key, 'share'));
    expect(settled).toMatchObject({ outcome: 'linked', consentId: 'fake-c-2', settledAt: clock.now() });
    expect(await withTenant(app, source.orgId, (tx) => openRenewalOf(tx, source))).toBeUndefined();
  });

  it('is one open a source: a second refused by the database’s own key, another source’s free', async () => {
    const source = await sourceOfAnOrganisation();
    const first = renewalOfSource(source);
    await added(first);

    const second = await thrownAdding(renewalOfSource(source));
    expect(second).toMatchObject({ constraint: 'one_open_renewal_a_source' });
    expect(isRenewalTaken(second)).toBe(false);
    // The same ID again: taken.
    const again = await thrownAdding({ ...renewalOfSource(source), id: first.id });
    expect(isRenewalTaken(again)).toBe(true);
    expect([undefined, null, 'not an error', new Error('other')].some(isRenewalTaken)).toBe(false);

    // Settled, the source may open another.
    await withTenant(app, source.orgId, (tx) =>
      settleRenewal(tx, { orgId: source.orgId, id: first.id }, { outcome: 'expired' }, clock.now()),
    );
    await added(renewalOfSource(source));
    await expect(added(renewalOfSource(await sourceOfAnOrganisation()))).resolves.toBeUndefined();
  });

  it('lists a source’s latest renewals, newest first, at most MOST_RENEWALS_SHOWN', async () => {
    const source = await sourceOfAnOrganisation();
    const made: string[] = [];
    for (let at = 0; at <= MOST_RENEWALS_SHOWN; at += 1) {
      const renewal = renewalOfSource(source, { createdAt: new Date(clock.now().getTime() + at * MINUTE) });
      renewal.expiresAt.setTime(renewal.createdAt.getTime() + 15 * MINUTE);
      await added(renewal);
      await withTenant(app, source.orgId, (tx) =>
        settleRenewal(tx, { orgId: source.orgId, id: renewal.id }, { outcome: 'rejected' }, clock.now()),
      );
      made.push(renewal.id);
    }

    const listed = await withTenant(app, source.orgId, (tx) => renewalsOf(tx, source));

    expect(listed.map((renewal) => renewal.id)).toEqual(made.toReversed().slice(0, MOST_RENEWALS_SHOWN));
  });

  it('refuses a partner’s name that isn’t one, and a list naming no supplier, before any SQL runs', async () => {
    const source = await sourceOfAnOrganisation();

    await expect(added(renewalOfSource(source, { partner: 'Not A Name' }))).rejects.toThrow(RangeError);
    await expect(added(renewalOfSource(source, { payees: [] }))).rejects.toThrow(RangeError);
  });

  it('is another organisation’s to no one, and the app may only add it and settle it', async () => {
    const source = await sourceOfAnOrganisation();
    const other = await sourceOfAnOrganisation();
    const renewal = renewalOfSource(source);
    await added(renewal);

    expect(
      await withTenant(app, other.orgId, (tx) =>
        renewalOf(tx, { orgId: source.orgId, sourceId: source.sourceId, id: renewal.id }, 'share'),
      ),
    ).toBeUndefined();
    // Planted in another organisation's name: refused by the wall.
    await expect(withTenant(app, other.orgId, (tx) => addRenewal(tx, renewalOfSource(source)))).rejects.toThrow(
      /row-level security/,
    );
    await expect(
      withTenant(app, source.orgId, (tx) =>
        tx
          .updateTable('funding_sources.renewals')
          .set({ beneficiary_refs: ['fake-beneficiary-9'] })
          .execute(),
      ),
    ).rejects.toThrow(/permission denied/);
    await expect(
      withTenant(app, source.orgId, (tx) => tx.deleteFrom('funding_sources.renewals').execute()),
    ).rejects.toThrow(/permission denied/);
  });

  it('holds its two lists to one length, and its end to its consent, in the database itself', async () => {
    const source = await sourceOfAnOrganisation();
    const row = (supplierIds: string[], refs: string[]) =>
      withTenant(app, source.orgId, (tx) =>
        tx
          .insertInto('funding_sources.renewals')
          .values({
            org_id: source.orgId,
            id: ids.next(),
            source_id: source.sourceId,
            replaces_consent_id: source.consentId,
            started_by: ids.next(),
            partner: 'fake',
            session_ref: 'fake-renewal-x',
            authorise_url: 'https://bank.fake-partner.invalid/authorise/fake-renewal-x',
            supplier_ids: supplierIds,
            beneficiary_refs: refs,
            expires_at: new Date(clock.now().getTime() + MINUTE),
            created_at: clock.now(),
          })
          .execute(),
      );
    await expect(row([ids.next()], [])).rejects.toThrow(/one_payee_a_supplier/);
    await expect(row([], [])).rejects.toThrow(/one_payee_a_supplier/);
    const renewal = renewalOfSource(source);
    await added(renewal);
    await expect(
      withTenant(app, source.orgId, (tx) =>
        tx
          .updateTable('funding_sources.renewals')
          .set({ outcome: 'linked', settled_at: clock.now() })
          .where('id', '=', renewal.id)
          .execute(),
      ),
    ).rejects.toThrow(/renewal_settled_once_with_its_end/);
  });

  it('is settled once in the database itself: an end is never rewritten, nor a renewal reopened', async () => {
    const source = await sourceOfAnOrganisation();
    const renewal = renewalOfSource(source);
    await added(renewal);
    await withTenant(app, source.orgId, (tx) =>
      settleRenewal(tx, { orgId: source.orgId, id: renewal.id }, { outcome: 'rejected' }, clock.now()),
    );
    const rewrite = (change: { outcome: string | null; consent_id: string | null; settled_at: Date | null }) =>
      withTenant(app, source.orgId, (tx) =>
        tx.updateTable('funding_sources.renewals').set(change).where('id', '=', renewal.id).execute(),
      );

    await expect(
      rewrite({ outcome: 'linked', consent_id: 'fake-consent-rewritten', settled_at: clock.now() }),
    ).rejects.toThrow(/settled once/);
    await expect(rewrite({ outcome: null, consent_id: null, settled_at: null })).rejects.toThrow(/settled once/);
    // Past the app too: the guard holds for the owner's own UPDATE.
    await expect(
      database
        .as('admin')
        .query('update funding_sources.renewals set outcome = null, settled_at = null where org_id = $1 and id = $2', [
          source.orgId,
          renewal.id,
        ]),
    ).rejects.toThrow(/settled once/);
    expect(
      await withTenant(app, source.orgId, (tx) =>
        renewalOf(tx, { orgId: source.orgId, sourceId: source.sourceId, id: renewal.id }, 'share'),
      ),
    ).toMatchObject({ outcome: 'rejected' });
  });

  it('planted settled past the app moves no source: only the partner’s answer does', async () => {
    const source = await sourceOfAnOrganisation();
    const renewal = renewalOfSource(source);
    await added(renewal);

    await database
      .as('admin')
      .query(
        "update funding_sources.renewals set outcome = 'linked', consent_id = 'fake-consent-planted', settled_at = now() where org_id = $1 and id = $2",
        [source.orgId, renewal.id],
      );

    const read = await withSignedStates(app, source.orgId, quiet(), (tx, states) =>
      sourceOf(tx, states, { orgId: source.orgId, id: source.sourceId }, 'share'),
    );
    expect(read).toMatchObject({ outcome: 'found', source: { accountConsentId: source.consentId } });
  });
});
