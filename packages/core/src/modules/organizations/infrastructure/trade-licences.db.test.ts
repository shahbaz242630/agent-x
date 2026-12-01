// The organisation's trade licence numbers (0125, Phase 5 slice 5B3c; plan
// F6, P5-6) on the real migrated schema, as the app role: versions added,
// the newest standing; another organisation's never seen; a number 0125
// doesn't take refused by the table itself; and a version never changed or
// deleted by the app. FX-TAMPER as the owner (0125 is unsealed): a version
// planted stands as the newest and one deleted leaves an older one or none,
// read as such, which only sends the bank a number it checks itself.
import {
  createTestDatabase,
  type OwnerTamper,
  SequentialIds,
  tamperAsOwner,
  type TestDatabase,
  testLogger,
} from '@agentx/testing';
import { createDatabase, type Database, withTenant } from '@agentx/platform/db';
import { createKeyProvider, PURPOSES } from '@agentx/platform/keys';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';

import { type AuditTables, withSignedStates } from '../../audit/index.ts';
import type { DirectoryTables } from '../../directory/index.ts';
import { isTradeLicence } from '../domain/trade-licence.ts';
import { createOrganization } from './organizations.ts';
import type { OrganizationsTables } from './tables.ts';
import { addTradeLicence, tradeLicenceOf, type TradeLicenceVersion } from './trade-licences.ts';

type Tables = OrganizationsTables & DirectoryTables & AuditTables;

const server = inject('postgres');
let database: TestDatabase;
let app: Database<Tables>;

const keys = createKeyProvider(
  Object.fromEntries(
    PURPOSES.map((purpose, index) => [purpose, { current: 1, versions: new Map([[1, Buffer.alloc(32, index + 1)]]) }]),
  ),
);
const ids = new SequentialIds(0x5b3c_1000_0000);
const OPERATOR = { type: 'system' as const, id: 'test-operator' };
const ADMIN = '0199a0f0-0000-7000-8000-000000005b3a';
const AT = new Date('2026-12-01T08:00:00.000Z');
const TARGET = { table: 'organizations.trade_licences', subject: 'trade_licence' } as const;

let org: string;
let owner: OwnerTamper | undefined;

async function organization(): Promise<string> {
  const id = ids.next();
  await withSignedStates(app, id, { keys, ids, logger: testLogger() }, (tx, states) =>
    createOrganization(tx, states, { id, name: 'Acme Trading LLC', actor: OPERATOR }),
  );
  return id;
}

/** A version of `licence`, set `minutes` after AT. */
const version = (licence: string, minutes = 0): TradeLicenceVersion => ({
  id: ids.next(),
  licence,
  setBy: ADMIN,
  setAt: new Date(AT.getTime() + minutes * 60_000),
});

const add = (orgId: string, set: TradeLicenceVersion) =>
  withTenant(app, orgId, (tx) => addTradeLicence(tx, orgId, set));
const standing = (orgId: string) => withTenant(app, orgId, (tx) => tradeLicenceOf(tx, orgId));

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  app = createDatabase<Tables>({ ...database.connection('app'), maxConnections: 2 }, testLogger());
});

afterAll(async () => {
  await app.destroy();
  await database.drop();
});

beforeEach(async () => {
  org = await organization();
});

afterEach(async () => {
  await owner?.end();
  owner = undefined;
});

describe('an organisation’s trade licence number, versions kept (0125, 5B3c)', () => {
  it('has none until one is set, then the newest stands, every version kept', async () => {
    expect(await standing(org)).toBeNull();
    const first = version('CN-1234567');
    const second = version('CN-7654321', 5);

    await add(org, first);
    expect(await standing(org)).toEqual(first);
    await add(org, second);

    expect(await standing(org)).toEqual(second);
    const rows = await database
      .as('admin')
      .query<{ licence: string }>(
        'select licence from organizations.trade_licences where org_id = $1 order by set_at',
        [org],
      );
    expect(rows.map(({ licence }) => licence)).toEqual(['CN-1234567', 'CN-7654321']);
  });

  it('takes two set in the same instant by their IDs, which order as they were made', async () => {
    const first = version('DMCC-30412');
    const second = { ...version('DMCC-30413'), setAt: first.setAt };
    await add(org, first);
    await add(org, second);

    expect(await standing(org)).toEqual(second);
  });

  it('SEC-TEN-01 never shows another organisation’s number, nor lets one be added for it', async () => {
    const other = await organization();
    await add(other, version('CN-1111111'));

    expect(await standing(org)).toBeNull();
    await expect(withTenant(app, org, (tx) => addTradeLicence(tx, other, version('CN-2222222')))).rejects.toMatchObject(
      { code: '42501' },
    );
  });

  it.each(['', ' CN-1', 'CN 1', '-123', 'CN_1', '1'.repeat(41), 'رخصة-1'])(
    'refuses %j by 0125’s own check, as the schema does',
    async (licence) => {
      expect(isTradeLicence(licence)).toBe(false);
      await expect(add(org, version(licence))).rejects.toMatchObject({ code: '23514' });
    },
  );

  it.each(['1234567', 'CN-1234567', 'DMCC-30412/2024', `A${'1'.repeat(39)}`])('takes %j', async (licence) => {
    expect(isTradeLicence(licence)).toBe(true);
    await add(org, version(licence));
    expect((await standing(org))?.licence).toBe(licence);
  });

  it('is never changed or deleted by the app: a change is a new version', async () => {
    const set = version('CN-1234567');
    await add(org, set);
    await expect(
      withTenant(app, org, (tx) =>
        tx
          .updateTable('organizations.trade_licences')
          .set({ licence: 'CN-0000000' })
          .where('id', '=', set.id)
          .execute(),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withTenant(app, org, (tx) => tx.deleteFrom('organizations.trade_licences').where('id', '=', set.id).execute()),
    ).rejects.toMatchObject({ code: '42501' });
    expect(await standing(org)).toEqual(set);
  });
});

describe('FX-TAMPER as the owner on the trade licence (0125, unsealed): read as such, which the bank checks', () => {
  it('a version planted stands as the newest; one deleted leaves an older one, then none', async () => {
    const first = version('CN-1234567');
    const second = version('CN-7654321', 5);
    await add(org, first);
    await add(org, second);
    owner = await tamperAsOwner(database, TARGET, org);

    // Planted past the app: read as the newest, so the bank is sent a number it checks against the business it knows.
    await owner.query(
      "insert into organizations.trade_licences (org_id, id, licence, set_by, set_at) values ($1, $2, 'CN-9999999', $3, $4)",
      [org, ids.next(), ADMIN, new Date(AT.getTime() + 10 * 60_000)],
    );
    expect((await standing(org))?.licence).toBe('CN-9999999');

    // Deleted past the app: the one before stands, then none (a bank on v2.2 refuses a payment with none).
    await owner.query("delete from organizations.trade_licences where licence = 'CN-9999999'");
    await owner.query('delete from organizations.trade_licences where id = $1', [second.id]);
    expect(await standing(org)).toEqual(first);
    await owner.query('delete from organizations.trade_licences where id = $1', [first.id]);
    expect(await standing(org)).toBeNull();
  });
});
