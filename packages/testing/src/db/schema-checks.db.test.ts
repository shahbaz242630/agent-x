// Proofs for the CI-06 checks (schema-checks.ts): each rule fails on a broken
// fixture, and the shapes ADR-005 asks for pass. Each fixture gets its own
// copy of the migrated database.
//
// Roles and their memberships belong to the whole server, which every test
// file shares while it runs. So a fixture that needs a role makes one of its
// own and lets it connect to its own database only, and no test anywhere
// changes the memberships or attributes of the shared agentx_* roles: the
// checks, which read those, would see it from every other database.
import { afterEach, describe, expect, inject, it } from 'vitest';

import { SCHEMA_POLICY } from '../../../../tooling/schema-policy.ts';
import { type SchemaPolicy, schemaProblems } from './schema-checks.ts';
import { createTenantProbe } from './tenant-probe.ts';
import { createTestDatabase, type TestDatabase, type TestRole } from './test-database.ts';

const server = inject('postgres');
const major = Number(server.version.split('.')[0]);

/**
 * The migrated database's own decisions (tooling/schema-policy.ts), so a
 * fixture starts with no problems. The fixtures' own append-only tables go in
 * schema `journal`, apart from the real audit tables.
 */
const LEDGER = { reason: 'The migration ledger', columns: ['name', 'checksum', 'applied_at'], appMay: [] };
const REAL_EXCEPTIONS = SCHEMA_POLICY.appendOnlyExceptions;
/** The real idempotency keys' fill-in entry, retention and all. */
const REAL_KEYS = SCHEMA_POLICY.fillInTables['idempotency.keys'] ?? { reason: '', columns: [] };
const POLICY: SchemaPolicy = {
  globalTables: { ...SCHEMA_POLICY.globalTables, 'migrations.applied': LEDGER },
  appendOnlySchemas: [...SCHEMA_POLICY.appendOnlySchemas, 'journal'],
  appendOnlyExceptions: REAL_EXCEPTIONS,
  appReadsOnly: SCHEMA_POLICY.appReadsOnly,
  fillInTables: SCHEMA_POLICY.fillInTables,
  requiredForeignKeys: SCHEMA_POLICY.requiredForeignKeys,
  tablesThatStay: [],
  partialUniqueIndexes: SCHEMA_POLICY.partialUniqueIndexes,
  operatorRights: SCHEMA_POLICY.operatorRights,
};
/** The real global tables but the ledger, for the fixtures about the ledger alone. */
const OTHER_GLOBALS = Object.fromEntries(
  Object.entries(SCHEMA_POLICY.globalTables).filter(([name]) => name !== 'migrations.applied'),
);

const TENANT_POLICY =
  "using (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid) with check (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid)";

/** t.items, a tenant table built as ADR-005 requires. */
const TENANT_TABLE = [
  'create schema t',
  'create table t.items (org_id uuid not null, id uuid not null, label text not null, primary key (org_id, id))',
  'alter table t.items enable row level security',
  'alter table t.items force row level security',
  `create policy tenant_isolation on t.items ${TENANT_POLICY}`,
];

/** The statements that give a table the tenant walls, for tables other than t.items. */
const walls = (table: string): string[] => [
  `alter table ${table} enable row level security`,
  `alter table ${table} force row level security`,
  `create policy tenant_isolation on ${table} ${TENANT_POLICY}`,
];

/** Lets a fixture role connect to the fixture's database (and so brings it into the checks' view). */
const letConnect = (role: string): readonly [TestRole, string] => [
  'admin',
  `do $$ begin execute pg_catalog.format('grant connect on database %I to ${role}', pg_catalog.current_database()); end $$`,
];

/** A fixture statement: run as the migration role, or as the role named first. */
type Statement = string | readonly [TestRole, string];

let database: TestDatabase | undefined;
let fixtureRoles: string[] = [];

// The state is taken and cleared first, and the database is dropped whatever
// happens, so one broken fixture can't leave anything for the next test.
afterEach(async () => {
  const [current, roles] = [database, fixtureRoles];
  database = undefined;
  fixtureRoles = [];
  if (current === undefined) return;
  try {
    const admin = current.as('admin');
    const found = await admin.query<{ name: string }>(
      'select rolname::text as name from pg_catalog.pg_roles where rolname = any($1)',
      [roles],
    );
    // In the test's order: dropping a member first removes the memberships another role granted it.
    const existing = roles.filter((role) => found.some((row) => row.name === role));
    for (const role of existing) {
      // eslint-disable-next-line agentx/no-string-built-sql -- Test cleanup: the role names are fixed in the tests below, and DROP OWNED can't take a parameter.
      await admin.query(`drop owned by ${role}`);
    }
    for (const role of existing) {
      // eslint-disable-next-line agentx/no-string-built-sql -- As above, for DROP ROLE.
      await admin.query(`drop role ${role}`);
    }
  } finally {
    await current.drop();
  }
});

/** A fresh copy of the migrated database with the fixture applied, one statement at a time. */
async function fixture(statements: readonly Statement[]): Promise<TestDatabase> {
  database = await createTestDatabase(server, { schema: 'migrated' });
  for (const statement of statements) {
    const [role, text] = typeof statement === 'string' ? (['owner', statement] as const) : statement;
    // eslint-disable-next-line agentx/no-string-built-sql -- The fixture statements are fixed text in the tests below.
    await database.as(role).query(text);
  }
  return database;
}

const problemsAfter = async (statements: readonly Statement[], policy = POLICY): Promise<string[]> =>
  schemaProblems(await fixture(statements), policy);

describe(`CI-06 what passes (Postgres ${server.version})`, () => {
  it('passes the migrated baseline, with its ledger on the global-table list', async () => {
    expect(await problemsAfter([])).toEqual([]);
  });

  it('passes the tenant probe, so the table the SEC-TEN-02 attack tests use is exactly the tenant policy', async () => {
    const probed = await fixture([]);
    await createTenantProbe(probed);
    expect(await schemaProblems(probed, POLICY)).toEqual([]);
  });

  it('passes tenant tables with org_id in every key, and a foreign key to a listed global table', async () => {
    const policy: SchemaPolicy = {
      ...POLICY,
      globalTables: {
        ...POLICY.globalTables,
        'g.people': {
          reason: 'A person can belong to several organisations',
          columns: ['id', 'joined_at'],
          appMay: ['SELECT'],
        },
      },
      partialUniqueIndexes: [
        ...POLICY.partialUniqueIndexes,
        {
          reason: 'One blank note an item',
          table: 't.notes',
          name: 'notes_one_blank_per_item',
          columns: ['item_id', 'org_id'],
          predicate: "(body = ''::text)",
        },
      ],
    };
    const statements = [
      ...TENANT_TABLE,
      'create schema g',
      'create table g.people (id uuid primary key, joined_at timestamptz not null)',
      'grant select on g.people to agentx_app',
      `create table t.notes (
         org_id uuid not null, id uuid not null, item_id uuid not null,
         author uuid not null references g.people (id), body text not null,
         primary key (org_id, id), unique (org_id, body),
         foreign key (org_id, item_id) references t.items (org_id, id))`,
      ...walls('t.notes'),
      "create unique index notes_one_blank_per_item on t.notes (item_id, org_id) where body = ''",
    ];
    expect(await problemsAfter(statements, policy)).toEqual([]);
  });

  it('judges a policy by what it calls: current_setting written without pg_catalog is still Postgres’s own', async () => {
    const unqualified =
      "using (org_id = nullif(current_setting('app.org_id', true), '')::uuid) with check (org_id = nullif(current_setting('app.org_id', true), '')::uuid)";
    const statements = [...TENANT_TABLE.slice(0, 4), `create policy tenant_isolation on t.items ${unqualified}`];
    expect(await problemsAfter(statements)).toEqual([]);
  });

  it('passes an append-only table the app may only add to and read, while tenant tables elsewhere allow any DML', async () => {
    const statements = [
      ...TENANT_TABLE,
      'grant usage on schema t to agentx_app',
      'grant select, insert, update, delete on t.items to agentx_app',
      'create schema journal',
      'grant usage on schema journal to agentx_app, agentx_backup',
      'create table journal.events (org_id uuid not null, id uuid not null, body text not null, primary key (org_id, id))',
      ...walls('journal.events'),
      'grant insert, select on journal.events to agentx_app',
      'grant select on journal.events to agentx_backup',
      // Drawing numbers for new rows changes no existing row.
      'create sequence journal.event_numbers',
      'grant usage on sequence journal.event_numbers to agentx_app',
    ];
    expect(await problemsAfter(statements)).toEqual([]);
  });

  it('passes default privileges that let the backup role read new tables', async () => {
    expect(await problemsAfter(['alter default privileges grant select on tables to agentx_backup'])).toEqual([]);
  });

  it('ignores a role with BYPASSRLS that can’t connect to this database', async () => {
    fixtureRoles = ['ci06_elsewhere'];
    expect(await problemsAfter([['admin', 'create role ci06_elsewhere nologin bypassrls']])).toEqual([]);
  });

  it('ignores a dropped column of a global table', async () => {
    const policy: SchemaPolicy = {
      ...POLICY,
      globalTables: {
        ...POLICY.globalTables,
        'g.people': { reason: 'A test person', columns: ['id', 'joined_at'], appMay: [] },
      },
    };
    const statements = [
      'create schema g',
      'create table g.people (id uuid primary key, joined_at timestamptz not null, nickname text)',
      'alter table g.people drop column nickname',
    ];
    expect(await problemsAfter(statements, policy)).toEqual([]);
  });

  it('ignores another session’s temporary table, which lives in a schema of Postgres’s own', async () => {
    const withScratch = await fixture([]);
    const other = await withScratch.connect('admin');
    await other.query('create temporary table scratch (id int)');
    expect(await schemaProblems(withScratch, POLICY)).toEqual([]);
  });
});

describe('CI-06 each rule fails on a broken fixture', () => {
  describe('SEC-TEN-10 (ADR-005 §2): tenant tables have row-level security, enabled and forced', () => {
    it('fails a tenant table with row-level security off', async () => {
      expect(await problemsAfter([...TENANT_TABLE, 'alter table t.items disable row level security'])).toEqual([
        't.items: row-level security is off (ADR-005 §2)',
      ]);
    });

    it('fails a tenant table whose row-level security is not forced', async () => {
      expect(await problemsAfter([...TENANT_TABLE, 'alter table t.items no force row level security'])).toEqual([
        "t.items: row-level security is enabled but not forced, so the table's owner bypasses it (ADR-005 §2)",
      ]);
    });

    it('fails a view, materialized view or foreign table that is not on the global-table list', async () => {
      const statements: Statement[] = [
        ...TENANT_TABLE,
        'create view t.item_labels as select label from t.items',
        'create materialized view t.item_count as select count(*) as n from t.items',
        // A wrapper with no handler: the foreign table can be declared, never read.
        ['admin', 'create foreign data wrapper ci06_nowhere'],
        ['admin', 'create server ci06_nowhere foreign data wrapper ci06_nowhere'],
        ['admin', 'create foreign table t.remote (id int) server ci06_nowhere'],
      ];
      const unwalled = "can't have forced row-level security, so it must be on the global-table list (ADR-005 §2)";
      expect(await problemsAfter(statements)).toEqual([
        `t.item_count: a materialized view ${unwalled}`,
        `t.item_labels: a view ${unwalled}`,
        `t.remote: a foreign table ${unwalled}`,
      ]);
    });

    const PARTITIONED = [
      'create schema t',
      'create table t.events (org_id uuid not null, id uuid not null, at date not null, primary key (org_id, id, at)) partition by range (at)',
      "create table t.events_2026 partition of t.events for values from ('2026-01-01') to ('2027-01-01')",
    ];

    it('fails a partition without walls of its own, even when its parent has them', async () => {
      // A query can name a partition directly, and then only the partition's own policies apply.
      expect(await problemsAfter([...PARTITIONED, ...walls('t.events')])).toEqual([
        't.events_2026: row-level security is off (ADR-005 §2)',
        't.events_2026: has 0 policies; a tenant table has exactly one, the tenant policy (ADR-005 §2)',
      ]);
    });

    it('fails a partitioned table without walls, even when its partitions have them', async () => {
      expect(await problemsAfter([...PARTITIONED, ...walls('t.events_2026')])).toEqual([
        't.events: row-level security is off (ADR-005 §2)',
        't.events: has 0 policies; a tenant table has exactly one, the tenant policy (ADR-005 §2)',
      ]);
    });

    it('treats a table left off the global-table list as a tenant table', async () => {
      expect(await problemsAfter([], { ...POLICY, globalTables: OTHER_GLOBALS })).toEqual([
        'migrations.applied: row-level security is off (ADR-005 §2)',
        'migrations.applied: a tenant table needs an org_id column (ADR-005 §1)',
        'migrations.applied: has 0 policies; a tenant table has exactly one, the tenant policy (ADR-005 §2)',
        "migrations.applied: unique index applied_pkey leaves out org_id, so it could reveal another organisation's rows (SEC-TEN-05)",
      ]);
    });
  });

  describe('SEC-TEN-10 (ADR-005 §1): tenant tables have org_id uuid NOT NULL', () => {
    it('fails a tenant table with no org_id', async () => {
      const statements = [
        'create schema t',
        'create table t.things (id uuid primary key)',
        'alter table t.things enable row level security',
        'alter table t.things force row level security',
        'create policy tenant_isolation on t.things using (true) with check (true)',
      ];
      expect(await problemsAfter(statements)).toEqual([
        't.things: a tenant table needs an org_id column (ADR-005 §1)',
        't.things: policy tenant_isolation is not the tenant policy (ADR-005 §2): its USING is true; its WITH CHECK is true',
        "t.things: unique index things_pkey leaves out org_id, so it could reveal another organisation's rows (SEC-TEN-05)",
      ]);
    });

    it('fails an org_id that may be null', async () => {
      const statements = [
        'create schema t',
        'create table t.loose (org_id uuid, id uuid not null, unique (org_id, id))',
        ...walls('t.loose'),
      ];
      expect(await problemsAfter(statements)).toEqual(['t.loose: org_id must be uuid NOT NULL (ADR-005 §1)']);
    });

    it('fails an org_id that is not a uuid', async () => {
      const statements = [
        'create schema t',
        'create table t.texty (org_id text not null, id uuid not null, primary key (org_id, id))',
        'alter table t.texty enable row level security',
        'alter table t.texty force row level security',
        "create policy tenant_isolation on t.texty using (org_id = current_setting('app.org_id', true)) with check (org_id = current_setting('app.org_id', true))",
      ];
      const problems = await problemsAfter(statements);
      expect(problems[0]).toBe('t.texty: org_id must be uuid NOT NULL (ADR-005 §1)');
      expect(problems[1]).toMatch(/^t\.texty: policy tenant_isolation is not the tenant policy .*its USING is /);
      expect(problems).toHaveLength(2);
    });

    it('fails an org_id NOT NULL added NOT VALID, which leaves old rows unchecked (Postgres 18; 16 has no such form)', async () => {
      const statements = [
        'create schema t',
        'create table t.late (org_id uuid, id uuid not null, unique (org_id, id))',
        'alter table t.late add constraint late_org_id_not_null not null org_id not valid',
        ...walls('t.late'),
      ];
      if (major >= 18) {
        expect(await problemsAfter(statements)).toEqual(['t.late: org_id must be uuid NOT NULL (ADR-005 §1)']);
      } else {
        await expect(problemsAfter(statements)).rejects.toThrow(/syntax error/);
      }
    });
  });

  describe('SEC-TEN-10 (ADR-005 §2): exactly one policy, the tenant policy', () => {
    it('fails a tenant table with no policy', async () => {
      expect(await problemsAfter([...TENANT_TABLE, 'drop policy tenant_isolation on t.items'])).toEqual([
        't.items: has 0 policies; a tenant table has exactly one, the tenant policy (ADR-005 §2)',
      ]);
    });

    it('fails a second policy, which would widen what a query can see', async () => {
      expect(await problemsAfter([...TENANT_TABLE, 'create policy peek on t.items for select using (true)'])).toEqual([
        't.items: has 2 policies; a tenant table has exactly one, the tenant policy (ADR-005 §2)',
      ]);
    });

    const replaced = (policy: string): string[] => [
      ...TENANT_TABLE,
      'drop policy tenant_isolation on t.items',
      `create policy ${policy}`,
    ];

    it.each([
      ['restrictive', `tenant_isolation on t.items as restrictive ${TENANT_POLICY}`, 'it is restrictive'],
      [
        'for SELECT only',
        "tenant_isolation on t.items for select using (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid)",
        'it covers SELECT only; its WITH CHECK is missing',
      ],
      [
        'for INSERT only',
        "tenant_isolation on t.items for insert with check (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid)",
        'it covers INSERT only; its USING is missing',
      ],
      [
        'for named roles only',
        `tenant_isolation on t.items to agentx_app ${TENANT_POLICY}`,
        'it applies to named roles only',
      ],
      [
        'with no WITH CHECK',
        "tenant_isolation on t.items using (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid)",
        'its WITH CHECK is missing',
      ],
      [
        'open to every row',
        'tenant_isolation on t.items using (true) with check (true)',
        'its USING is true; its WITH CHECK is true',
      ],
    ])('fails a policy that is %s', async (_, policy, difference) => {
      expect(await problemsAfter(replaced(policy))).toEqual([
        `t.items: policy tenant_isolation is not the tenant policy (ADR-005 §2): ${difference}`,
      ]);
    });

    it('fails a policy with another name', async () => {
      expect(
        await problemsAfter([...TENANT_TABLE, 'alter policy tenant_isolation on t.items rename to walls']),
      ).toEqual([
        't.items: policy walls is not the tenant policy (ADR-005 §2): it is named walls, not tenant_isolation',
      ]);
    });

    it('fails a policy that calls a look-alike current_setting from another schema', async () => {
      const lookalike =
        "using (org_id = nullif(lookalike.current_setting('app.org_id', true), '')::uuid) with check (org_id = nullif(lookalike.current_setting('app.org_id', true), '')::uuid)";
      const statements = [
        'create schema lookalike',
        "create function lookalike.current_setting(text, boolean) returns text language sql as $$ select '0199a000-0000-7000-8000-00000000000a' $$",
        ...replaced(`tenant_isolation on t.items ${lookalike}`),
      ];
      const problems = await problemsAfter(statements);
      expect(problems).toHaveLength(1);
      expect(problems[0]).toMatch(
        /^t\.items: policy tenant_isolation is not the tenant policy \(ADR-005 §2\): its USING is .*lookalike\.current_setting.*; its WITH CHECK is .*lookalike\.current_setting/,
      );
    });
  });

  describe('SEC-TEN-10 (TEN-9): nothing acts for the app with the owner’s rights', () => {
    // Found by the security review (S8): two functions a migration could add.
    const OWNER_FUNCTIONS = [
      `create function t.unwall() returns void language plpgsql security definer
         as $$ begin execute 'alter table t.items no force row level security'; end $$`,
      'create function t.read_all() returns setof t.items language sql security definer as $$ select * from t.items $$',
    ];

    it('shows the attack: functions that run as the owner let the app switch the walls off and read every organisation', async () => {
      const attacked = await fixture([
        ...TENANT_TABLE,
        // One row for each of two organisations. Each statement runs in one transaction, so the local setting holds for its insert.
        "select pg_catalog.set_config('app.org_id', '0199a000-0000-7000-8000-00000000000a', true); insert into t.items values ('0199a000-0000-7000-8000-00000000000a', gen_random_uuid(), 'a')",
        "select pg_catalog.set_config('app.org_id', '0199b000-0000-7000-8000-00000000000b', true); insert into t.items values ('0199b000-0000-7000-8000-00000000000b', gen_random_uuid(), 'b')",
        ...OWNER_FUNCTIONS,
        'grant usage on schema t to agentx_app',
        'grant execute on function t.unwall(), t.read_all() to agentx_app',
      ]);
      const app = await attacked.connect('app');
      await app.query("select pg_catalog.set_config('app.org_id', '0199a000-0000-7000-8000-00000000000a', false)");
      const labels = async (): Promise<string[]> =>
        (await app.query<{ label: string }>('select label from t.read_all() order by label')).map((row) => row.label);
      // While row-level security is forced, even the owner's function sees one organisation.
      expect(await labels()).toEqual(['a']);
      await app.query('select t.unwall()');
      expect(await labels()).toEqual(['a', 'b']);
    });

    it('fails a SECURITY DEFINER function, whoever may run it', async () => {
      const definer =
        "runs with its owner's rights (SECURITY DEFINER), which would let its callers act as the owner and reach past the tenant walls (ADR-005)";
      expect(await problemsAfter([...TENANT_TABLE, ...OWNER_FUNCTIONS])).toEqual([
        `function t.read_all(): ${definer}`,
        `function t.unwall(): ${definer}`,
      ]);
    });

    it('fails rewrite rules on a table, global or tenant', async () => {
      const policy: SchemaPolicy = {
        ...POLICY,
        globalTables: { ...POLICY.globalTables, 'g.people': { reason: 'A test person', columns: ['id'], appMay: [] } },
      };
      const statements = [
        ...TENANT_TABLE,
        'create rule items_keep as on delete to t.items do instead nothing',
        'create schema g',
        'create table g.people (id uuid primary key)',
        'create rule people_keep as on delete to g.people do instead nothing',
      ];
      const rules =
        "has rewrite rules, which change what a statement does and act with the table owner's rights (ADR-005)";
      expect(await problemsAfter(statements, policy)).toEqual([`g.people: ${rules}`, `t.items: ${rules}`]);
    });

    it('needn’t look where a migration can’t reach: a pg_ schema, or an event trigger', async () => {
      const owner = (await fixture(['create schema t'])).as('owner');
      await expect(owner.query('create schema pg_hidden')).rejects.toThrow(/unacceptable schema name/);
      await owner.query('create function t.on_ddl() returns event_trigger language plpgsql as $$ begin end $$');
      await expect(
        owner.query('create event trigger ci06_watch on ddl_command_start execute function t.on_ddl()'),
      ).rejects.toThrow(/permission denied to create event trigger/);
    });
  });

  describe('SEC-TEN-05: org_id in every unique key and every foreign key to a tenant table', () => {
    const REVEALS = "so it could reveal another organisation's rows (SEC-TEN-05)";
    const LEAKS = `leaves out org_id, ${REVEALS}`;

    it('fails a unique constraint without org_id', async () => {
      expect(
        await problemsAfter([...TENANT_TABLE, 'alter table t.items add constraint items_label_key unique (label)']),
      ).toEqual([`t.items: unique index items_label_key ${LEAKS}`]);
    });

    it('fails a primary key without org_id', async () => {
      const statements = [
        'create schema t',
        'create table t.solo (org_id uuid not null, id uuid primary key)',
        ...walls('t.solo'),
      ];
      expect(await problemsAfter(statements)).toEqual([`t.solo: unique index solo_pkey ${LEAKS}`]);
    });

    it('fails a unique index that only includes org_id as a stored column', async () => {
      const statements = [...TENANT_TABLE, 'create unique index items_label_incl on t.items (label) include (org_id)'];
      expect(await problemsAfter(statements)).toEqual([`t.items: unique index items_label_incl ${LEAKS}`]);
    });

    describe('a partial unique index (E2-1a, made by 0033)', () => {
      /** The one the schema policy lists, on suppliers.suppliers, as 0033 makes it; each fixture drops it first. */
      const LISTED =
        'create unique index one_supplier_a_payee on suppliers.suppliers (org_id, payee_key) where payee_key is not null';
      const DROP = 'drop index suppliers.one_supplier_a_payee';
      const PARTIAL = "is partial, so it enforces nothing outside its condition, and the schema policy doesn't list it";
      const MISSING =
        'suppliers.suppliers: the partial unique index one_supplier_a_payee the schema policy lists is missing';

      it('passes the listed one, made again as listed, so the rule is not simply always false', async () => {
        expect(await problemsAfter([DROP, LISTED])).toEqual([]);
      });

      it('fails the listed one missing, or made again whole (E2-1b)', async () => {
        const whole = 'create unique index one_supplier_a_payee on suppliers.suppliers (org_id, payee_key)';
        expect(await problemsAfter([DROP])).toEqual([MISSING]);
        expect(await problemsAfter([DROP, whole])).toEqual([MISSING]);
      });

      it('fails the listed name with a wider condition, or on other columns', async () => {
        const widened =
          "create unique index one_supplier_a_payee on suppliers.suppliers (org_id, payee_key) where payee_key = 'x'";
        const reordered =
          'create unique index one_supplier_a_payee on suppliers.suppliers (payee_key, org_id) where payee_key is not null';
        const widerKey =
          'create unique index one_supplier_a_payee on suppliers.suppliers (org_id, payee_key, id) where payee_key is not null';
        const narrowerKey =
          'create unique index one_supplier_a_payee on suppliers.suppliers (org_id) where payee_key is not null';
        expect(await problemsAfter([DROP, widened])).toEqual([
          'suppliers.suppliers: unique index one_supplier_a_payee is partial on another condition than the schema policy lists',
        ]);
        for (const statement of [reordered, widerKey, narrowerKey]) {
          expect(await problemsAfter([DROP, statement])).toEqual([
            'suppliers.suppliers: unique index one_supplier_a_payee is partial on other columns than the schema policy lists',
          ]);
        }
      });

      it('fails one by another name in its place, or another on another table', async () => {
        const renamed =
          'create unique index a_payee_once on suppliers.suppliers (org_id, payee_key) where payee_key is not null';
        const elsewhere = [
          ...TENANT_TABLE,
          'create unique index one_supplier_a_payee on t.items (org_id, label) where label is not null',
        ];
        expect(await problemsAfter([DROP, renamed])).toEqual([
          MISSING,
          `suppliers.suppliers: unique index a_payee_once ${PARTIAL}`,
        ]);
        expect(await problemsAfter(elsewhere)).toEqual([`t.items: unique index one_supplier_a_payee ${PARTIAL}`]);
      });

      it('fails an entry that gives no reason', async () => {
        const policy: SchemaPolicy = {
          ...POLICY,
          partialUniqueIndexes: POLICY.partialUniqueIndexes.map((entry) => ({ ...entry, reason: ' ' })),
        };
        expect(await problemsAfter([], policy)).toEqual([
          'suppliers.suppliers: the partial unique index list gives no reason for one_supplier_a_payee',
          'mandates.mandates: the partial unique index list gives no reason for one_open_mandate_an_agent',
          'spend_requests.order_claims: the partial unique index list gives no reason for one_open_claim_a_supplier_order',
          'spend_requests.order_claims: the partial unique index list gives no reason for one_open_claim_a_payee_order',
          'notifications.outbox: the partial unique index list gives no reason for one_remittance_a_payment',
          'transactions.failure_proposals: the partial unique index list gives no reason for one_open_proposal_a_payment',
          'transactions.paid_proposals: the partial unique index list gives no reason for one_open_paid_proposal_a_payment',
          'funding_sources.renewals: the partial unique index list gives no reason for one_open_renewal_a_source',
        ]);
      });
    });

    it('fails an exclusion constraint without org_id', async () => {
      const statements = [
        'create schema t',
        `create table t.bookings (
           org_id uuid not null, id uuid not null, during tstzrange not null, primary key (org_id, id),
           constraint bookings_no_overlap exclude using gist (during with &&))`,
        ...walls('t.bookings'),
      ];
      expect(await problemsAfter(statements)).toEqual([
        `t.bookings: exclusion constraint bookings_no_overlap doesn't require org_id to be equal, ${REVEALS}`,
      ]);
    });

    it('fails an exclusion constraint that names org_id with another operator, and passes one with =', async () => {
      // btree_gist lets a gist index compare uuids. Its functions land in the
      // schema ext with Postgres's default PUBLIC EXECUTE, which the checks
      // report too; only the table's lines matter here.
      const statements = [
        'create schema ext',
        'create extension btree_gist schema ext',
        'create schema t',
        `create table t.bookings (
           org_id uuid not null, id uuid not null, during tstzrange not null, primary key (org_id, id),
           constraint bookings_across exclude using gist (org_id with <>, during with &&),
           constraint bookings_within exclude using gist (org_id with =, during with &&))`,
        ...walls('t.bookings'),
      ];
      const problems = await problemsAfter(statements);
      expect(problems.filter((problem) => problem.startsWith('t.'))).toEqual([
        `t.bookings: exclusion constraint bookings_across doesn't require org_id to be equal, ${REVEALS}`,
      ]);
    });

    it('fails a foreign key between tenant tables that does not pair org_id with org_id', async () => {
      const statements = [
        ...TENANT_TABLE,
        `create table t.notes (
           org_id uuid not null, id uuid not null, item_org uuid not null, item_id uuid not null,
           primary key (org_id, id),
           constraint notes_item foreign key (item_org, item_id) references t.items (org_id, id))`,
        ...walls('t.notes'),
      ];
      expect(await problemsAfter(statements)).toEqual([
        't.notes: foreign key notes_item points at the tenant table t.items without pairing org_id with its org_id (SEC-TEN-05)',
      ]);
    });

    it('fails a foreign key that names org_id but pairs it with another column', async () => {
      // (org_id, item_id) → (id, org_id): the row's org_id is matched against the item's id, and the other way round.
      const statements = [
        ...TENANT_TABLE,
        `create table t.notes (
           org_id uuid not null, id uuid not null, item_id uuid not null,
           primary key (org_id, id),
           constraint notes_item foreign key (org_id, item_id) references t.items (id, org_id))`,
        ...walls('t.notes'),
      ];
      expect(await problemsAfter(statements)).toEqual([
        't.notes: foreign key notes_item points at the tenant table t.items without pairing org_id with its org_id (SEC-TEN-05)',
      ]);
    });

    it('fails a foreign key from a global table into a tenant table, even one that pairs org_id', async () => {
      // A global row's org_id is whatever its writer put there: no policy checks it.
      const policy: SchemaPolicy = {
        ...POLICY,
        globalTables: {
          ...POLICY.globalTables,
          'g.links': { reason: 'A test link', columns: ['id', 'org_id', 'item_id'], appMay: [] },
        },
      };
      const statements = [
        ...TENANT_TABLE,
        'create schema g',
        `create table g.links (
           id uuid primary key, org_id uuid not null, item_id uuid not null,
           constraint links_item foreign key (org_id, item_id) references t.items (org_id, id))`,
      ];
      expect(await problemsAfter(statements, policy)).toEqual([
        'g.links: foreign key links_item runs from a table without row-level security to the tenant table t.items (SEC-TEN-05)',
      ]);
    });
  });

  describe('SEC-TEN-08: a global table is listed with a reason and exactly its columns', () => {
    it('fails an entry for a table that no longer exists', async () => {
      const policy = {
        ...POLICY,
        globalTables: { ...POLICY.globalTables, 'g.gone': { reason: 'Removed', columns: ['id'] } },
      };
      expect(await problemsAfter([], policy)).toEqual([
        'g.gone: is on the global-table list, but no such table exists',
      ]);
    });

    it('fails an entry with no reason, or a column named twice', async () => {
      const policy = {
        ...POLICY,
        globalTables: {
          ...OTHER_GLOBALS,
          'migrations.applied': { reason: ' ', columns: ['name', 'name', 'checksum', 'applied_at'], appMay: [] },
        },
      };
      expect(await problemsAfter([], policy)).toEqual([
        'migrations.applied: the global-table list gives no reason for it',
        'migrations.applied: the global-table list names a column twice',
      ]);
    });

    it('fails a column the list does not name, and a listed column the table lacks', async () => {
      const policy = {
        ...POLICY,
        globalTables: {
          ...OTHER_GLOBALS,
          'migrations.applied': { ...LEDGER, columns: ['name', 'checksum', 'applied_on'] },
        },
      };
      expect(await problemsAfter([], policy)).toEqual([
        'migrations.applied: column applied_at is not on the global-table list, so no one has reviewed it (SEC-TEN-08)',
        "migrations.applied: the global-table list names column applied_on, which the table doesn't have",
      ]);
    });
  });

  describe('SEC-TEN-10 (ADR-005 §8): no PUBLIC grants', () => {
    it.each([
      ['a table', [...TENANT_TABLE, 'grant select on t.items to public'], 'table t.items: PUBLIC has SELECT'],
      [
        'a column',
        [...TENANT_TABLE, 'grant update (label) on t.items to public'],
        'column t.items.label: PUBLIC has UPDATE',
      ],
      [
        'a sequence',
        ['create schema t', 'create sequence t.counter', 'grant usage on sequence t.counter to public'],
        'sequence t.counter: PUBLIC has USAGE',
      ],
      ['a schema', ['create schema t', 'grant usage on schema t to public'], 'schema t: PUBLIC has USAGE'],
      [
        'a function, by grant',
        [
          'create schema t',
          'create function t.helper() returns int language sql as $$ select 1 $$',
          'grant execute on function t.helper() to public',
        ],
        'function t.helper(): PUBLIC has EXECUTE',
      ],
      [
        // Named with its schema, even the public one.
        'a function in the public schema',
        [
          'create function public.helper() returns int language sql as $$ select 1 $$',
          'grant execute on function public.helper() to public',
        ],
        'function public.helper(): PUBLIC has EXECUTE',
      ],
      [
        // Postgres's built-in default: a null ACL means every role may run it.
        'a function, by the built-in default for a creator the baseline does not cover',
        [
          'create schema t',
          ['admin', 'create function t.helper() returns int language sql as $$ select 1 $$'] as const,
        ],
        'function t.helper(): PUBLIC has EXECUTE',
      ],
      [
        'the default privileges for new tables',
        ['alter default privileges grant select on tables to public'],
        'default privileges of agentx_owner for new tables: PUBLIC has SELECT',
      ],
      [
        'the default privileges for new functions in a schema',
        ['create schema t', 'alter default privileges in schema t grant execute on functions to public'],
        'default privileges of agentx_owner for new functions in schema t: PUBLIC has EXECUTE',
      ],
    ] as const)('fails a PUBLIC grant on %s', async (_, statements, problem) => {
      expect(await problemsAfter(statements)).toEqual([`${problem} (ADR-005 §8)`]);
    });

    it('fails a PUBLIC grant on the database', async () => {
      const statements: Statement[] = [
        "do $$ begin execute pg_catalog.format('grant temporary on database %I to public', pg_catalog.current_database()); end $$",
      ];
      const problems = await problemsAfter(statements);
      expect(problems).toEqual([`database ${database?.name ?? ''}: PUBLIC has TEMPORARY (ADR-005 §8)`]);
    });

    it('fails a database whose rights were never set, which Postgres opens to PUBLIC by default', async () => {
      const statements: Statement[] = [
        ['admin', 'update pg_catalog.pg_database set datacl = null where datname = pg_catalog.current_database()'],
      ];
      const problems = await problemsAfter(statements);
      // Every role on the server may then connect, so the role checks report on all of them too.
      expect(problems.filter((problem) => problem.startsWith('database '))).toEqual([
        `database ${database?.name ?? ''}: PUBLIC has CONNECT (ADR-005 §8)`,
        `database ${database?.name ?? ''}: PUBLIC has TEMPORARY (ADR-005 §8)`,
      ]);
    });
  });

  describe('SEC-TEN-10 (ADR-005 §3): the roles', () => {
    it('fails a role with BYPASSRLS, other than agentx_backup, that can connect', async () => {
      fixtureRoles = ['ci06_bypass'];
      const statements = [['admin', 'create role ci06_bypass nologin bypassrls'] as const, letConnect('ci06_bypass')];
      expect(await problemsAfter(statements)).toEqual([
        'role ci06_bypass has BYPASSRLS; only agentx_backup may (ADR-005 §3)',
      ]);
    });

    it('fails a role that can connect being a member of another role, once however many granted it', async () => {
      fixtureRoles = ['ci06_member', 'ci06_group', 'ci06_granter'];
      const statements = [
        ['admin', 'create role ci06_member nologin'] as const,
        ['admin', 'create role ci06_group nologin'] as const,
        ['admin', 'create role ci06_granter nologin'] as const,
        letConnect('ci06_member'),
        ['admin', 'grant ci06_group to ci06_member'] as const,
        // Postgres keeps a second row for the same membership from a second grantor.
        ['admin', 'grant ci06_group to ci06_granter with admin option'] as const,
        ['admin', 'grant ci06_group to ci06_member granted by ci06_granter'] as const,
      ];
      expect(await problemsAfter(statements)).toEqual([
        "role ci06_member is a member of ci06_group; the database's roles take part in no role memberships (ADR-005 §3)",
      ]);
    });

    it('fails a role that can connect having a member, even one that cannot connect itself', async () => {
      fixtureRoles = ['ci06_outsider', 'ci06_group'];
      const statements = [
        ['admin', 'create role ci06_outsider nologin noinherit'] as const,
        ['admin', 'create role ci06_group nologin'] as const,
        letConnect('ci06_group'),
        ['admin', 'grant ci06_group to ci06_outsider'] as const,
      ];
      expect(await problemsAfter(statements)).toEqual([
        "role ci06_outsider is a member of ci06_group; the database's roles take part in no role memberships (ADR-005 §3)",
      ]);
    });

    it('fails agentx_backup holding anything but read access', async () => {
      const statements = [
        ...TENANT_TABLE,
        'grant usage, create on schema t to agentx_backup',
        'grant select, insert on t.items to agentx_backup',
        'grant update (label) on t.items to agentx_backup',
        'create sequence t.counter',
        'grant usage on sequence t.counter to agentx_backup',
        'create function t.helper() returns int language sql as $$ select 1 $$',
        'grant execute on function t.helper() to agentx_backup',
      ];
      const reads = 'it may only read (ADR-005 §3)';
      expect(await problemsAfter(statements)).toEqual([
        `column t.items.label: agentx_backup has UPDATE; ${reads}`,
        `function t.helper(): agentx_backup has EXECUTE; ${reads}`,
        `schema t: agentx_backup has CREATE; ${reads}`,
        `sequence t.counter: agentx_backup has USAGE; ${reads}`,
        `table t.items: agentx_backup has INSERT; ${reads}`,
      ]);
    });
  });

  describe("PL-57: the operator's role holds exactly the schema policy's list", () => {
    it('fails a right the list leaves out, on a table, a column or a schema, and one it names that is gone', async () => {
      const statements = [
        ...TENANT_TABLE,
        'grant update on platform_controls.audit_events to agentx_operator',
        'grant update (label) on t.items to agentx_operator',
        'grant create on schema audit to agentx_operator',
        'revoke insert on notifications.outbox from agentx_operator',
      ];
      const unlisted = "which the schema policy's operatorRights don't list (PL-57)";
      expect(await problemsAfter(statements)).toEqual([
        `column t.items.label: agentx_operator has UPDATE, ${unlisted}`,
        `schema audit: agentx_operator has CREATE, ${unlisted}`,
        `table platform_controls.audit_events: agentx_operator has UPDATE, ${unlisted}`,
        "agentx_operator lacks INSERT on notifications.outbox, which the schema policy's operatorRights list (PL-57)",
      ]);
    });
  });

  describe('SEC-EVD-01: the app role only adds to and reads an append-only table', () => {
    it('fails UPDATE, DELETE or TRUNCATE for the app role on an append-only table, or UPDATE on one of its columns', async () => {
      const statements = [
        'create schema journal',
        'grant usage on schema journal to agentx_app',
        'create table journal.events (org_id uuid not null, id uuid not null, body text not null, primary key (org_id, id))',
        ...walls('journal.events'),
        'grant select, insert, update, delete, truncate on journal.events to agentx_app',
        'grant update (body) on journal.events to agentx_app',
      ];
      const appends = 'on an append-only table; it may only INSERT and SELECT (SEC-EVD-01)';
      expect(await problemsAfter(statements)).toEqual([
        `column journal.events.body: agentx_app has UPDATE ${appends}`,
        `table journal.events: agentx_app has DELETE ${appends}`,
        `table journal.events: agentx_app has TRUNCATE ${appends}`,
        `table journal.events: agentx_app has UPDATE ${appends}`,
      ]);
    });

    const CHAIN_HEADS = [
      'create schema journal',
      'grant usage on schema journal to agentx_app',
      'create table journal.heads (org_id uuid not null, sequence bigint not null, primary key (org_id))',
      ...walls('journal.heads'),
      // The app locks the head FOR NO KEY UPDATE and moves it on (ADR-006 §6), which needs UPDATE.
      'grant select, insert, update on journal.heads to agentx_app',
    ];

    it('lets the app change a table on the exception list, with its reason', async () => {
      const policy = {
        ...POLICY,
        appendOnlyExceptions: { ...REAL_EXCEPTIONS, 'journal.heads': 'One chain head per organisation' },
      };
      expect(await problemsAfter(CHAIN_HEADS, policy)).toEqual([]);
    });

    it('fails the same table off the exception list', async () => {
      expect(await problemsAfter(CHAIN_HEADS)).toEqual([
        'table journal.heads: agentx_app has UPDATE on an append-only table; it may only INSERT and SELECT (SEC-EVD-01)',
      ]);
    });

    it('fails DELETE on a table on the exception list: the app moves a chain head on, never deletes it', async () => {
      const policy = {
        ...POLICY,
        appendOnlyExceptions: { ...REAL_EXCEPTIONS, 'journal.heads': 'One chain head per organisation' },
      };
      expect(await problemsAfter([...CHAIN_HEADS, 'grant delete on journal.heads to agentx_app'], policy)).toEqual([
        'table journal.heads: agentx_app has DELETE on an append-only exception; it may only INSERT, SELECT and UPDATE (SEC-EVD-01)',
      ]);
    });

    it('fails an exception with no reason, for a missing table, or outside an append-only schema', async () => {
      const policy = {
        ...POLICY,
        appendOnlyExceptions: {
          ...REAL_EXCEPTIONS,
          'journal.heads': ' ',
          'journal.gone': 'Removed',
          'migrations.applied': 'Not audit',
        },
      };
      expect(await problemsAfter(CHAIN_HEADS, policy)).toEqual([
        'journal.heads: the append-only exception list gives no reason for it',
        'journal.gone: is on the append-only exception list, but no such table exists',
        "migrations.applied: is on the append-only exception list, but its schema isn't append-only",
      ]);
    });

    it("fails the app given INSERT on the operator's signatures on an organisation's chain, or where they start (PL-57)", async () => {
      expect(
        await problemsAfter([
          'grant insert on audit.operator_signatures to agentx_app',
          'grant insert on audit.operator_signing_starts to agentx_app',
        ]),
      ).toEqual([
        'table audit.operator_signatures: agentx_app has INSERT on a table it may only read (PL-57)',
        'table audit.operator_signing_starts: agentx_app has INSERT on a table it may only read (PL-57)',
      ]);
    });

    it('fails a read-only entry with no reason, for a missing table, outside an append-only schema, or on another list', async () => {
      const policy = {
        ...POLICY,
        appReadsOnly: {
          ...SCHEMA_POLICY.appReadsOnly,
          'audit.gone': 'Removed',
          'audit.heads': 'Also an exception',
          'migrations.applied': ' ',
        },
      };
      expect(await problemsAfter([], policy)).toEqual([
        'audit.gone: is on the read-only list, but no such table exists',
        "audit.heads: is on the read-only list and another list of the app's rights",
        'migrations.applied: the read-only list gives no reason for it',
        "migrations.applied: is on the read-only list, but its schema isn't append-only",
        "migrations.applied: is on the read-only list and another list of the app's rights",
        // Read only is the narrower rule, so it is the one the head's grants are held to.
        'column audit.heads.hash: agentx_app has UPDATE on a table it may only read (PL-57)',
        'column audit.heads.mac: agentx_app has UPDATE on a table it may only read (PL-57)',
        'column audit.heads.mac_key_version: agentx_app has UPDATE on a table it may only read (PL-57)',
        'column audit.heads.seq: agentx_app has UPDATE on a table it may only read (PL-57)',
        'table audit.heads: agentx_app has INSERT on a table it may only read (PL-57)',
      ]);
    });
  });

  describe('SEC-TEN-10 (ADR-005 §3): the app role only reads and writes rows on any other table (A3f-1)', () => {
    it('fails TRUNCATE, TRIGGER, REFERENCES or MAINTAIN for the app role on any other table or its columns (A3f-1)', async () => {
      // MAINTAIN is a right only from Postgres 17.
      const maintain = major >= 17;
      const statements = [
        ...TENANT_TABLE,
        'grant usage on schema t to agentx_app',
        'grant select, insert, update, delete, truncate, trigger, references on t.items to agentx_app',
        'grant references (label) on t.items to agentx_app',
        ...(maintain ? ['grant maintain on t.items to agentx_app'] : []),
      ];
      const rows = 'on a table it may only SELECT, INSERT, UPDATE and DELETE (ADR-005 §3)';
      expect(await problemsAfter(statements)).toEqual([
        `column t.items.label: agentx_app has REFERENCES; ${rows}`,
        ...(maintain ? [`table t.items: agentx_app has MAINTAIN; ${rows}`] : []),
        `table t.items: agentx_app has REFERENCES; ${rows}`,
        `table t.items: agentx_app has TRIGGER; ${rows}`,
        `table t.items: agentx_app has TRUNCATE; ${rows}`,
      ]);
    });
  });

  describe('ADR-007 §4: a fill-in table is added to and read, and changed only in its listed columns (A5b)', () => {
    /** t.keys, built as a table of idempotency keys must be: its result filled in, nothing else changed. */
    const KEYS = [
      'create schema t',
      'create table t.keys (org_id uuid not null, key text not null, result text, result_status integer, primary key (org_id, key))',
      ...walls('t.keys'),
      'grant usage on schema t to agentx_app',
      'grant select, insert on t.keys to agentx_app',
      'grant update (result) on t.keys to agentx_app',
    ];
    const listing = (entry = { reason: 'A key, its result filled in once', columns: ['result'] }): SchemaPolicy => ({
      ...POLICY,
      fillInTables: { ...POLICY.fillInTables, 't.keys': entry },
    });
    const table = 'on a fill-in table; it may only INSERT and SELECT, and UPDATE the columns listed';
    const unlisted = "may UPDATE a column the fill-in list doesn't name";

    it('passes one built as it must be', async () => {
      expect(await problemsAfter(KEYS, listing())).toEqual([]);
    });

    it('passes reading and adding granted column by column, as the live guard allows', async () => {
      const statements = [
        ...KEYS,
        'revoke select, insert on t.keys from agentx_app',
        'grant select (org_id, key, result), insert (org_id, key, result) on t.keys to agentx_app',
      ];
      expect(await problemsAfter(statements, listing())).toEqual([]);
    });

    it('fails a listed column the app is not granted UPDATE on: the list is exact', async () => {
      fixtureRoles = ['ci06_keys_writer'];
      const statements = [
        ...KEYS,
        // UPDATE of a column of that name on another table (the real keys) and
        // to another role, and SELECT of it to the app: none of them counts.
        ['admin', 'create role ci06_keys_writer nologin'] as const,
        'grant update (result_status) on t.keys to ci06_keys_writer',
        'grant select (result_status) on t.keys to agentx_app',
      ];
      expect(
        await problemsAfter(statements, listing({ reason: 'Keys', columns: ['result', 'result_status'] })),
      ).toEqual(["t.keys: the fill-in list names column result_status, which agentx_app isn't granted UPDATE on"]);
    });

    it('fails a column listed twice', async () => {
      expect(await problemsAfter(KEYS, listing({ reason: 'Keys', columns: ['result', 'result'] }))).toEqual([
        't.keys: the fill-in list names a column twice',
      ]);
    });

    it('fails a list in the schema policy that CI-06 does not check', async () => {
      const policy = { ...POLICY, laterTables: {} } as SchemaPolicy;
      expect(await problemsAfter([], policy)).toEqual([
        "the schema policy's laterTables is a list CI-06 doesn't check",
      ]);
    });

    it('fails DELETE, TRUNCATE or UPDATE of the whole table, UPDATE of a column not listed, or another column right', async () => {
      const statements = [
        ...KEYS,
        'grant delete, truncate, update on t.keys to agentx_app',
        'grant update (key), references (result) on t.keys to agentx_app',
      ];
      expect(await problemsAfter(statements, listing())).toEqual([
        `column t.keys.key: agentx_app ${unlisted}`,
        "column t.keys.result: agentx_app has REFERENCES on a fill-in table's column; it may only INSERT, SELECT and UPDATE the columns listed",
        `table t.keys: agentx_app has DELETE ${table}`,
        `table t.keys: agentx_app has TRUNCATE ${table}`,
        `table t.keys: agentx_app has UPDATE ${table}`,
      ]);
    });

    it('holds only a listed table to it: the same rights on a table off the list are a tenant table’s', async () => {
      const statements = [
        ...KEYS,
        'grant delete, update on t.keys to agentx_app',
        'grant update (key) on t.keys to agentx_app',
      ];
      expect(await problemsAfter(statements)).toEqual([]);
    });

    it("fails the real idempotency keys given UPDATE of a key's hash", async () => {
      const statements = ['grant update (request_hash) on idempotency.keys to agentx_app'];
      expect(await problemsAfter(statements)).toEqual([`column idempotency.keys.request_hash: agentx_app ${unlisted}`]);
    });

    it('fails an entry with no reason, for a missing or global table, in an append-only schema, or naming a column the table lacks; one with no column may still change none', async () => {
      const policy: SchemaPolicy = {
        ...POLICY,
        fillInTables: {
          'idempotency.keys': { ...REAL_KEYS, reason: 'Keys', columns: [...REAL_KEYS.columns, 'result_body'] },
          't.keys': { reason: ' ', columns: [] },
          't.gone': { reason: 'Removed', columns: ['result'] },
          'migrations.applied': { reason: 'Not a key', columns: ['name'] },
          'audit.events': { reason: 'Not a key', columns: ['details'] },
          // Kept as it is: its retention policy is a fill-in table's (0093, 6E3a).
          'agents.connection_tokens': POLICY.fillInTables['agents.connection_tokens'] ?? { reason: '', columns: [] },
        },
      };
      expect(await problemsAfter(KEYS, policy)).toEqual([
        "idempotency.keys: the fill-in list names column result_body, which the table doesn't have",
        't.keys: the fill-in list gives no reason for it',
        't.gone: is on the fill-in list, but no such table exists',
        'migrations.applied: is on the fill-in list, but it is a global table',
        "migrations.applied: the fill-in list names column name, which agentx_app isn't granted UPDATE on",
        'audit.events: is on the fill-in list, but its schema is append-only',
        "audit.events: the fill-in list names column details, which agentx_app isn't granted UPDATE on",
        `column t.keys.result: agentx_app ${unlisted}`,
      ]);
    });
  });

  describe('B1e: a fill-in table with a retention is deleted from only past it, held by its retention policy', () => {
    /** t.keys, built as a table of idempotency keys with a retention must be. */
    const KEYS = [
      'create schema t',
      'create table t.keys (org_id uuid not null, key text not null, result text, created_at timestamptz not null, primary key (org_id, key))',
      ...walls('t.keys'),
      'create policy retention on t.keys as restrictive for delete using (created_at < pg_catalog.now() - pg_catalog.make_interval(days => 7))',
      'grant usage on schema t to agentx_app',
      'grant select, insert, delete on t.keys to agentx_app',
      'grant update (result) on t.keys to agentx_app',
    ];
    const WEEK = { column: 'created_at', days: 7 };
    const listing = (sweptAfter?: { column: string; days: number }, columns = ['result']): SchemaPolicy => ({
      ...POLICY,
      fillInTables: {
        ...POLICY.fillInTables,
        't.keys': { reason: 'A key, swept after a week', columns, ...(sweptAfter === undefined ? {} : { sweptAfter }) },
      },
    });
    const RETENTION = 't.keys: policy retention is not its retention as the fill-in list gives it (B1e)';
    const without = (dropped: string): string[] => KEYS.filter((statement) => !statement.startsWith(dropped));

    it('passes one built as it must be, and the real idempotency keys', async () => {
      expect(await problemsAfter(KEYS, listing(WEEK))).toEqual([]);
      expect(REAL_KEYS.sweptAfter).toEqual({ column: 'created_at', days: 30 });
    });

    it('fails DELETE, or a retention policy, on a fill-in table whose entry names no retention', async () => {
      expect(await problemsAfter(KEYS, listing())).toEqual([
        't.keys: has 2 policies; a tenant table has exactly one, the tenant policy (ADR-005 §2)',
        'table t.keys: agentx_app has DELETE on a fill-in table; it may only INSERT and SELECT, and UPDATE the columns listed',
      ]);
    });

    it('fails a retention with no retention policy', async () => {
      expect(await problemsAfter(without('create policy retention'), listing(WEEK))).toEqual([
        't.keys: its retention needs a retention policy (B1e)',
      ]);
    });

    it.each([
      [
        'permissive',
        'create policy retention on t.keys as permissive for delete using (created_at < pg_catalog.now() - pg_catalog.make_interval(days => 7))',
        'it is permissive',
      ],
      [
        'for another command',
        'create policy retention on t.keys as restrictive for select using (created_at < pg_catalog.now() - pg_catalog.make_interval(days => 7))',
        'it covers SELECT',
      ],
      [
        'for named roles',
        'create policy retention on t.keys as restrictive for delete to agentx_app using (created_at < pg_catalog.now() - pg_catalog.make_interval(days => 7))',
        'it applies to named roles only',
      ],
      [
        'reading another number of days',
        'create policy retention on t.keys as restrictive for delete using (created_at < pg_catalog.now() - pg_catalog.make_interval(days => 1))',
        'its USING is (created_at < (now() - make_interval(days => 1)))',
      ],
      [
        'with a WITH CHECK',
        'create policy retention on t.keys as restrictive for update using (created_at < pg_catalog.now() - pg_catalog.make_interval(days => 7)) with check (true)',
        'it covers UPDATE; it has a WITH CHECK, true',
      ],
    ])('fails a retention policy %s', async (_, policy, difference) => {
      expect(await problemsAfter([...without('create policy retention'), policy], listing(WEEK))).toEqual([
        `${RETENTION}: ${difference}`,
      ]);
    });

    it('fails a policy of another name beside the two', async () => {
      const statements = [...KEYS, 'create policy sweep_all on t.keys for delete using (true)'];
      expect(await problemsAfter(statements, listing(WEEK))).toEqual([
        't.keys: has 2 policies; a tenant table has exactly one, the tenant policy (ADR-005 §2)',
      ]);
    });

    it('fails a retention of no whole days, or on a column not plain, missing, not timestamptz NOT NULL, or one the app may change', async () => {
      const statements = [
        ...KEYS,
        "alter table t.keys add column noted text not null default ''",
        'alter table t.keys add column seen timestamptz',
      ];
      const problems = async (sweptAfter: { column: string; days: number }, columns?: string[]) =>
        problemsAfter(statements, listing(sweptAfter, columns));
      const using = `${RETENTION}: its USING is (created_at < (now() - make_interval(days => 7)))`;
      const twoPolicies = 't.keys: has 2 policies; a tenant table has exactly one, the tenant policy (ADR-005 §2)';
      expect(await problems({ column: 'created_at', days: 0 })).toEqual([
        "t.keys: the fill-in list's retention is not a whole number of days from 1 to 36,500",
        twoPolicies,
      ]);
      expect(await problems({ column: 'Created', days: 7 })).toEqual([
        "t.keys: the fill-in list's retention names a column that isn't a plain name",
        twoPolicies,
      ]);
      expect(await problems({ column: 'gone', days: 7 })).toEqual([
        "t.keys: the fill-in list's retention names column gone, which the table doesn't have",
        using,
      ]);
      expect(await problems({ column: 'noted', days: 7 })).toEqual([
        "t.keys: the fill-in list's retention column noted must be timestamptz NOT NULL",
        using,
      ]);
      expect(await problems({ column: 'seen', days: 7 })).toEqual([
        "t.keys: the fill-in list's retention column seen must be timestamptz NOT NULL",
        using,
      ]);
      expect(await problems(WEEK, ['result', 'created_at'])).toEqual([
        "t.keys: the fill-in list's retention column created_at is one the app may change",
        "t.keys: the fill-in list names column created_at, which agentx_app isn't granted UPDATE on",
      ]);
    });
  });

  describe('B2-1: a global table the app changes in part only', () => {
    const partly = 'agentx_app may UPDATE a global table other than in the columns listed (B2-1)';
    const SESSIONS = SCHEMA_POLICY.globalTables['identity.sessions'] ?? { reason: '', columns: [] };

    it('fails a session given UPDATE on another column, or on the whole table', async () => {
      expect(await problemsAfter(['grant update (user_id, ends_at) on identity.sessions to agentx_app'])).toEqual([
        `column identity.sessions.ends_at: ${partly}`,
        `column identity.sessions.user_id: ${partly}`,
      ]);
      expect(await problemsAfter(['grant update on identity.sessions to agentx_app'])).toEqual([
        `table identity.sessions: ${partly}`,
      ]);
    });

    it('fails a list that names the columns badly, or lets the app UPDATE the table whole beside them', async () => {
      const withSessions = (entry: typeof SESSIONS): SchemaPolicy => ({
        ...POLICY,
        globalTables: { ...POLICY.globalTables, 'identity.sessions': entry },
      });
      const problemsWith = (entry: typeof SESSIONS) => problemsAfter([], withSessions(entry));

      expect(await problemsWith({ ...SESSIONS, appMay: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'] })).toEqual([
        'identity.sessions: the global-table list lets the app UPDATE it whole and names the columns it may change',
        'identity.sessions: the global-table list lets the app UPDATE it, but the app is granted no such right',
      ]);
      const once =
        'identity.sessions: the global-table list must name each column the app may change once, and at least one';
      expect(
        await problemsWith({ ...SESSIONS, appMayUpdate: ['cookie_hash', 'cookie_hash', 'last_seen_at'] }),
      ).toContain(once);
      expect(await problemsWith({ ...SESSIONS, appMayUpdate: [] })).toContain(once);
      // Only an append-only table the app may change at all (an exception) may name its columns, as the pause does (0079).
      const events = POLICY.globalTables['platform_controls.audit_events'] ?? { reason: '', columns: [] };
      expect(
        await problemsAfter([], {
          ...POLICY,
          globalTables: {
            ...POLICY.globalTables,
            'platform_controls.audit_events': { ...events, appMayUpdate: ['seq'] },
          },
        }),
      ).toContain(
        'platform_controls.audit_events: the global-table list names columns the app may change, but its schema is append-only',
      );
      expect(await problemsWith({ ...SESSIONS, appMayUpdate: ['cookie_hash', 'last_seen_at', 'cookie'] })).toContain(
        "identity.sessions: the app may change column cookie, which the global-table list doesn't name",
      );
    });
  });

  describe('B1d-1: a global table names the app’s rights, and the keys other checks rest on are made', () => {
    const global = 'on a global table; it may only SELECT, INSERT (B1d-1)';

    it('fails the directory given UPDATE or DELETE, whole or on its column', async () => {
      const statements = [
        'grant update, delete on directory.orgs to agentx_app',
        'grant update (org_id) on directory.orgs to agentx_app',
      ];
      expect(await problemsAfter(statements)).toEqual([
        `column directory.orgs.org_id: agentx_app has UPDATE ${global}`,
        `table directory.orgs: agentx_app has DELETE ${global}`,
        `table directory.orgs: agentx_app has UPDATE ${global}`,
      ]);
    });

    it('fails any right on a global table that allows the app nothing', async () => {
      expect(await problemsAfter(['grant select on migrations.applied to agentx_app'])).toEqual([
        'table migrations.applied: agentx_app has SELECT on a global table; it may hold nothing on it (B1d-1)',
      ]);
    });

    it('fails a global table outside the append-only schemas that names no rights, or one twice, and one inside that names any', async () => {
      const policy: SchemaPolicy = {
        ...POLICY,
        globalTables: {
          ...POLICY.globalTables,
          'directory.orgs': { reason: 'The list', columns: ['org_id', 'anchor_shard'] },
          'migrations.applied': { ...LEDGER, appMay: ['SELECT', 'SELECT'] },
          'platform_controls.audit_head': {
            ...(POLICY.globalTables['platform_controls.audit_head'] ?? { reason: '', columns: [] }),
            // What the head is granted, so only the list is at fault.
            appMay: ['SELECT', 'INSERT', 'UPDATE'],
          },
        },
      };
      expect(await problemsAfter([], policy)).toEqual([
        "directory.orgs: the global-table list doesn't name the app's rights on it (B1d-1)",
        "migrations.applied: the global-table list names one of the app's rights twice",
        'platform_controls.audit_head: the global-table list lets the app do more than add and read, but its schema is append-only',
        'migrations.applied: the global-table list lets the app SELECT it, but the app is granted no such right',
      ]);
    });

    it("fails the app given INSERT on the operator's signatures, which its list holds to reading alone (PL-57)", async () => {
      expect(await problemsAfter(['grant insert on platform_controls.operator_signatures to agentx_app'])).toEqual([
        'table platform_controls.operator_signatures: agentx_app has INSERT on a global table; it may only SELECT (B1d-1)',
      ]);
    });

    it('fails a right the list names that the app was never granted, whole or on a column (Phase 4 gate)', async () => {
      const keysEntry = POLICY.globalTables['fake_partner.event_keys'] ?? { reason: '', columns: [] };
      const inbox = POLICY.globalTables['provider_events.inbox'] ?? { reason: '', columns: [] };
      const policy: SchemaPolicy = {
        ...POLICY,
        globalTables: {
          ...POLICY.globalTables,
          'fake_partner.event_keys': { ...keysEntry, appMay: ['SELECT', 'INSERT', 'UPDATE'] },
          'provider_events.inbox': { ...inbox, appMayUpdate: ['taken_at', 'attempts', 'org_id'] },
        },
      };
      expect(await problemsAfter([], policy)).toEqual([
        'provider_events.inbox: the global-table list lets the app change column org_id, but the app is granted no such right',
        'fake_partner.event_keys: the global-table list lets the app UPDATE it, but the app is granted no such right',
      ]);
    });

    const ORGS_KEY = 'organizations.organizations: the required foreign key to directory.orgs';

    it('fails the organisations’ key to the directory left out of the migrations', async () => {
      expect(
        await problemsAfter(['alter table organizations.organizations drop constraint organizations_org_id_fkey']),
      ).toEqual([`${ORGS_KEY} is not made by the migrations`]);
    });

    it('fails the key made NOT VALID', async () => {
      const statements = [
        'alter table organizations.organizations drop constraint organizations_org_id_fkey',
        'alter table organizations.organizations add foreign key (org_id) references directory.orgs (org_id) not valid',
      ];
      expect(await problemsAfter(statements)).toEqual([`${ORGS_KEY} is not validated`]);
    });

    it.runIf(major >= 18)('fails the key made NOT ENFORCED (Postgres 18 on)', async () => {
      const statements = [
        'alter table organizations.organizations alter constraint organizations_org_id_fkey not enforced',
      ];
      expect(await problemsAfter(statements)).toEqual([`${ORGS_KEY} is not validated`]);
    });

    it('fails the key’s column left nullable', async () => {
      const statements = [
        'alter table organizations.organizations drop constraint organizations_pkey',
        'alter table organizations.organizations alter column org_id drop not null',
      ];
      const problems = await problemsAfter(statements);
      expect(problems).toContain(`${ORGS_KEY}: column org_id may be null`);
    });

    it('fails a table the policy says stays that the migrations do not make', async () => {
      expect(await problemsAfter([], { ...POLICY, tablesThatStay: ['audit.gone', 'audit.events'] })).toEqual([
        "audit.gone: the schema policy says it stays, but the migrations don't make it",
      ]);
    });

    it('fails a key from other columns, or to another table, than the entry names', async () => {
      const entry = SCHEMA_POLICY.requiredForeignKeys[0];
      if (entry === undefined) throw new Error('The product requires the organisations’ key');
      const policy: SchemaPolicy = {
        ...POLICY,
        requiredForeignKeys: [
          { ...entry, columns: ['id'] },
          { ...entry, referencedColumns: ['id'] },
          { ...entry, references: 'migrations.applied' },
          { ...entry, table: 'idempotency.keys' },
          { ...entry, reason: ' ', columns: [], referencedColumns: [] },
        ],
      };
      const missing = `${ORGS_KEY} is not made by the migrations`;
      expect(await problemsAfter([], policy)).toEqual([
        missing,
        missing,
        'organizations.organizations: the required foreign key to migrations.applied is not made by the migrations',
        'idempotency.keys: the required foreign key to directory.orgs is not made by the migrations',
        `${ORGS_KEY} gives no reason for it`,
        missing,
      ]);
    });
  });
});
