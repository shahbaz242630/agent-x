// A rebase is warned of once, across restarts, and never less than once (AT17): cold starts over one store, and every way
// a note could be missing, forged, replayed or unreadable.
import { gzipSync } from 'node:zlib';

import { createFakeWriteOnceStore, type FakeWriteOnceStore, LogCapture } from '@agentx/testing';
import { describe, expect, it } from 'vitest';

import { createKeyProvider, type KeyProvider } from '../keys/key-provider.ts';
import { byPurpose, PURPOSES } from '../keys/purposes.ts';
import { createLogger } from '../observability/index.ts';
import { signAnchor } from './anchor.ts';
import { createAnchorLog } from './anchor-log.ts';
import { noteFile, noteName } from './rebase-noted.ts';
import { type Rebase, rebaseFile, rebaseFileName, signRebase } from './rebase.ts';

const allKeys = (fill: number, version = 1): KeyProvider =>
  createKeyProvider(
    byPurpose((purpose) => ({
      current: version,
      versions: new Map([[version, Buffer.alloc(32, PURPOSES.indexOf(purpose) + fill)]]),
    })),
  );
const keys = allKeys(1);
/** What the holder of the rebase key alone has: their own idea of the `audit-anchor` key. */
const otherKeys = allKeys(60);

const ORG = '0199a0f0-0000-7000-8000-000000000001';
const START = new Date('2026-11-15T06:29:00.000Z');
const DAY = 24 * 60 * 60_000;
const NOW = new Date(START.getTime() + 30 * DAY);

const rebaseOf = (id: number, more: Partial<Omit<Rebase, 'keyVersion' | 'signature'>> = {}, epoch = 1): Rebase =>
  signRebase(keys, epoch, {
    id: `0199a0f0-0000-7000-8000-${String(id).padStart(12, '0')}`,
    chain: `organisation:${ORG}`,
    seq: 4n,
    hash: Buffer.alloc(32, 104),
    macKeyVersion: 2,
    at: START,
    reason: 'repaired',
    evidence: 'INC-2026-11-15',
    from: null,
    ...more,
  });

const stored = (fake: FakeWriteOnceStore, rebase: Rebase): void => {
  fake.files.set(rebaseFileName(1, rebase.id), rebaseFile(rebase));
};
const holding = (...rebases: readonly Rebase[]): FakeWriteOnceStore => {
  const fake = createFakeWriteOnceStore();
  for (const rebase of rebases) stored(fake, rebase);
  return fake;
};
const notesIn = (fake: FakeWriteOnceStore): string[] =>
  [...fake.files.keys()].filter((name) => name.includes('/rebases-noted/'));

/** A process started now, its memory empty. */
function started(
  fake: FakeWriteOnceStore,
  {
    notesRebases = true,
    holdingKeys = keys,
    level = 'info',
    cap = 600,
  }: { notesRebases?: boolean; holdingKeys?: KeyProvider; level?: 'info' | 'error'; cap?: number } = {},
) {
  const capture = new LogCapture();
  const log = createAnchorLog({
    store: fake.store,
    keys: holdingKeys,
    logger: createLogger({
      service: 'test',
      config: { environment: 'test', release: 'r-1', log: { level, eventCapPerMinute: cap } },
      destination: capture,
      now: () => NOW.getTime(),
    }),
    now: () => NOW,
    epoch: 1,
    alertAfterMs: DAY,
    notesRebases,
  });
  const lines = (event: string) => capture.lines().filter((line) => line.event === event);
  const warned = () => lines('audit.rebased').map((line) => line.rebaseId);
  return { log, lines, warned };
}

/** A cold start's run, as the anchor check makes one: the store read, then what moved written. What it warned of. */
async function coldStart(fake: FakeWriteOnceStore, how: Parameters<typeof started>[1] = {}) {
  const process = started(fake, how);
  await process.log.read();
  await process.log.flush();
  return process;
}

describe('a rebase is warned of once across restarts (AT17)', () => {
  it('SEC-DB-11 a known rebase is not warned of again by later cold starts, and still moves its chain', async () => {
    const known = rebaseOf(1);
    const fake = holding(known);
    const first = await coldStart(fake);
    expect(first.lines('audit.rebased')).toEqual([
      expect.objectContaining({ level: 'warn', rebaseId: known.id, orgId: ORG, moved: true, note: 'none' }),
    ]);
    expect(notesIn(fake)).toEqual([noteName(1, known)]);

    for (let start = 0; start < 3; start += 1) {
      const next = await coldStart(fake);
      expect(next.warned()).toEqual([]);
      expect(next.lines('audit.rebase_known')).toEqual([
        expect.objectContaining({ level: 'info', rebaseId: known.id, orgId: ORG, moved: true }),
      ]);
      expect(next.lines('audit.integrity_failed')).toEqual([]);
      expect(next.log.latest({ kind: 'organisation', orgId: ORG })?.seq).toBe(4n);
    }
  });

  it('SEC-DB-11 one written while every process slept is warned of at the next cold start, alone, whatever its time says', async () => {
    const known = rebaseOf(1);
    const fake = holding(known);
    await coldStart(fake);
    // Dated by whoever signs it: before the known one, the same moment, and after. Named to sort before and after it.
    const asleep = [
      rebaseOf(0, { at: new Date(START.getTime() - DAY) }),
      rebaseOf(2, { at: START, seq: 3n }),
      rebaseOf(3, { at: new Date(0) }),
      rebaseOf(4, { at: new Date(START.getTime() + DAY) }),
    ];
    for (const rebase of asleep) stored(fake, rebase);
    const next = await coldStart(fake);
    expect(next.warned()).toEqual(asleep.map(({ id }) => id));
    expect((await coldStart(fake)).warned()).toEqual([]);
  });

  it('a live process warns of a rebase that moves nothing too, once', async () => {
    const fake = holding(rebaseOf(1));
    const live = await coldStart(fake);
    const older = rebaseOf(2, { at: new Date(START.getTime() - DAY), seq: 2n });
    stored(fake, older);
    await live.log.read();
    await live.log.read();
    expect(live.lines('audit.rebased').slice(1)).toEqual([
      expect.objectContaining({ rebaseId: older.id, moved: false, anchorSeq: '4' }),
    ]);
    expect(live.log.latest({ kind: 'organisation', orgId: ORG })?.seq).toBe(4n);
  });

  it('a process stopped between its warning and the note warns again at the next start: never lost', async () => {
    const known = rebaseOf(1);
    const fake = holding(known);
    const stopped = started(fake);
    await stopped.log.read();
    expect(stopped.warned()).toEqual([known.id]);
    expect(notesIn(fake)).toEqual([]);
    expect((await coldStart(fake)).warned()).toEqual([known.id]);
    expect((await coldStart(fake)).warned()).toEqual([]);
  });

  it('no note is in the store before its warning is said', async () => {
    const fake = holding(rebaseOf(1));
    const process = started(fake);
    const warnedAtPut: number[] = [];
    fake.instead.put = (name, bytes) => {
      if (name.includes('/rebases-noted/')) warnedAtPut.push(process.warned().length);
      return fake.real.put(name, bytes);
    };
    // A write joined to the read, as the run's timer makes one while it goes on.
    await Promise.all([process.log.read(), process.log.flush()]);
    await process.log.flush();
    expect(warnedAtPut).toEqual([1]);
  });

  it('two copies starting at once both warn, and one note is kept, with no failure said', async () => {
    const known = rebaseOf(1);
    const fake = holding(known);
    const copies = [started(fake), started(fake)];
    await Promise.all(copies.map(({ log }) => log.read()));
    await Promise.all(copies.map(({ log }) => log.flush()));
    for (const copy of copies) {
      expect(copy.warned()).toEqual([known.id]);
      expect(copy.lines('audit.anchor_store_write_failed')).toEqual([]);
    }
    expect(notesIn(fake)).toHaveLength(1);
    expect((await coldStart(fake)).warned()).toEqual([]);
  });

  it('a note that could not be written is said and tried again at the next write', async () => {
    const fake = holding(rebaseOf(1));
    const process = started(fake);
    await process.log.read();
    fake.instead.put = () => Promise.reject(new Error('the store is away'));
    await process.log.flush();
    expect(process.lines('audit.anchor_store_write_failed')).toHaveLength(1);
    expect(notesIn(fake)).toEqual([]);
    delete fake.instead.put;
    await process.log.flush();
    expect(notesIn(fake)).toHaveLength(1);
    const { puts } = fake.calls;
    await process.log.flush();
    expect(fake.calls.puts).toBe(puts);
  });

  it('a log that keeps no anchors goes by the notes and writes none', async () => {
    const known = rebaseOf(1);
    const fake = holding(known);
    expect((await coldStart(fake, { notesRebases: false })).warned()).toEqual([known.id]);
    expect(notesIn(fake)).toEqual([]);
    await coldStart(fake);
    expect((await coldStart(fake, { notesRebases: false })).warned()).toEqual([]);
  });
});

describe('SEC-DB-11 a note can’t be forged, replayed or used to silence another rebase (AT17)', () => {
  const lineOf = (line: unknown): Buffer => gzipSync(`${JSON.stringify(line)}\n`);
  const fresh = rebaseOf(1);
  const NAME = noteName(1, fresh);
  const { signature, keyVersion } = keys.sign('audit-anchor', ['audit-rebase-noted', NAME]);
  const sound = { k: 'noted', name: NAME, kv: keyVersion, sig: signature.toString('base64') };
  const anchor = signAnchor(
    keys,
    { kind: 'platform' },
    { seq: 1n, hash: Buffer.alloc(32), macKeyVersion: 1 },
    START,
    1,
  );

  it('the sound line these are bent from is a note', async () => {
    const fake = holding(fresh);
    fake.files.set(NAME, lineOf(sound));
    expect((await coldStart(fake)).warned()).toEqual([]);
  });

  it.each<[string, Buffer]>([
    ['signed with a key that is not audit-anchor’s', noteFile(otherKeys, 1, fresh).bytes],
    [
      'signed with the rebase key',
      lineOf({
        ...sound,
        sig: keys.sign('audit-rebase', ['audit-rebase-noted', NAME]).signature.toString('base64'),
      }),
    ],
    ['another audit-anchor signature, an anchor’s', lineOf({ ...sound, sig: anchor.signature.toString('base64') })],
    ['the note of another rebase, copied to this name', noteFile(keys, 1, rebaseOf(2)).bytes],
    ['a key version nobody holds', lineOf({ ...sound, kv: 9 })],
    ['no key version', lineOf({ ...sound, kv: 'one' })],
    ['no signature', lineOf({ ...sound, sig: undefined })],
    ['an empty signature', lineOf({ ...sound, sig: '' })],
    ['no object', lineOf(null)],
    ['not JSON', gzipSync('noted\n')],
    ['not gzip', Buffer.from(JSON.stringify(sound))],
    ['empty', Buffer.alloc(0)],
    ['past any note’s size', Buffer.alloc(4097)],
  ])('put early, %s: the rebase is warned of at every start, and the file is the alarm', async (_what, bytes) => {
    const fake = holding(fresh);
    fake.files.set(NAME, bytes);
    for (let start = 0; start < 2; start += 1) {
      const process = await coldStart(fake);
      expect(process.lines('audit.rebased')).toEqual([
        expect.objectContaining({ rebaseId: fresh.id, note: 'invalid' }),
      ]);
      expect(process.lines('audit.integrity_failed')).toEqual([
        expect.objectContaining({ check: 'anchor_store', reason: 'rebase_note', file: NAME, orgId: ORG }),
      ]);
    }
  });

  it.each<[string, Rebase]>([
    ['seq', rebaseOf(1, { seq: 3n })],
    ['hash', rebaseOf(1, { hash: Buffer.alloc(32, 9) })],
    ['MAC key version', rebaseOf(1, { macKeyVersion: 3 })],
    ['time', rebaseOf(1, { at: new Date(START.getTime() + 1) })],
    ['reason', rebaseOf(1, { reason: 'recovered' })],
    ['evidence', rebaseOf(1, { evidence: 'INC-OTHER' })],
    ['anchor before', rebaseOf(1, { from: 9n })],
    ['chain', rebaseOf(1, { chain: 'platform' })],
  ])('a rebase under a noted one’s ID with another %s is warned of', async (_what, swapped) => {
    const fake = holding(fresh);
    await coldStart(fake);
    // The write-once store would refuse this; were its lock ever up, the note must still not cover it.
    stored(fake, swapped);
    expect((await coldStart(fake)).warned()).toEqual([swapped.id]);
  });

  it('a note names the epoch, the key version and the signature too', () => {
    const names = [
      NAME,
      noteName(2, fresh),
      noteName(1, { ...fresh, keyVersion: 2 }),
      noteName(1, { ...fresh, signature: Buffer.alloc(64) }),
    ];
    expect(new Set(names.map((name) => name.split('/').at(-1))).size).toBe(names.length);
    expect(noteName(2, fresh)).toMatch(/^e2\/rebases-noted\/[0-9a-f]{64}$/);
  });

  it('the store failing to give the note is no note: warned of, and the read goes on', async () => {
    const fake = holding(fresh);
    await coldStart(fake);
    fake.instead.getAtMost = (name, most) =>
      name === NAME ? Promise.reject(new Error('the store is away')) : fake.real.getAtMost(name, most);
    const process = await coldStart(fake);
    expect(process.lines('audit.rebased')).toEqual([expect.objectContaining({ note: 'unreadable' })]);
    expect(process.log.state()).toBe('read');
    delete fake.instead.getAtMost;
    expect((await coldStart(fake)).warned()).toEqual([]);
  });

  it('the note taken away: warned of again', async () => {
    const fake = holding(fresh);
    await coldStart(fake);
    fake.files.delete(NAME);
    expect((await coldStart(fake)).lines('audit.rebased')).toEqual([expect.objectContaining({ note: 'none' })]);
  });

  it('a note signed with the audit-anchor key before this one still stands, while the process holds it', async () => {
    const fake = holding(fresh);
    fake.files.set(NAME, noteFile(keys, 1, fresh).bytes);
    const rotated = createKeyProvider(
      byPurpose((purpose) => {
        const first = [1, Buffer.alloc(32, PURPOSES.indexOf(purpose) + 1)] as const;
        return purpose === 'audit-anchor'
          ? { current: 2, versions: new Map([first, [2, Buffer.alloc(32, 90)]]) }
          : { current: 1, versions: new Map([first]) };
      }),
    );
    const process = await coldStart(fake, { holdingKeys: rotated });
    expect(process.warned()).toEqual([]);
    expect(process.lines('audit.rebase_known')).toHaveLength(1);
  });
});

describe('SEC-DB-11 only a warning the logger wrote is noted (AT17)', () => {
  /** The lowest cap a minute the config takes (AGENTX_LOG_EVENT_CAP_PER_MINUTE). */
  const LOWEST_CAP = 10;
  const rebasesFrom = (first: number, count: number): Rebase[] =>
    Array.from({ length: count }, (_, index) => rebaseOf(first + index));

  it('a flood past the logger’s cap: those held back are not noted, and the next starts warn of them', async () => {
    const flood = rebasesFrom(1, LOWEST_CAP + 3);
    const fake = holding(...flood);
    const ids = flood.map(({ id }) => id);
    expect((await coldStart(fake, { cap: LOWEST_CAP })).warned()).toEqual(ids.slice(0, LOWEST_CAP));
    expect(notesIn(fake)).toHaveLength(LOWEST_CAP);
    expect((await coldStart(fake, { cap: LOWEST_CAP })).warned()).toEqual(ids.slice(LOWEST_CAP));
    expect((await coldStart(fake, { cap: LOWEST_CAP })).warned()).toEqual([]);
  });

  it('as many false notes as the cap can’t hold back a new rebase: it is warned of, noted and then quiet; they alarm on', async () => {
    const junked = rebasesFrom(1, LOWEST_CAP);
    const good = rebaseOf(LOWEST_CAP + 1);
    const fake = holding(...junked, good);
    for (const rebase of junked) fake.files.set(noteName(1, rebase), Buffer.from('junk'));

    const first = await coldStart(fake, { cap: LOWEST_CAP });
    expect(first.warned()[0]).toBe(good.id);
    expect(fake.files.get(noteName(1, good))).toBeDefined();
    const second = await coldStart(fake, { cap: LOWEST_CAP });
    expect(second.warned()).toEqual(junked.map(({ id }) => id));
    for (const start of [first, second]) expect(start.lines('audit.integrity_failed')).toHaveLength(LOWEST_CAP);
  });

  it('a false note’s warning is said though the list of the rebases then fails', async () => {
    const fake = holding(rebaseOf(1));
    fake.files.set(noteName(1, rebaseOf(1)), Buffer.from('junk'));
    let lists = 0;
    fake.instead.list = async (start, most, after) => {
      if (!start.endsWith('/rebases/')) return fake.real.list(start, most, after);
      lists += 1;
      if (lists > 1) throw new Error('the store is away');
      return { ...(await fake.real.list(start, most, after)), next: 'more' };
    };
    const process = started(fake);
    await process.log.read();
    expect(process.log.state()).toBe('unreadable');
    expect(process.warned()).toEqual([rebaseOf(1).id]);
  });

  it('a logger that leaves warnings out notes nothing: the first start that writes them warns', async () => {
    const known = rebaseOf(1);
    const fake = holding(known);
    await coldStart(fake, { level: 'error' });
    expect(notesIn(fake)).toEqual([]);
    expect((await coldStart(fake)).warned()).toEqual([known.id]);
  });
});
