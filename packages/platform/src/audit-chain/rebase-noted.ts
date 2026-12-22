// The note that a rebase has been warned of (AT17). Every fresh process reads the store's rebases afresh, so without one
// each start warned again of a rebase long known, and a break-in signal repeated daily is one people learn to ignore.
//
// A note is one line in a file of its own in the anchors' store, `e<epoch>/rebases-noted/<digest>`, signed with the
// `audit-anchor` key. The digest is over everything the rebase signs, its key version and its signature, so a note stands
// for one exact rebase: never another with its ID, its chain or its time. Nothing the rebase says of itself (its `at`,
// above all) is asked whether it is new. Only a process that keeps the anchors writes one, and only after its own warning
// is out, so one stopped between the two warns again at its next start: a warning may repeat, never be lost.
//
// Who could write a note early, to hide a rebase to come:
//   - the database's keys reach nothing here: the note is in the store, not the database
//   - the operator's identity can add files to the store, and holds `audit-rebase`, but not `audit-anchor`: a file it puts
//     at a note's name is no note, so the rebase is warned of, and is the alarm besides
//   - whoever holds `audit-anchor` can write anchors themselves (anchor-log.ts); nothing here guards against them
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';

import { KeyError, type KeyProvider } from '../keys/key-provider.ts';
import { encodeMessage, type Message } from '../keys/message.ts';
import { OverwriteRefused, type WriteOnceStore } from '../storage/write-once.ts';
import { isCount, MOST_FILE_BYTES, openedSmallFile, parsedJson, type Rebase, rebaseMessage } from './rebase.ts';

/**
 * How many rebases one process notes at most: the lowest cap a minute the config lets the logger hold one event's
 * warnings to (AGENTX_LOG_EVENT_CAP_PER_MINUTE), so a rebase whose warning was held back is never noted, and a flood of
 * rebases can't hide the one that matters. There are a handful in an epoch; any past this are warned of again by the
 * next process, which notes the next of them.
 */
export const MOST_NOTED = 10;

/** Where a rebase's note goes: its epoch's folder, named by the digest of the whole signed rebase. */
export const noteName = (epoch: number, rebase: Rebase): string => {
  const whole: Message = [...rebaseMessage(epoch, rebase), String(rebase.keyVersion), rebase.signature];
  return `e${String(epoch)}/rebases-noted/${createHash('sha256').update(encodeMessage(whole)).digest('hex')}`;
};

/** What a note signs: its own label and its name, which holds the epoch and the rebase's digest. */
const noteMessage = (name: string): Message => ['audit-rebase-noted', name];

/** A rebase's note: its name and its one line, signed with the `audit-anchor` key. */
export function noteFile(keys: KeyProvider, epoch: number, rebase: Rebase): { name: string; bytes: Buffer } {
  const name = noteName(epoch, rebase);
  const { signature, keyVersion } = keys.sign('audit-anchor', noteMessage(name));
  const line = JSON.stringify({ k: 'noted', name, kv: keyVersion, sig: signature.toString('base64') });
  return { name, bytes: gzipSync(`${line}\n`) };
}

/** Whether the bytes at a note's name are that note, signed with a version of `audit-anchor` this process checks with. */
async function isNote(keys: KeyProvider, name: string, bytes: Buffer): Promise<boolean> {
  const fields = parsedJson((await openedSmallFile(bytes)) ?? '');
  if (typeof fields !== 'object' || fields === null) return false;
  const { kv, sig } = fields as Record<string, unknown>;
  if (!isCount(kv) || typeof sig !== 'string') return false;
  try {
    return keys.verifySignature('audit-anchor', kv, noteMessage(name), Buffer.from(sig, 'base64'));
  } catch (error) {
    if (!(error instanceof KeyError)) throw error;
    return false;
  }
}

/**
 * What the store says of a rebase: `noted`, warned of before; `none`, no note; `invalid`, a file at the note's name that
 * is not it; `unreadable`, the store didn't answer. Only the first is a reason not to warn.
 */
type Noted = 'noted' | 'none' | 'invalid' | 'unreadable';

export interface RebaseNotes {
  /** What the store says of a rebase. Never throws: a question the store can't answer is warned of. */
  look(rebase: Rebase): Promise<Noted>;
  /** The rebase's warning is out: its note may be written, unless this process has noted as many as it may. */
  warned(rebase: Rebase): void;
  /** Writes the notes waiting. Throws as the store does; what is left is tried again next time. */
  write(): Promise<void>;
}

/** The notes in `store`. Without `writes`, they are only read: a process that keeps no anchors writes none. */
export function createRebaseNotes({
  store,
  keys,
  epoch,
  writes,
}: {
  readonly store: WriteOnceStore;
  readonly keys: KeyProvider;
  readonly epoch: number;
  readonly writes: boolean;
}): RebaseNotes {
  const waiting = new Set<Rebase>();
  let taken = 0;
  return {
    async look(rebase) {
      const name = noteName(epoch, rebase);
      try {
        const bytes = await store.getAtMost(name, MOST_FILE_BYTES);
        if (bytes === 'missing') return 'none';
        return typeof bytes !== 'string' && (await isNote(keys, name, bytes)) ? 'noted' : 'invalid';
      } catch {
        // The store away or slow: said on the warning itself, and the anchors' own read says its failure too.
        return 'unreadable';
      }
    },
    warned(rebase) {
      if (!writes || taken >= MOST_NOTED) return;
      taken += 1;
      waiting.add(rebase);
    },
    async write() {
      for (const rebase of waiting) {
        const { name, bytes } = noteFile(keys, epoch, rebase);
        try {
          await store.put(name, bytes);
        } catch (error) {
          // Taken: another copy's note, or this one's whose answer was lost. If it is neither, the next start says so.
          if (!(error instanceof OverwriteRefused)) throw error;
        }
        waiting.delete(rebase);
      }
    },
  };
}
