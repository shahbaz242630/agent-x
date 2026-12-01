// Reading Spare's JSON (Phase 5 slice 5C): every answer and message is read
// field by field into what the adapter expects, never trusted as a shape.
// Anything the adapter needs that isn't there as expected makes the answer
// one it can't use: the caller throws RailUnavailable or refuses the message.

/** A JSON object (not an array, not null). */
export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The longest ID the adapter reads from Spare: its own are UUIDs or `evt_…` IDs, far shorter. */
export const MOST_ID = 200;

/** Text of 1 to `most` characters. */
export const isText = (value: unknown, most = MOST_ID): value is string =>
  typeof value === 'string' && value.length >= 1 && value.length <= most;

/** A time Spare gave as ISO 8601, or undefined where it gave none it could mean. */
export function timeIn(value: unknown): Date | undefined {
  if (typeof value !== 'string') return undefined;
  const at = new Date(value);
  return Number.isNaN(at.getTime()) ? undefined : at;
}

/** An account number written without its spaces, in capitals: how two of them are compared. */
export const compacted = (accountNumber: string): string => accountNumber.replaceAll(/\s/g, '').toUpperCase();
