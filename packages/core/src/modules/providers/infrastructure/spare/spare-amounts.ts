// Amounts and dates as Spare's wire takes them (Phase 5 slice 5C; Spare's
// `AmountUAE`, research §3). Agent X counts money in whole minor units, a
// bigint (ADR-006); Spare takes a decimal string, `"125.50"`, matching
// `^\d{1,16}\.\d{2}$`. The conversion is done on the digits, never through a
// float, and anything the pattern refuses is refused before it is sent.
// Spare's own pages disagree on amounts (its Data Types page says integer
// minor units; `uae.json` says the decimal string), so the contract wins here
// and the question goes to Spare.
import { DEFAULT_TIME_ZONE } from '../../../../shared-kernel/index.ts';

/** Spare's amount: 1 to 16 digits, a point, then 2 (`AmountUAE`). */
const SPARE_AMOUNT = /^\d{1,16}\.\d{2}$/;

/**
 * The currencies whose minor unit is a hundredth, so two decimals say it
 * exactly. Spare's UAE payments are in dirhams; a currency with another
 * minor unit would need its own exponent, so it isn't sent at all.
 */
const HUNDREDTHS = new Set(['AED']);

/** The amount as Spare's decimal string, or undefined where it can't be sent exactly: never rounded. */
export function decimalOf(amountMinor: bigint, currency: string): string | undefined {
  if (!HUNDREDTHS.has(currency) || amountMinor < 1n) return undefined;
  const digits = amountMinor.toString().padStart(3, '0');
  const decimal = `${digits.slice(0, -2)}.${digits.slice(-2)}`;
  return SPARE_AMOUNT.test(decimal) ? decimal : undefined;
}

/** The parts of a date in the UAE: each read by its name, so no locale's order or separators matter. */
const DAY_PARTS = new Intl.DateTimeFormat('en-US', {
  timeZone: DEFAULT_TIME_ZONE,
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
});

/**
 * The calendar day `at` falls on in the UAE (`YYYY-MM-DD`): a schedule's
 * `executionDate` must be today or later at Spare, and "today" for a business
 * in Dubai is its own, not UTC's (between 20:00 and 24:00 UTC they differ).
 */
export function uaeDayOf(at: Date): string {
  const parts = Object.fromEntries(DAY_PARTS.formatToParts(at).map(({ type, value }) => [type, value])) as Record<
    'year' | 'month' | 'day',
    string
  >;
  return `${parts.year}-${parts.month}-${parts.day}`;
}
