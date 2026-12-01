// Phase 4 B2, Phase 5 5A (rail map §4; PRD §4.3; ADR-007 §9, §11): the
// adapter's state as Agent X reads it, and the rail's key and reference rules.
import { describe, expect, it } from 'vitest';

import { PARTNER_IDEMPOTENCY_KEY, type PaymentState, paymentStateOf, RAIL_PAYMENT_REFERENCE } from './payments.ts';

const STATES: readonly PaymentState[] = ['PROCESSING', 'SUCCEEDED', 'FAILED', 'UNKNOWN'];

describe('paymentStateOf: the adapter’s state, never a failure without proof (rail map §4)', () => {
  it.each(STATES)('takes the adapter’s %s where the partner proved no debit', (state) => {
    expect(paymentStateOf({ state, noDebitProven: true })).toBe(state);
  });

  it.each([
    ['PROCESSING', 'PROCESSING'],
    ['SUCCEEDED', 'SUCCEEDED'],
    ['UNKNOWN', 'UNKNOWN'],
    // A failure gives the money back: no adapter's map alone can decide one (ADR-007 §9, §11).
    ['FAILED', 'UNKNOWN'],
  ] as const)('reads the adapter’s %s with no proof of no debit as %s', (state, read) => {
    expect(paymentStateOf({ state, noDebitProven: false })).toBe(read);
  });
});

describe('the rail’s key and payment reference', () => {
  it('takes a UUID as its idempotency key, never one with a space or past 40 characters', () => {
    expect(PARTNER_IDEMPOTENCY_KEY.test('0199a0f0-0000-7000-8000-0000000000e1')).toBe(true);
    expect(PARTNER_IDEMPOTENCY_KEY.test('a b')).toBe(false);
    expect(PARTNER_IDEMPOTENCY_KEY.test('x'.repeat(41))).toBe(false);
    expect(PARTNER_IDEMPOTENCY_KEY.test('')).toBe(false);
  });

  it('takes 1 to 35 of its own characters as a payment reference, nothing else', () => {
    expect(RAIL_PAYMENT_REFERENCE.test("INV-1001 /?:().,'+")).toBe(true);
    expect(RAIL_PAYMENT_REFERENCE.test('x'.repeat(35))).toBe(true);
    expect(RAIL_PAYMENT_REFERENCE.test('x'.repeat(36))).toBe(false);
    expect(RAIL_PAYMENT_REFERENCE.test('INV_1001')).toBe(false);
    expect(RAIL_PAYMENT_REFERENCE.test('فاتورة')).toBe(false);
  });
});
