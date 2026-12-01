import { generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { decimalOf, uaeDayOf } from './spare-amounts.ts';
import { canonicalBody, detachedSignature, es256Holds, isP256Key } from './spare-signing.ts';

const pair = () => generateKeyPairSync('ec', { namedCurve: 'P-256' });

describe("Spare's canonical body (its reference serializer)", () => {
  it('sorts keys at every level as localeCompare does, case-insensitively first', () => {
    expect(canonicalBody({ b: 1, B: 2, a: { z: 1, A: 2, a: 3 } })).toBe('{"a":{"a":3,"A":2,"z":1},"b":1,"B":2}');
  });

  it('drops null and undefined properties at every level, and keeps falsy values that are values', () => {
    expect(canonicalBody({ a: null, b: undefined, c: { d: null, e: 0, f: '', g: false } })).toBe(
      '{"c":{"e":0,"f":"","g":false}}',
    );
  });

  it('keeps arrays in order, their objects canonical, their nulls kept as the reference keeps them', () => {
    expect(canonicalBody({ list: [{ y: 1, x: null }, null, [{ b: 1, a: 2 }], 'z'] })).toBe(
      '{"list":[{"y":1},null,[{"a":2,"b":1}],"z"]}',
    );
  });

  it('is one line, with no spaces added', () => {
    expect(canonicalBody({ amount: { currency: 'AED', amount: '125.50' } })).toBe(
      '{"amount":{"amount":"125.50","currency":"AED"}}',
    );
  });
});

describe("Spare's detached ES256 signature", () => {
  it('is the ES256 header, no payload, and a raw R‖S signature over header.payload that the public key verifies', () => {
    const { privateKey, publicKey } = pair();
    const canonical = canonicalBody({ mandateId: 'm1', amount: { amount: '1.00', currency: 'AED' } });

    const [header = '', payload, signature = ''] = detachedSignature(canonical, privateKey).split('.');

    expect(Buffer.from(header, 'base64url').toString()).toBe('{"alg":"ES256"}');
    expect(payload).toBe('');
    expect(Buffer.from(signature, 'base64url')).toHaveLength(64);
    const input = `${header}.${Buffer.from(canonical).toString('base64url')}`;
    expect(es256Holds(input, Buffer.from(signature, 'base64url'), publicKey)).toBe(true);
    expect(es256Holds(`${input}x`, Buffer.from(signature, 'base64url'), publicKey)).toBe(false);
    expect(es256Holds(input, Buffer.from(signature, 'base64url'), pair().publicKey)).toBe(false);
    expect(es256Holds(input, Buffer.alloc(63), publicKey)).toBe(false);
  });

  it('takes P-256 keys only, of the kind named', () => {
    const { privateKey, publicKey } = pair();
    expect(isP256Key(privateKey, 'private')).toBe(true);
    expect(isP256Key(publicKey, 'public')).toBe(true);
    expect(isP256Key(publicKey, 'private')).toBe(false);
    expect(isP256Key(generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey, 'private')).toBe(false);
    expect(isP256Key(generateKeyPairSync('ed25519').privateKey, 'private')).toBe(false);
  });
});

describe("amounts and days as Spare's wire takes them", () => {
  it('writes minor units as a two-decimal string, on the digits, never through a float', () => {
    expect(decimalOf(1n, 'AED')).toBe('0.01');
    expect(decimalOf(100n, 'AED')).toBe('1.00');
    expect(decimalOf(12_550n, 'AED')).toBe('125.50');
    expect(decimalOf(999_999_999_999_999_999n, 'AED')).toBe('9999999999999999.99');
    expect(decimalOf(900_719_925_474_099_301n, 'AED')).toBe('9007199254740993.01');
  });

  it('refuses what Spare’s form can’t say exactly: nothing, below nothing, too long, or another minor unit', () => {
    expect(decimalOf(0n, 'AED')).toBeUndefined();
    expect(decimalOf(-1n, 'AED')).toBeUndefined();
    expect(decimalOf(1_000_000_000_000_000_000n, 'AED')).toBeUndefined();
    expect(decimalOf(100n, 'JPY')).toBeUndefined();
    expect(decimalOf(100n, 'aed')).toBeUndefined();
  });

  it("gives the UAE's own day, which runs four hours ahead of UTC's", () => {
    expect(uaeDayOf(new Date('2026-12-01T19:59:59Z'))).toBe('2026-12-01');
    expect(uaeDayOf(new Date('2026-12-01T20:00:00Z'))).toBe('2026-12-02');
    expect(uaeDayOf(new Date('2026-12-31T23:00:00Z'))).toBe('2027-01-01');
    // Dubai's midnight is 20:00 UTC: a millisecond either side, and the form exactly YYYY-MM-DD.
    expect(uaeDayOf(new Date('2027-03-04T19:59:59.999Z'))).toBe('2027-03-04');
    expect(uaeDayOf(new Date('2027-03-04T20:00:00.000Z'))).toBe('2027-03-05');
    expect(uaeDayOf(new Date('2027-03-04T20:00:00.000Z'))).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });
});
