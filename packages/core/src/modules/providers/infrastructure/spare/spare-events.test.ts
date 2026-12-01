import { generateKeyPairSync } from 'node:crypto';

import { FixedClock } from '@agentx/testing';
import { describe, expect, it } from 'vitest';

import { MOST_EVENT_BYTES } from '../../domain/events.ts';
import { createSpareEvents } from './spare-events.ts';
import type { SpareFetch } from './spare-http.ts';
import { createSpareStub, STUB_API, STUB_CLIENT, STUB_ISSUER } from './spare-stub.helper.test.ts';

const CONSENT = 'con_000042';

/** The webhook check on the stub's key set, with a transaction of ours the test may name. */
function eventsOn({
  fetch,
  instructionOf,
}: { fetch?: SpareFetch; instructionOf?: (id: string) => Promise<string | undefined> } = {}) {
  const clock = new FixedClock(new Date('2026-12-01T08:00:00Z'));
  const stub = createSpareStub({
    clock,
    requestKey: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey,
    appId: 'app',
    apiKey: 'api',
  });
  const events = createSpareEvents({
    fetch: fetch ?? stub.fetch,
    clock,
    apiOrigin: STUB_API,
    clientId: STUB_CLIENT,
    issuer: STUB_ISSUER,
    callTimeoutMs: 1_000,
    instructionOf: instructionOf ?? ((id) => Promise.resolve(id === 'tx_ours' ? 'ins-1' : undefined)),
  });
  const claims = () => stub.webhookClaims({ type: 'consent.authorised', consentId: CONSENT });
  return { clock, stub, events, claims };
}

const refusedFor = (reason: string) => ({ kind: 'refused', reason });

describe("Spare's webhooks, checked before anything in them is believed (research §5)", () => {
  it('verifies a message Spare signed: its event ID the dedupe key, its type, and the consent it names', async () => {
    const { stub, events, claims } = eventsOn();
    const signed = claims();
    const { body, headers } = stub.deliver(signed);

    expect(await events.verify(body, headers)).toEqual({
      kind: 'verified',
      event: {
        partner: 'spare',
        dedupeKey: signed.jti,
        eventType: 'consent.authorised',
        reference: { kind: 'consent', consentId: CONSENT },
      },
    });
  });

  it('names our instruction where the message names a mandate transaction we know, else its consent', async () => {
    const { stub, events } = eventsOn();
    const ours = stub.deliver(
      stub.webhookClaims({
        type: 'mandate_transaction.completed',
        consentId: CONSENT,
        mandateTransactionId: 'tx_ours',
      }),
    );
    const notOurs = stub.deliver(
      stub.webhookClaims({ type: 'mandate_transaction.completed', consentId: CONSENT, mandateTransactionId: 'tx_x' }),
    );

    expect(await events.verify(ours.body, ours.headers)).toMatchObject({
      event: { reference: { kind: 'instruction', instructionId: 'ins-1' } },
    });
    expect(await events.verify(notOurs.body, notOurs.headers)).toMatchObject({
      event: { reference: { kind: 'consent', consentId: CONSENT } },
    });
  });

  it('keeps the key set five minutes, then fetches it again', async () => {
    const { clock, stub, events, claims } = eventsOn();
    const first = stub.deliver(claims());
    await events.verify(first.body, first.headers);
    const again = stub.deliver(claims());
    await events.verify(again.body, again.headers);
    expect(stub.counts.jwks).toBe(1);

    clock.advanceBy(5 * 60_000);
    const later = stub.deliver(claims());
    expect((await events.verify(later.body, later.headers)).kind).toBe('verified');
    expect(stub.counts.jwks).toBe(2);
  });

  it('fetches the key set again for a new kid after Spare rotates, at most once in ten seconds', async () => {
    const { clock, stub, events, claims } = eventsOn();
    const before = stub.deliver(claims());
    await events.verify(before.body, before.headers);

    clock.advanceBy(10_000);
    stub.rotateWebhookKey();
    const after = stub.deliver(claims());
    expect((await events.verify(after.body, after.headers)).kind).toBe('verified');
    expect(stub.counts.jwks).toBe(2);

    const forged = stub.deliver(claims(), { alg: 'ES256', typ: 'JWT', kid: 'kid_forged' });
    for (let each = 0; each < 5; each += 1)
      expect(await events.verify(forged.body, forged.headers)).toEqual(refusedFor('signature'));
    expect(stub.counts.jwks).toBe(2);
  });

  it('refuses a signature that does not hold: another key, or one byte of the body changed', async () => {
    const { stub, events, claims } = eventsOn();
    const other = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const signed = claims();
    const token = stub.signToken({ alg: 'ES256', typ: 'JWT', kid: stub.webhookKid }, signed, other);
    const headers = { 'content-type': 'application/jose' };

    expect(await events.verify(Buffer.from(token), headers)).toEqual(refusedFor('signature'));
    const { body } = stub.deliver(signed);
    const [head = '', claimsPart = '', signature = ''] = body.toString().split('.');
    const tampered = Buffer.from(
      `${head}.${Buffer.from(JSON.stringify({ ...signed, aud: 'x' })).toString('base64url')}.${signature}`,
    );
    expect(claimsPart).not.toBe('');
    expect(await events.verify(tampered, headers)).toEqual(refusedFor('signature'));
  });

  it('decides the algorithm itself: none, HS256, a missing one or a crit header are refused', async () => {
    const { stub, events, claims } = eventsOn();
    const headers = { 'content-type': 'application/jose' };
    const kid = stub.webhookKid;
    const unsigned = `${Buffer.from(JSON.stringify({ alg: 'none', kid })).toString('base64url')}.${Buffer.from(JSON.stringify(claims())).toString('base64url')}.AA`;

    expect(await events.verify(Buffer.from(unsigned), headers)).toEqual(refusedFor('signature'));
    for (const header of [
      { alg: 'HS256', kid },
      { kid },
      { alg: 'ES256', kid, crit: ['exp'] },
      { alg: 'ES256' },
      { alg: 'ES256', kid, typ: 'JOSE' },
    ]) {
      const token = stub.signToken(header, claims());
      expect(await events.verify(Buffer.from(token), headers)).toEqual(refusedFor('signature'));
    }
  });

  it('refuses a token not from Spare to us: another issuer, audience or subject', async () => {
    const { stub, events, claims } = eventsOn();

    for (const wrong of [{ iss: 'https://evil.invalid' }, { aud: 'cli_other' }, { sub: 'login' }]) {
      const { body, headers } = stub.deliver({ ...claims(), ...wrong });
      expect(await events.verify(body, headers)).toEqual(refusedFor('signature'));
    }
    const listed = stub.deliver({ ...claims(), aud: ['cli_other', STUB_CLIENT] });
    expect((await events.verify(listed.body, listed.headers)).kind).toBe('verified');
  });

  it('refuses a token out of its time: expired, issued in the future, or lasting past five minutes', async () => {
    const { clock, stub, events, claims } = eventsOn();
    const signed = stub.deliver(claims());
    clock.advanceBy(5 * 60_000 + 31_000);
    expect(await events.verify(signed.body, signed.headers)).toEqual(refusedFor('stale'));

    const now = Math.floor(clock.now().getTime() / 1000);
    for (const times of [
      { iat: now + 60, exp: now + 360 },
      { iat: now, exp: now + 3_600 },
    ]) {
      const { body, headers } = stub.deliver({ ...claims(), ...times });
      expect(await events.verify(body, headers)).toEqual(refusedFor('stale'));
    }
    const withinSkew = stub.deliver({ ...claims(), iat: now - 320, exp: now - 20 });
    expect((await events.verify(withinSkew.body, withinSkew.headers)).kind).toBe('verified');
  });

  it("refuses a signed token whose event can't be read: times missing, jti not the event's, no type, nothing named", async () => {
    const { stub, events, claims } = eventsOn();
    const base = claims();
    const forged = [
      { ...base, iat: undefined },
      { ...base, jti: 'evt_other' },
      { ...base, event: 'not an event' },
      { ...base, event: { ...base.event, type: undefined } },
      { ...base, event: { ...base.event, correlation: {} } },
      { ...base, event: { ...base.event, correlation: undefined } },
    ];

    for (const each of forged) {
      const { body, headers } = stub.deliver(each);
      expect(await events.verify(body, headers)).toEqual(refusedFor('malformed'));
    }
    const { body, headers } = stub.deliver(base);
    expect(await events.verify(body, { ...headers, 'x-spare-webhook-id': 'evt_other' })).toEqual(
      refusedFor('malformed'),
    );
    for (const claimsText of ['not json', '[1,2]']) {
      const token = stub.signToken({ alg: 'ES256', kid: stub.webhookKid }, claimsText);
      expect(await events.verify(Buffer.from(token), headers)).toEqual(refusedFor('malformed'));
    }
  });

  it('refuses a body too big, of another media type, or not a JWT at all, before reading it', async () => {
    const { stub, events, claims } = eventsOn();
    const { body, headers } = stub.deliver(claims());

    expect(await events.verify(Buffer.alloc(MOST_EVENT_BYTES + 1, 0x41), headers)).toEqual(refusedFor('malformed'));
    expect(await events.verify(body, { ...headers, 'content-type': 'application/json' })).toEqual(
      refusedFor('malformed'),
    );
    expect(await events.verify(body, { ...headers, 'content-type': ['application/jose', 'application/jose'] })).toEqual(
      refusedFor('malformed'),
    );
    expect((await events.verify(body, { ...headers, 'content-type': 'Application/JOSE; charset=utf-8' })).kind).toBe(
      'verified',
    );
    const text = body.toString();
    for (const bad of [
      text.split('.').slice(0, 2).join('.'),
      `${text}.x`,
      text.replace('.', '.+'),
      `${text.slice(0, -1)}@`,
      '',
      'a..b',
    ]) {
      expect(await events.verify(Buffer.from(bad), headers)).toEqual(refusedFor('signature'));
    }
  });

  it('refuses everything while the key set can’t be fetched, and verifies once it can', async () => {
    const { clock, stub, events, claims } = eventsOn();
    stub.failNext('network', '/webhook/jwks');
    const first = stub.deliver(claims());
    expect(await events.verify(first.body, first.headers)).toEqual(refusedFor('signature'));

    clock.advanceBy(10_000);
    const second = stub.deliver(claims());
    expect((await events.verify(second.body, second.headers)).kind).toBe('verified');
  });

  it('takes only ES256 signing keys from the key set, and ignores a set that is not one', async () => {
    const good = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = good.publicKey.export({ format: 'jwk' });
    const odd = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey.export({ format: 'jwk' });
    const sets = [
      { keys: [{ ...jwk, kid: 'k', alg: 'HS256' }] },
      { keys: [{ ...jwk, kid: 'k', use: 'enc' }] },
      { keys: [{ ...odd, kid: 'k' }] },
      { keys: [{ ...odd, crv: 'P-256', kid: 'k' }] },
      { keys: [{ ...jwk, kid: 'k', x: undefined }] },
      { keys: [{ ...jwk, kty: 'RSA', kid: 'k' }] },
      { keys: 'none' },
      'not a set',
    ];
    for (const set of sets) {
      const fetch: SpareFetch = () => Promise.resolve(new Response(JSON.stringify(set), { status: 200 }));
      const { stub, events, claims } = eventsOn({ fetch });
      const token = stub.signToken({ alg: 'ES256', kid: 'k' }, claims(), good.privateKey);
      expect(await events.verify(Buffer.from(token), { 'content-type': 'application/jose' })).toEqual(
        refusedFor('signature'),
      );
    }
    const fetch: SpareFetch = () => Promise.resolve(new Response(JSON.stringify({ keys: [{ ...jwk, kid: 'k' }] })));
    const { stub, events, claims } = eventsOn({ fetch });
    const token = stub.signToken({ alg: 'ES256', kid: 'k' }, claims(), good.privateKey);
    expect((await events.verify(Buffer.from(token), { 'content-type': 'application/jose' })).kind).toBe('verified');
    const refusedFetch: SpareFetch = () => Promise.resolve(new Response('{}', { status: 500 }));
    const down = eventsOn({ fetch: refusedFetch });
    const downToken = down.stub.signToken({ alg: 'ES256', kid: 'k' }, down.claims(), good.privateKey);
    expect(await down.events.verify(Buffer.from(downToken), { 'content-type': 'application/jose' })).toEqual(
      refusedFor('signature'),
    );
  });

  it('never throws: a record that fails to read refuses the message, which Spare sends again', async () => {
    const { stub, events } = eventsOn({ instructionOf: () => Promise.reject(new Error('the database is down')) });
    const { body, headers } = stub.deliver(
      stub.webhookClaims({ type: 'payment.completed', consentId: CONSENT, mandateTransactionId: 'tx_ours' }),
    );

    expect(await events.verify(body, headers)).toEqual(refusedFor('signature'));
  });
});
