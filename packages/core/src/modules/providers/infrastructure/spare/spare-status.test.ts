import { describe, expect, it } from 'vitest';

import { keptWordState } from '../../domain/kept-status-words.ts';
import { compacted, isRecord, isText, timeIn } from './spare-json.ts';
import { createMemorySpareRecords, type SpareInstructionBody } from './spare-records.ts';
import {
  accountBlocked,
  spareAvailability,
  spareNameCheck,
  sparePaymentStatus,
  spareRail,
  transactionPaymentStatus,
} from './spare-status.ts';

const ORG = 'org-a';

describe("Spare's words, read in its adapter alone", () => {
  it('reads each consent status as an availability, Spare’s own Finished as gone for good', () => {
    expect(spareAvailability('AwaitingAuthorization')).toBe('PENDING');
    expect(spareAvailability('Authorized')).toBe('ACTIVE');
    expect(spareAvailability('Suspended')).toBe('SUSPENDED');
    for (const ended of ['Rejected', 'Revoked', 'Expired', 'Consumed', 'Finished']) {
      expect(spareAvailability(ended)).toBe('UNAVAILABLE');
    }
    expect(spareAvailability('Authorised')).toBeUndefined();
    expect(spareAvailability('')).toBeUndefined();
  });

  it("reads a payment's status by the standard's five words only, each one a kept word", () => {
    for (const word of [
      'Pending',
      'AcceptedSettlementCompleted',
      'AcceptedWithoutPosting',
      'AcceptedCreditSettlementCompleted',
      'Rejected',
    ]) {
      expect(sparePaymentStatus(word)).toBe(word);
      expect(keptWordState(word)).toBeDefined();
    }
    expect(sparePaymentStatus('COMPLETED')).toBeUndefined();
    expect(sparePaymentStatus(undefined)).toBeUndefined();
  });

  it('reads a transaction with no payment yet as on its way, or a FAILED as the standard’s Rejected', () => {
    expect(transactionPaymentStatus('PENDING')).toBe('Pending');
    expect(transactionPaymentStatus('PROCESSING')).toBe('Pending');
    expect(transactionPaymentStatus('COMPLETED')).toBe('Pending');
    expect(transactionPaymentStatus('anything')).toBe('Pending');
    expect(transactionPaymentStatus('FAILED')).toBe('Rejected');
  });

  it('keeps a rail the standard names, and null for any other', () => {
    expect(spareRail('AANI')).toBe('AANI');
    expect(spareRail('FTS')).toBe('FTS');
    expect(spareRail('aani')).toBeNull();
    expect(spareRail(7)).toBeNull();
    expect(spareRail(undefined)).toBeNull();
  });

  it('maps the five name-check results onto the four, an unknown one as unavailable', () => {
    expect(spareNameCheck('MATCH')).toBe('match');
    expect(spareNameCheck('PROBABLE')).toBe('partial');
    expect(spareNameCheck('REVIEW')).toBe('partial');
    expect(spareNameCheck('NO_MATCH')).toBe('no_match');
    expect(spareNameCheck('ERROR')).toBe('unavailable');
    expect(spareNameCheck('YES')).toBe('unavailable');
    expect(spareNameCheck(undefined)).toBe('unavailable');
  });

  it('reads a blocked account whatever its case, and nothing else as blocked', () => {
    expect(accountBlocked('BLOCKED')).toBe(true);
    expect(accountBlocked(' blocked ')).toBe(true);
    expect(accountBlocked('ACTIVE')).toBe(false);
    expect(accountBlocked(undefined)).toBe(false);
  });
});

describe("reading Spare's JSON", () => {
  it('tells objects, text and times as the adapter reads them', () => {
    expect(isRecord({})).toBe(true);
    expect(isRecord([])).toBe(false);
    expect(isRecord(null)).toBe(false);
    expect(isText('a')).toBe(true);
    expect(isText('')).toBe(false);
    expect(isText('ab', 1)).toBe(false);
    expect(timeIn('2026-12-01T08:00:00Z')).toEqual(new Date('2026-12-01T08:00:00Z'));
    expect(timeIn('not a time')).toBeUndefined();
    expect(timeIn(1)).toBeUndefined();
    expect(compacted(' ae07 0331\t2345 ')).toBe('AE0703312345');
  });
});

describe("the Spare adapter's records", () => {
  const instruction: SpareInstructionBody = {
    transactionId: 'tx_1',
    paymentRequestId: 'pr_1',
    amountMinor: '100',
    currency: 'AED',
    submittedAt: '2026-12-01T08:00:00.000Z',
  };

  it("keeps the first body under a key, gives it back, and finds nothing of another organisation's", async () => {
    const records = createMemorySpareRecords();

    expect(await records.add('source', ORG, 'ref', { consentId: 'c1' })).toEqual({ consentId: 'c1' });
    expect(await records.add('source', ORG, 'ref', { consentId: 'c2' })).toEqual({ consentId: 'c1' });
    expect(await records.get('source', ORG, 'ref')).toEqual({ consentId: 'c1' });
    expect(await records.get('source', 'org-b', 'ref')).toBeUndefined();
    expect(await records.get('consent', ORG, 'ref')).toBeUndefined();
  });

  it('gives copies, so no caller holds a live record', async () => {
    const records = createMemorySpareRecords();
    const body = { consentId: 'c1' };
    await records.add('source', ORG, 'ref', body);
    body.consentId = 'changed';

    const read = await records.get('source', ORG, 'ref');
    expect(read).toEqual({ consentId: 'c1' });
  });

  it('replaces a consent, and finds an instruction by its transaction whichever organisation', async () => {
    const records = createMemorySpareRecords();
    const consent = { linkId: 'l', externalRef: 'pr', mandateId: null, status: 'Authorized', statusSeenAt: 'now' };
    await records.add('consent', ORG, 'c1', consent);
    await records.putConsent(ORG, 'c1', { ...consent, mandateId: 'm1' });
    await records.add('instruction', ORG, 'ins-1', instruction);
    await records.add('instruction', ORG, 'ins-1', { ...instruction, transactionId: 'tx_2' });

    expect((await records.get('consent', ORG, 'c1'))?.mandateId).toBe('m1');
    expect(await records.instructionOfTransaction('tx_1')).toBe('ins-1');
    expect(await records.instructionOfTransaction('tx_2')).toBeUndefined();
  });
});
