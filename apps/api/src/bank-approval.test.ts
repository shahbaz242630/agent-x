// Phase 5 slice 5B3c: when an answer reads its request's notices (withNotices),
// with a stand-in for the read itself. A request still headed to the bank,
// INSTRUCTION_READY among them, is read; one ended or handed off is not. A
// read that fails leaves the notices out with a plain-English warning, never
// the answer. What the read finds in the database is bank-approval.db.test.ts.
import type { SpendRequestStatus } from '@agentx/core/modules/spend-requests';
import { LogCapture, testLogger } from '@agentx/testing';
import { describe, expect, it } from 'vitest';

import { type NoticeReading, withNotices } from './bank-approval.ts';

const ORG = '0199a0f0-0000-7000-8000-000000005b40';
const REQUEST = '0199a0f0-0000-7000-8000-000000005b41';
const CORRELATION = '0199a0f0-0000-7000-8000-000000005b42';

/** A reading whose transaction answers `read` (or fails with it), counting the transactions it opens. */
function reading(read: () => Promise<unknown>) {
  const capture = new LogCapture();
  let opened = 0;
  const notices: NoticeReading = {
    inOrganisation: <T>() => {
      opened += 1;
      return read() as Promise<T>;
    },
    logger: testLogger(capture),
  };
  return { notices, capture, opened: () => opened };
}

const found = (status: SpendRequestStatus) => ({
  outcome: 'found' as const,
  request: { id: REQUEST, status, supplierId: ORG, fundingSourceId: ORG },
});

const noticesOf = (notices: NoticeReading, status: SpendRequestStatus) =>
  withNotices(notices, ORG, CORRELATION, found(status), ({ request }) => request);

describe('withNotices (5B3c)', () => {
  it.each(['APPROVAL_REQUIRED', 'APPROVED', 'INSTRUCTION_READY'] as const)(
    'reads the notices of one %s, still headed to the bank',
    async (status) => {
      const { notices, opened } = reading(() => Promise.resolve(['PAYEE_NEEDS_BANK_APPROVAL']));

      expect(await noticesOf(notices, status)).toMatchObject({ notices: ['PAYEE_NEEDS_BANK_APPROVAL'] });
      expect(opened()).toBe(1);
    },
  );

  it.each(['DENIED', 'CANCELLED', 'EXPIRED', 'HANDED_OFF', 'VALIDATING'] as const)(
    'reads nothing for one %s: none',
    async (status) => {
      const { notices, opened } = reading(() => Promise.reject(new Error('not to be read')));

      expect(await noticesOf(notices, status)).toMatchObject({ notices: [] });
      expect(opened()).toBe(0);
    },
  );

  it('answers a refusal as it is, reading nothing', async () => {
    const { notices, opened } = reading(() => Promise.reject(new Error('not to be read')));
    const refusal = { outcome: 'refused', status: 404, code: 'NOT_FOUND' } as const;

    expect(await withNotices(notices, ORG, CORRELATION, refusal, () => found('APPROVED').request)).toEqual(refusal);
    expect(opened()).toBe(0);
  });

  it('answers what was decided or read without them when their read fails, with a warning', async () => {
    const { notices, capture } = reading(() => Promise.reject(new Error('canceling statement due to lock timeout')));

    expect(await noticesOf(notices, 'APPROVED')).toEqual({ ...found('APPROVED'), notices: [] });
    expect(capture.lines()).toEqual([
      expect.objectContaining({
        level: 'warn',
        event: 'spend_request.notices_unread',
        orgId: ORG,
        correlationId: CORRELATION,
        requestId: REQUEST,
      }),
    ]);
  });
});
