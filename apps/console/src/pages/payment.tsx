// One payment's page (6C1): everything the team is shown of it, with its
// history newest first, downloadable as the API gave it (CO6: the trail
// downloadable). An UNKNOWN payment can be marked failed by two admins once
// their bank has confirmed in writing it never accepted it (decision 38;
// payment-marks.ts in the API): one proposes with the bank's reference, a
// second confirms the proposal, and any admin may withdraw it. Each step is
// confirmed in the API's own words (`mark_failed`, the invoice could be paid
// twice) or, to withdraw, the console's, then by passkey (the shared step-up).
// The buttons show for an admin only; the API checks again whatever is pressed.
// LP11: the same steps mark it paid instead, once the bank has confirmed in
// writing that the money left, naming the payment partner's own ID for it
// (the one the payment shows, where it shows one), confirmed in `mark_paid`'s
// words: its supplier is emailed only once the bank's own records agree.
import { Link } from '@tanstack/react-router';
import { useState } from 'react';

import { ApiError, isMissing } from '../api.ts';
import { Confirm } from '../confirm.tsx';
import { saveJson } from '../download.ts';
import {
  addCaseReference,
  caseRefusal,
  EVIDENCE_MOST,
  EVIDENCE_REFERENCE,
  MARK_FAILED_CONFIRMED,
  MARK_PAID_CONFIRMED,
  markRefusal,
  MOST_CASE_REFERENCES,
  PARTNER_MOST,
  PARTNER_REFERENCE,
  type PaymentDetails,
  type Proposal,
  type TimelineEntry,
  usePayment,
} from '../payments.ts';
import { amountText, timeText } from '../requests.ts';
import { useActing } from '../session.tsx';
import { type Asked, ask, askFirst, changeAt, mustStepUp } from '../step-up.ts';
import { t } from '../text.ts';
import { Said, useChange } from './change.tsx';
import { Loading, NotShown } from './failed.tsx';
import { LineField } from './line-field.tsx';

/** A fact shown only when the API has one (the partner's reference, the bank's word, a reject code). */
function Maybe({ label, value }: { readonly label: string; readonly value: string | null }) {
  return value === null ? null : (
    <>
      <dt>{label}</dt>
      <dd className="mono">{value}</dd>
    </>
  );
}

function Facts({ payment }: { readonly payment: PaymentDetails }) {
  return (
    <dl className="facts">
      <dt>{t('payments.supplier')}</dt>
      <dd>
        {payment.supplier.name} <span className="mono">{payment.supplier.id}</span>
      </dd>
      <dt>{t('request.bankReference')}</dt>
      <dd className="mono">{payment.bankReference}</dd>
      <Maybe label={t('payments.partnerReference')} value={payment.partnerReference} />
      <Maybe label={t('payments.bankStatus')} value={payment.bankStatus} />
      <Maybe label={t('payments.rejectCode')} value={payment.rejectCode} />
      {payment.block !== null && (
        <>
          <dt>{t('payments.blockLabel')}</dt>
          <dd>{t(`payments.block.${payment.block}`)}</dd>
        </>
      )}
      <dt>{t('payments.handedOff')}</dt>
      <dd>{timeText(payment.createdAt)}</dd>
      <dt>{t('request.changed')}</dt>
      <dd>{timeText(payment.changedAt)}</dd>
      <dt>{t('payments.request')}</dt>
      <dd>
        <Link to="/approvals/$id" params={{ id: payment.spendRequestId }} className="mono">
          {payment.spendRequestId}
        </Link>
      </dd>
      <dt>{t('payments.id')}</dt>
      <dd className="mono">{payment.id}</dd>
    </dl>
  );
}

function Event({ entry }: { readonly entry: TimelineEntry }) {
  const said = [timeText(entry.at)];
  if (entry.status !== null) said.push(t(`payments.status.${entry.status}`));
  return (
    <li className="row">
      <span className="row-main">
        <span className="mono">{entry.what}</span>
        <span className="muted">{said.join(' · ')}</span>
        <span className="muted">
          {t(`payments.by.${entry.by.type}`)} <span className="mono">{entry.by.id}</span>
          {entry.via !== null && (
            <>
              {' · '}
              {t('payments.via', { via: entry.via })}
            </>
          )}
        </span>
        {entry.evidenceRef !== null && (
          <span className="muted">
            {t('payments.evidence')} <span className="mono">{entry.evidenceRef}</span>
          </span>
        )}
        {entry.caseRef !== null && (
          <span className="muted">
            {t('payments.caseRef')} <span className="mono">{entry.caseRef}</span>
          </span>
        )}
        {entry.bankStatus !== null && (
          <span className="muted">
            {t('payments.bankSaid')} <span className="mono">{entry.bankStatus}</span>
            {entry.rejectCode !== null && (
              <>
                {' · '}
                {t('payments.bankReason')} <span className="mono">{entry.rejectCode}</span>
              </>
            )}
          </span>
        )}
      </span>
    </li>
  );
}

/** Its history, newest first (the API gives it oldest first), saying when older events were left out. */
function History({ payment }: { readonly payment: PaymentDetails }) {
  return (
    <section className="stack" aria-labelledby="history-title">
      <h2 id="history-title">{t('payments.history')}</h2>
      <ol className="rows">
        {payment.timeline.toReversed().map((entry, at) => (
          // Two events may share their time: their place in the history, never reordered while shown, tells them apart.
          <Event key={`${entry.at}-${String(at)}`} entry={entry} />
        ))}
      </ol>
      {payment.earlier && <p className="muted">{t('payments.earlier')}</p>}
      <button
        type="button"
        className="secondary"
        onClick={() => {
          // CO6: the trail downloadable, as the API answered it, named by the payment's ID.
          saveJson(`payment-${payment.id}.json`, payment);
        }}
      >
        {t('payments.download')}
      </button>
    </section>
  );
}

/** What's open over the page: a step's confirm, an approve's with the proposal its ask answered. */
type Open =
  | { readonly kind: 'none' }
  | { readonly kind: 'propose' }
  | { readonly kind: 'withdraw' }
  | { readonly kind: 'approve'; readonly proposal: Proposal; readonly stepUp: Asked['stepUp'] };

const NONE: Open = { kind: 'none' };

function Proposed({ proposal, mine }: { readonly proposal: Proposal; readonly mine: boolean }) {
  return (
    <dl className="facts">
      <dt>{t('payments.proposedBy')}</dt>
      <dd>
        <span className="mono">{proposal.proposedBy}</span>
        {mine && ` ${t('payments.you')}`}
      </dd>
      <dt>{t('payments.proposedAt')}</dt>
      <dd>{timeText(proposal.proposedAt)}</dd>
      <dt>{t('payments.markWhat')}</dt>
      <dd>{t(proposal.marks === 'SUCCEEDED' ? 'payments.markPaid' : 'payments.markFailed')}</dd>
      <dt>{t('payments.evidence')}</dt>
      <dd className="mono">{proposal.evidenceRef}</dd>
      {proposal.partnerRef !== null && (
        <>
          <dt>{t('payments.partnerReference')}</dt>
          <dd className="mono">{proposal.partnerRef}</dd>
        </>
      )}
    </dl>
  );
}

/** Each mark's own: the address its steps go to, the words each admin confirms, and the choice that confirms them. */
const MARKS = {
  failed: { path: 'failure-proposal', statement: 'mark_failed', confirmed: MARK_FAILED_CONFIRMED, key: '' },
  paid: { path: 'paid-proposal', statement: 'mark_paid', confirmed: MARK_PAID_CONFIRMED, key: 'Paid' },
} as const;
type MarkKind = keyof typeof MARKS;

/** Marking an UNKNOWN payment failed or paid: from when, the proposal open if any, and each admin's step. */
function MarkFailed({ payment }: { readonly payment: PaymentDetails }) {
  const { organization, session } = useActing();
  const { busy, said, run } = useChange((error) => markRefusal(error, 'approve'));
  const [open, setOpen] = useState<Open>(NONE);
  const [chosen, setChosen] = useState<MarkKind>('failed');
  const [reference, setReference] = useState('');
  const [partnerRef, setPartnerRef] = useState(payment.partnerReference ?? '');
  const [broken, setBroken] = useState<'evidence' | 'partner' | null>(null);
  const mark = payment.markFailed;
  if (mark === null || organization.role !== 'admin') return null;
  const me = session.userId.toLowerCase();
  const names = { amount: amountText(payment.amountMinor, payment.currency), supplier: payment.supplier.name };
  const proposal = mark.openProposal;
  // An open proposal's own kind decides every step after it; with none open, the kind the admin chose.
  const kind: MarkKind = proposal === null ? chosen : proposal.marks === 'SUCCEEDED' ? 'paid' : 'failed';
  const { statement, confirmed, key } = MARKS[kind];
  const path = `/v1/payments/${encodeURIComponent(payment.id)}/${MARKS[kind].path}`;
  const change = (step: 'propose' | 'approve' | 'withdraw', body: Readonly<Record<string, unknown>>) =>
    changeAt(
      step === 'propose' ? path : `${path}/${step}`,
      t(`payments.${step}${key}Label`, names),
      body,
      organization.id,
    );
  const close = () => {
    setOpen(NONE);
  };
  // Each step's done is said on its way back from the passkey (stepped-up.tsx): none here.
  const sending = (step: 'propose' | 'approve' | 'withdraw') => ({
    after: close,
    refusal: (error: unknown) => markRefusal(error, step),
  });
  // Each step's ask only asks: answered with no passkey asked, nothing was proposed, confirmed or withdrawn (mustStepUp).
  // The reference and the consequence are asked with; the version of the words shown goes with the confirm (CO3).
  const refs =
    kind === 'paid'
      ? { evidenceRef: reference.trim(), partnerRef: partnerRef.trim() }
      : { evidenceRef: reference.trim() };
  const propose = (statementVersion?: number) =>
    run(() => mustStepUp(ask(change('propose', { ...refs, confirmed }), { statementVersion })), sending('propose'));
  // Asked first, as its answer names the proposal confirmed: shown with the words before the passkey.
  const approve = () =>
    run(async () => {
      const asked = await askFirst(change('approve', { confirmed }));
      if ('done' in asked) throw new ApiError(200, 'STEP_UP_NOT_ASKED');
      const { proposal } = asked.answer as { readonly proposal: Proposal };
      setOpen({ kind: 'approve', proposal, stepUp: asked.stepUp });
      return 'held';
    }, sending('approve'));
  const withdraw = () => run(() => mustStepUp(ask(change('withdraw', {}))), sending('withdraw'));
  const markable = Date.now() > new Date(mark.markableFrom).getTime();

  let step;
  if (proposal !== null) {
    step = (
      <>
        <p>{t(`payments.proposal${key}Open`)}</p>
        <Proposed proposal={proposal} mine={proposal.proposedBy === me} />
        <div className="decide">
          <button
            type="button"
            className="secondary"
            disabled={busy}
            onClick={() => {
              setOpen({ kind: 'withdraw' });
            }}
          >
            {t('payments.withdraw')}
          </button>
          <button type="button" className="primary" disabled={busy} onClick={() => void approve()}>
            {t(`payments.approve${key}`)}
          </button>
        </div>
      </>
    );
  } else if (markable) {
    step = (
      <>
        <fieldset className="stack">
          <legend>{t('payments.markWhat')}</legend>
          {(['failed', 'paid'] as const).map((each) => (
            <label key={each}>
              <input
                type="radio"
                name="mark-kind"
                value={each}
                checked={chosen === each}
                onChange={() => {
                  setChosen(each);
                  setBroken(null);
                }}
              />{' '}
              {t(each === 'paid' ? 'payments.markPaid' : 'payments.markFailed')}
            </label>
          ))}
        </fieldset>
        <LineField
          label={t(`payments.evidence${key}Label`)}
          hint={t('payments.evidenceHint')}
          most={EVIDENCE_MOST}
          value={reference}
          onChange={(value) => {
            setReference(value);
            setBroken(null);
          }}
          broken={broken === 'evidence' ? t('payments.evidenceBroken') : undefined}
        />
        {kind === 'paid' && (
          <LineField
            label={t('payments.partnerRefLabel')}
            hint={t('payments.partnerRefHint')}
            most={PARTNER_MOST}
            value={partnerRef}
            onChange={(value) => {
              setPartnerRef(value);
              setBroken(null);
            }}
            broken={broken === 'partner' ? t('payments.partnerRefBroken') : undefined}
          />
        )}
        <button
          type="button"
          className="primary"
          disabled={busy}
          onClick={() => {
            // Checked here by the API's own rules before anything is sent: a reference it would refuse is said in place.
            if (!EVIDENCE_REFERENCE.test(reference.trim())) setBroken('evidence');
            else if (kind === 'paid' && !PARTNER_REFERENCE.test(partnerRef.trim())) setBroken('partner');
            else setOpen({ kind: 'propose' });
          }}
        >
          {t(`payments.propose${key}`)}
        </button>
      </>
    );
  } else {
    step = <p className="muted">{t('payments.markableFrom', { time: timeText(mark.markableFrom) })}</p>;
  }

  return (
    <section className="stack" aria-labelledby="mark-title">
      <h2 id="mark-title">{t('payments.markTitle')}</h2>
      <p className="muted">{t('payments.markIntro')}</p>
      {step}
      <Said said={said} />
      {open.kind === 'propose' && (
        <Confirm
          statement={statement}
          title={t(`payments.propose${key}Title`)}
          confirmLabel={t('brakes.passkeyConfirm')}
          busy={busy}
          onCancel={close}
          onConfirm={(_choice, version) => void propose(version)}
        >
          <p className="amount">{t(`payments.propose${key}Label`, names)}</p>
          <p>
            {t('payments.evidence')} <span className="mono">{reference.trim()}</span>
          </p>
          {kind === 'paid' && (
            <p>
              {t('payments.partnerReference')} <span className="mono">{partnerRef.trim()}</span>
            </p>
          )}
        </Confirm>
      )}
      {open.kind === 'approve' && (
        <Confirm
          statement={statement}
          title={t(`payments.approve${key}Title`)}
          confirmLabel={t('brakes.passkeyConfirm')}
          busy={busy}
          onCancel={close}
          onConfirm={(_choice, statementVersion) =>
            void run(() => Promise.resolve(open.stepUp(undefined, { statementVersion })), sending('approve'))
          }
        >
          <p className="amount">{t(`payments.approve${key}Label`, names)}</p>
          <Proposed proposal={open.proposal} mine={open.proposal.proposedBy === me} />
        </Confirm>
      )}
      {open.kind === 'withdraw' && (
        <Confirm
          text={t('payments.withdrawText')}
          title={t('payments.withdrawTitle')}
          confirmLabel={t('brakes.passkeyConfirm')}
          busy={busy}
          onCancel={close}
          onConfirm={() => void withdraw()}
        >
          <p className="amount">{t(`payments.withdraw${key}Label`, names)}</p>
        </Confirm>
      )}
    </section>
  );
}

/**
 * The payment partner's case references for a refund or dispute (5E2, LP9): shown to every member; an admin adds one,
 * checked by the API's own rule, then confirmed (Rule Book §1.9). A note: nothing about the payment changes.
 */
function CaseReferences({ payment }: { readonly payment: PaymentDetails }) {
  const { organization } = useActing();
  const { busy, said, run } = useChange(caseRefusal);
  const [reference, setReference] = useState('');
  const [broken, setBroken] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const admin = organization.role === 'admin';
  if (!admin && payment.caseRefs.length === 0) return null;
  const close = () => {
    setConfirming(false);
  };
  const add = () =>
    run(() => addCaseReference(payment.id, reference.trim(), organization.id), {
      after: () => {
        close();
        setReference('');
      },
      done: t('payments.caseAdded'),
    });
  const full = payment.caseRefs.length >= MOST_CASE_REFERENCES;
  return (
    <section className="stack" aria-labelledby="cases-title">
      <h2 id="cases-title">{t('payments.casesTitle')}</h2>
      {payment.caseRefs.length === 0 ? (
        <p className="muted">{t('payments.casesNone')}</p>
      ) : (
        <ul className="list">
          {payment.caseRefs.map((one, at) => (
            // The same reference may be added twice: its place keeps each apart.
            <li key={`${one}-${String(at)}`} className="mono">
              {one}
            </li>
          ))}
        </ul>
      )}
      {admin && !full && (
        <>
          <LineField
            label={t('payments.caseLabel')}
            hint={t('payments.caseHint')}
            most={EVIDENCE_MOST}
            value={reference}
            onChange={(value) => {
              setReference(value);
              setBroken(false);
            }}
            broken={broken ? t('payments.caseRefused.badReference') : undefined}
          />
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={() => {
              // Checked here by the API's own rule before anything is sent: a reference it would refuse is said in place.
              if (EVIDENCE_REFERENCE.test(reference.trim())) setConfirming(true);
              else setBroken(true);
            }}
          >
            {t('payments.caseAdd')}
          </button>
        </>
      )}
      {admin && full && <p className="muted">{t('payments.casesFull')}</p>}
      <Said said={said} />
      {confirming && (
        <Confirm
          text={t('payments.caseConfirmText')}
          title={t('payments.caseConfirmTitle')}
          confirmLabel={t('payments.caseAdd')}
          busy={busy}
          onCancel={close}
          onConfirm={() => void add()}
        >
          <p>
            {t('payments.caseRef')} <span className="mono">{reference.trim()}</span>
          </p>
        </Confirm>
      )}
    </section>
  );
}

export function PaymentPage({ id }: { readonly id: string }) {
  const { organization } = useActing();
  const payment = usePayment(id, organization.id);
  const back = (
    <Link to="/payments" className="back">
      {t('payments.back')}
    </Link>
  );
  const missing = isMissing(id, payment.error);
  if (missing || payment.isError) {
    return (
      <NotShown
        back={back}
        missing={missing}
        error={payment.error}
        notFound={t('payments.notFound')}
        integrity={t('payments.integrity')}
        onRetry={() => void payment.refetch()}
      />
    );
  }
  if (payment.isPending) return <Loading />;
  const shown = payment.data;
  return (
    <section className="stack request">
      {back}
      <span className="kicker">{t(`payments.status.${shown.status}`)}</span>
      <h1 className="amount big">{amountText(shown.amountMinor, shown.currency)}</h1>
      {shown.contradicted && <p className="notice">{t('payments.why.contradicted')}</p>}
      {shown.status === 'UNKNOWN' && <p className="notice">{t('payments.why.unknown')}</p>}
      {shown.remittanceHeld && <p className="notice">{t('payments.why.remittanceHeld')}</p>}
      <Facts payment={shown} />
      <MarkFailed payment={shown} />
      <CaseReferences payment={shown} />
      <History payment={shown} />
    </section>
  );
}
