// The organisation's trade licence number (5B4; the API's organization.ts,
// 5B3c), under More beside the freeze: v2.2 of the UAE Open Finance standard
// puts it on each payment to the bank. Every member reads it (GET
// /v1/organization/trade-licence); an admin sets it, held to the API's own
// check as typed, asked (POST) and confirmed by passkey (the shared step-up,
// which confirms the same number on this page once signed in again). The
// API checks again whatever is sent.
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';

import { api } from '../api.ts';
import { refusalText } from '../refusals.ts';
import { timeText } from '../requests.ts';
import { type Role, useActing } from '../session.tsx';
import { byPasskey } from '../step-up.ts';
import { t } from '../text.ts';
import { CancelOrSend, Said, useChange } from './change.tsx';
import { LineField } from './line-field.tsx';

const PATH = '/v1/organization/trade-licence';

/** Who may set it: the API's TRADE_LICENCE_ROLES. */
const SETTING: readonly Role[] = ['admin'];

/** The most characters a number may have (TRADE_LICENCE_MOST). */
const MOST = 40;
/** The API's check on a number (0125): 1 to 40 letters, digits, '-' or '/', starting with a letter or digit. */
const NUMBER = /^[A-Za-z0-9][A-Za-z0-9/-]{0,39}$/;

interface Shown {
  readonly tradeLicence: { readonly number: string; readonly setBy: string; readonly setAt: string } | null;
}

/** The refusals setting it can meet that the person can act on, in plain words; any other by its code. */
const REFUSALS = new Set(['TRADE_LICENCE_UNCHANGED', 'STEP_UP_NOT_ASKED', 'BAD_REQUEST', 'FORBIDDEN']);

const licenceRefusal = (error: unknown): string => refusalText(error, REFUSALS, 'tradeLicence.refused');

/** Setting it: the number typed, held to the API's check, then by passkey. */
function Edit({ standing, onClose }: { readonly standing: string | null; readonly onClose: () => void }) {
  const { organization } = useActing();
  const { busy, said, run } = useChange(licenceRefusal);
  const [typed, setTyped] = useState(standing ?? '');
  const number = typed.trim();
  const broken = number !== '' && !NUMBER.test(number) ? t('tradeLicence.bad') : undefined;
  const save = () =>
    run(async () => {
      const sent = await byPasskey(
        PATH,
        t('tradeLicence.label', { number }),
        { tradeLicence: number },
        organization.id,
      );
      // Sent: the form is done with, whether the passkey is next or not.
      onClose();
      return sent;
    });
  return (
    <>
      <LineField
        label={t('tradeLicence.field')}
        hint={t('tradeLicence.hint')}
        most={MOST}
        value={typed}
        onChange={setTyped}
        broken={broken}
        autoComplete="off"
        spellCheck={false}
      />
      <CancelOrSend
        busy={busy}
        ready={number !== '' && broken === undefined}
        label={t('tradeLicence.save')}
        onCancel={onClose}
        onSend={() => void save()}
      />
      <Said said={said} />
    </>
  );
}

export function TradeLicence() {
  const { organization } = useActing();
  const read = useQuery({
    queryKey: ['organization', organization.id, 'trade-licence'],
    queryFn: () => api.get<Shown>(PATH, { organization: organization.id }),
  });
  const [editing, setEditing] = useState(false);
  const may = SETTING.includes(organization.role);
  const standing = read.data?.tradeLicence ?? null;
  return (
    <section className="stack" aria-labelledby="trade-licence-title">
      <h2 id="trade-licence-title">{t('tradeLicence.title')}</h2>
      <p className="muted">{t('tradeLicence.body')}</p>
      {read.isError && <p className="notice">{t('tradeLicence.unread')}</p>}
      {read.isSuccess &&
        (standing === null ? (
          <p>{t('tradeLicence.none')}</p>
        ) : (
          <p>
            <span className="mono">{standing.number}</span>{' '}
            <span className="muted">{t('tradeLicence.setAt', { time: timeText(standing.setAt) })}</span>
          </p>
        ))}
      {!may && <p className="muted">{t('tradeLicence.viewOnly')}</p>}
      {may && read.isSuccess && !editing && (
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setEditing(true);
          }}
        >
          {t(standing === null ? 'tradeLicence.set' : 'tradeLicence.change')}
        </button>
      )}
      {may && editing && (
        <Edit
          standing={standing?.number ?? null}
          onClose={() => {
            setEditing(false);
          }}
        />
      )}
    </section>
  );
}
