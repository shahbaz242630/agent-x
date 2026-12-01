// A bank account's approved suppliers (5B4; renewals.ts), on its page, shown
// only for a consent that lists them: the bank pays only the suppliers it
// names, so a payment to any other waits, its money kept, until the business
// approves a new list at its bank. Every member sees how many it names of how
// many it may, which, and the lists sent before; an admin may send a new one:
// the suppliers chosen (those it names now ticked first, never more than the
// consent may name), asked (POST …/renewals) and confirmed by passkey (the
// shared step-up, whose confirm answers the bank's page: stepped-up.tsx), then
// approved at the bank in a new tab. Back from it, the admin asks Agent X how
// it ended, which asks the partner server to server (…/refresh), and each
// outcome is said plainly. A refresh with no answer keeps its idempotency key,
// so Try again is the same ask (sources.ts, decides); one decided drops it.
import { useRef, useState } from 'react';

import { api } from '../api.ts';
import { type Braked, useBrakeList } from '../brakes.ts';
import { bankPageOf, type ConsentPayees, forgetBankPage, type Renewal, renewalsAt, useRenewals } from '../renewals.ts';
import { timeText } from '../requests.ts';
import { useActing } from '../session.tsx';
import { decides, LINKING, type Source, sourceRefusal } from '../sources.ts';
import { byPasskey } from '../step-up.ts';
import { t, type TextKey } from '../text.ts';
import { BankPage } from './bank-page.tsx';
import { CancelOrSend, Said, useChange } from './change.tsx';
import { Retry } from './failed.tsx';
import { Named } from './mandate-terms.tsx';

/** Where the section is, for a link to it (a waiting payment's notice, request.tsx). */
export const BANK_APPROVAL = 'bank-approval';

/** How a refreshed renewal stands, in plain words: still at the bank, or how it ended. */
const TOLD: Readonly<Record<Renewal['status'], TextKey>> = {
  open: 'sources.link.waiting',
  linked: 'sources.renewal.linked',
  rejected: 'sources.renewal.rejected',
  expired: 'sources.renewal.expired',
  unknown: 'sources.renewal.unknown',
};

/** The suppliers read so far, which name a list's IDs, and a way to read more while there are. */
interface Suppliers {
  readonly listed: readonly Braked[];
  readonly more: (() => void) | undefined;
}

function useSuppliers(organization: string): Suppliers {
  const read = useBrakeList('suppliers', organization);
  return {
    listed: (read.data?.pages ?? []).flatMap((page) => page.listed),
    more: read.hasNextPage && !read.isFetchingNextPage ? () => void read.fetchNextPage() : undefined,
  };
}

const nameIn = (suppliers: readonly Braked[], id: string): string | undefined =>
  suppliers.find((supplier) => supplier.id === id)?.name;

/** Asking how a renewal ended, once back from the bank: its key held until the API decides. */
function useRefresh(source: Source) {
  const { organization } = useActing();
  const { busy, said, run } = useChange(sourceRefusal);
  const [told, setTold] = useState<TextKey | null>(null);
  const key = useRef<string | null>(null);
  const refresh = (renewal: Renewal) =>
    run(async () => {
      setTold(null);
      const idempotencyKey = key.current ?? crypto.randomUUID();
      key.current = idempotencyKey;
      try {
        const { status, body } = await api.write<{ readonly renewal: Renewal }>(
          `${renewalsAt(source.id)}/${encodeURIComponent(renewal.id)}/refresh`,
          { organization: organization.id, idempotencyKey },
        );
        key.current = null;
        const ended = status === 202 ? 'open' : body.renewal.status;
        if (ended !== 'open') forgetBankPage(renewal.id);
        setTold(TOLD[ended]);
      } catch (error) {
        if (decides(error)) key.current = null;
        throw error;
      }
    });
  return { busy, said, told, refresh };
}

/** Choosing the new list: those named now ticked first, the rest of the verified suppliers to tick, up to the limit. */
function Choose({
  source,
  consent,
  suppliers,
  onClose,
}: {
  readonly source: Source;
  readonly consent: ConsentPayees & { readonly limit: number };
  readonly suppliers: Suppliers;
  readonly onClose: () => void;
}) {
  const { organization } = useActing();
  const { busy, said, run } = useChange(sourceRefusal);
  const [ticked, setChosen] = useState<readonly string[]>(consent.coveredSupplierIds);
  const { limit } = consent;
  const { listed, more } = suppliers;
  // Named now but no longer verified: never ticked or offered, so the bank's list isn't refused after the passkey.
  const lapsed = listed.filter((supplier) => supplier.verified !== true && ticked.includes(supplier.id));
  const chosen = ticked.filter((id) => !lapsed.some((supplier) => supplier.id === id));
  const offered = [
    ...chosen.filter((id) => !listed.some((supplier) => supplier.id === id)).map((id) => ({ id, name: undefined })),
    ...listed.filter((supplier) => supplier.verified === true),
  ];
  const full = chosen.length >= limit;
  const send = () =>
    run(async () => {
      const sent = await byPasskey(
        renewalsAt(source.id),
        t('sources.renewal.label', { n: String(chosen.length), name: source.holderName }),
        { supplierIds: chosen },
        organization.id,
      );
      // Sent: the form is done with, whether the passkey is next or not.
      onClose();
      return sent;
    });
  return (
    <>
      <fieldset className="options">
        <legend>{t('sources.renewal.chooseTitle')}</legend>
        <p className="fine">{t('sources.renewal.chooseHint', { limit: String(limit) })}</p>
        {offered.map(({ id, name }) => (
          <label key={id} className="option">
            <input
              type="checkbox"
              checked={chosen.includes(id)}
              disabled={busy || (full && !chosen.includes(id))}
              onChange={(event) => {
                setChosen(event.target.checked ? [...chosen, id] : chosen.filter((each) => each !== id));
              }}
            />
            <span>
              <Named name={name} id={id} />
            </span>
          </label>
        ))}
        {offered.length === 0 && <p className="muted">{t('sources.renewal.noSuppliers')}</p>}
        {more !== undefined && (
          <button type="button" className="secondary" onClick={more}>
            {t('approvals.more')}
          </button>
        )}
      </fieldset>
      {lapsed.length > 0 && (
        <p className="notice">
          {t('sources.renewal.lapsed', { names: lapsed.map((supplier) => supplier.name).join(', ') })}
        </p>
      )}
      <p role="status">
        {t('sources.renewal.chosen', { n: String(chosen.length), limit: String(limit) })}{' '}
        {full && <span className="muted">{t('sources.renewal.full')}</span>}
      </p>
      <CancelOrSend
        busy={busy}
        ready={chosen.length > 0 && chosen.length <= limit}
        label={t('sources.renewal.send')}
        onCancel={onClose}
        onSend={() => void send()}
      />
      <Said said={said} />
    </>
  );
}

/** A list waiting at the bank: its page, if kept in this tab, and asking how it ended once back. */
function AtBank({
  renewal,
  busy,
  onBack,
}: {
  readonly renewal: Renewal;
  readonly busy: boolean;
  readonly onBack: () => void;
}) {
  const page = bankPageOf(renewal.id);
  return (
    <>
      <p>
        {t('sources.renewal.open', {
          n: String(renewal.supplierIds.length),
          time: timeText(renewal.createdAt),
          expires: timeText(renewal.expiresAt),
        })}
      </p>
      {page === undefined ? (
        <p className="muted">{t('sources.renewal.pageElsewhere')}</p>
      ) : (
        <BankPage url={page} bad="sources.renewal.badPage" />
      )}
      <button type="button" className="primary" disabled={busy} onClick={onBack}>
        {t('sources.link.back')}
      </button>
    </>
  );
}

/** The lists sent before, newest first, each with how it stands. */
function Sent({ renewals }: { readonly renewals: readonly Renewal[] }) {
  if (renewals.length === 0) return null;
  return (
    <>
      <h3>{t('sources.renewal.sent')}</h3>
      <ul className="list">
        {renewals.map((renewal) => (
          <li key={renewal.id} className="row">
            <span className="row-main">
              <span>{t(`sources.renewal.status.${renewal.status}`)}</span>
              <span className="muted">
                {t('sources.renewal.row', {
                  n: String(renewal.supplierIds.length),
                  time: timeText(renewal.createdAt),
                })}
              </span>
            </span>
          </li>
        ))}
      </ul>
    </>
  );
}

/** Whom the consent names now, by name where the suppliers read so far say it. */
function Covered({ ids, suppliers }: { readonly ids: readonly string[]; readonly suppliers: Suppliers }) {
  if (ids.length === 0) return <p className="muted">{t('sources.renewal.coveredUnknown')}</p>;
  return (
    <ul className="list">
      {ids.map((id) => (
        <li key={id}>
          <Named name={nameIn(suppliers.listed, id)} id={id} />
        </li>
      ))}
    </ul>
  );
}

/** What an admin may do now: send a new list, or finish the one waiting at the bank. */
function AdminPart({
  source,
  consent,
  open,
  suppliers,
}: {
  readonly source: Source;
  readonly consent: ConsentPayees & { readonly limit: number };
  readonly open: Renewal | undefined;
  readonly suppliers: Suppliers;
}) {
  const [choosing, setChoosing] = useState(false);
  const { busy, said, told, refresh } = useRefresh(source);
  return (
    <>
      {open !== undefined && <AtBank renewal={open} busy={busy} onBack={() => void refresh(open)} />}
      {told !== null && (
        <p className="notice" role="status">
          {t(told)}
        </p>
      )}
      <Said said={said} />
      {open === undefined && !choosing && (
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setChoosing(true);
          }}
        >
          {t('sources.renewal.start')}
        </button>
      )}
      {open === undefined && choosing && (
        <Choose
          source={source}
          consent={consent}
          suppliers={suppliers}
          onClose={() => {
            setChoosing(false);
          }}
        />
      )}
    </>
  );
}

/** The section, for a consent that lists its suppliers; none for one that doesn't, or none kept. */
export function BankApproval({ source }: { readonly source: Source }) {
  const { organization } = useActing();
  const read = useRenewals(source.id, organization.id);
  const suppliers = useSuppliers(organization.id);
  if (read.data === undefined) return read.isError ? <Retry onRetry={() => void read.refetch()} /> : null;
  const { consent, renewals } = read.data;
  if (consent.kind !== 'listed' || consent.limit === null) return null;
  const admin = LINKING.includes(organization.role);
  return (
    <section className="stack" id={BANK_APPROVAL} aria-labelledby="bank-approval-title">
      <h2 id="bank-approval-title">{t('sources.renewal.title')}</h2>
      <p className="muted">{t('sources.renewal.body')}</p>
      <p>{t('sources.renewal.used', { used: String(consent.used ?? 0), limit: String(consent.limit) })}</p>
      <Covered ids={consent.coveredSupplierIds} suppliers={suppliers} />
      {!admin && <p className="muted">{t('sources.renewal.viewOnly')}</p>}
      {/* An ended account's consent is gone with it: nothing to send. */}
      {admin && source.status !== 'ENDED' && (
        <AdminPart
          source={source}
          consent={{ ...consent, limit: consent.limit }}
          open={renewals.find((renewal) => renewal.status === 'open')}
          suppliers={suppliers}
        />
      )}
      <Sent renewals={renewals} />
    </section>
  );
}
