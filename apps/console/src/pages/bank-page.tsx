// The bank partner's page, which takes the admin on to their bank (a link,
// 6D4a; a new list of suppliers, 5B4): opened in a new tab so the page that
// sent them waits, and only over HTTPS, as the API itself checks.
import { isBankPage } from '../sources.ts';
import { t, type TextKey } from '../text.ts';

export function BankPage({ url, bad }: { readonly url: string; readonly bad: TextKey }) {
  return isBankPage(url) ? (
    <a className="link" href={url} target="_blank" rel="noopener noreferrer">
      {t('sources.link.open')}
    </a>
  ) : (
    <p className="notice">{t(bad)}</p>
  );
}
