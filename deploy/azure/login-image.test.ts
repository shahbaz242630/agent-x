// The login pages' image apps sends (login-image.ts): Zitadel's own taken as
// pinned, ours only once the deploy check finds it signed by the Login image
// workflow at the commit its tag names; anything else refused before a send.
import { describe, expect, it } from 'vitest';

import { LOGIN_SIGNER, type Outcome, type Signer } from '../image/verify.ts';
import { checkLoginImage, pinnedLoginImage, readLoginImage } from './login-image.ts';

const DIGEST = `sha256:${'c'.repeat(64)}`;
const COMMIT = 'd'.repeat(40);
const VENDOR = `ghcr.io/zitadel/zitadel-login:v4.20.8@${DIGEST}`;
const OURS = `ghcr.io/shahbaz242630/agent-x-login:v4.20.8-${COMMIT}@${DIGEST}`;

/** A deploy check that answers as told and records what it was asked. */
function recordingVerify(outcome: Outcome) {
  const asked: { image: string; commit: string; signer: Signer }[] = [];
  const verify = (image: string, commit: string, signer: Signer): Outcome => {
    asked.push({ image, commit, signer });
    return outcome;
  };
  return { asked, verify };
}

const check = (image: string, outcome: Outcome = { verified: true }) => {
  const lines: string[] = [];
  const { asked, verify } = recordingVerify(outcome);
  const result = (): void => {
    checkLoginImage(image, verify, (line) => lines.push(line));
  };
  return { asked, lines, result };
};

describe("ADR-003 the login pages run Zitadel's own image or our signed build of it", () => {
  it("reads the pin apps sends from staging's parameters, as written there", () => {
    expect(readLoginImage(pinnedLoginImage())).toBeDefined();
    expect(pinnedLoginImage(`param zitadelLoginImage = '${OURS}'\n`)).toBe(OURS);
    expect(pinnedLoginImage('param zitadelImage = "x"\n')).toBe('');
  });

  it("takes Zitadel's own as pinned, asking the deploy check nothing", () => {
    const { asked, lines, result } = check(VENDOR);
    result();
    expect(asked).toEqual([]);
    expect(lines).toEqual(["The login pages: Zitadel's own image v4.20.8, pinned by digest."]);
  });

  it('checks ours by digest against the Login image workflow, at the commit its tag names', () => {
    const { asked, lines, result } = check(OURS);
    result();
    expect(asked).toEqual([{ image: `${LOGIN_SIGNER.repository}@${DIGEST}`, commit: COMMIT, signer: LOGIN_SIGNER }]);
    expect(lines.at(-1)).toBe('Verified.');
  });

  it('refuses ours unsigned or signed by anything else, saying what to do and that nothing was sent', () => {
    const { result } = check(OURS, { verified: false, reason: 'SIGNATURE_REFUSED', detail: 'not signed by it' });
    expect(result).toThrow(
      /^The login pages' image was refused \(SIGNATURE_REFUSED\), so nothing was deployed: not signed by it\. Sign-in on staging is unchanged\. If its package \(ghcr\.io\/shahbaz242630\/agent-x-login\) is still private, make it public .*Otherwise pin a login image the Login image workflow built/,
    );
  });

  it.each([
    ['nothing pinned', ''],
    ['a tag alone', 'ghcr.io/zitadel/zitadel-login:v4.20.8'],
    ['ours without the commit', `ghcr.io/shahbaz242630/agent-x-login:v4.20.8@${DIGEST}`],
    ['another repository', `ghcr.io/shahbaz242630/agent-x-logins:v4.20.8-${COMMIT}@${DIGEST}`],
  ])('refuses %s before asking the deploy check anything', (_what, image) => {
    const { asked, result } = check(image);
    expect(result).toThrow(/which is neither Zitadel's own image nor our build of it.*Nothing was deployed\./);
    expect(asked).toEqual([]);
  });
});
