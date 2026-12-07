// The login pages' image apps sends (ADR-003; staging.apps.bicepparam
// zitadelLoginImage). Either Zitadel's own, pinned by digest, or our build of
// it (deploy/login/Dockerfile: Alpine's security updates, no package managers),
// published by the Login image workflow from main. Ours runs only as the app's
// image does: by digest, signed by that workflow on main at the commit its tag
// names, with its SBOM (deploy/image/verify.ts); apps checks it before anything
// is sent, and refuses it otherwise.
//
// Our tag is `<Zitadel's version>-<the commit it was built at>`, so a person
// sees which Zitadel it is and the check knows which commit signed it.
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { LOGIN_SIGNER, type Outcome, type Signer } from '../image/verify.ts';

/** Zitadel's own login image (policy.ts ZITADEL_LOGIN_IMAGES). */
const VENDOR_LOGIN_REPOSITORY = 'ghcr.io/zitadel/zitadel-login';

const APPS_PARAMS = path.join(import.meta.dirname, 'staging.apps.bicepparam');

const VENDOR = /^ghcr\.io\/zitadel\/zitadel-login:(?<version>v\d+\.\d+\.\d+)@(?<digest>sha256:[0-9a-f]{64})$/;
const OURS =
  /^ghcr\.io\/shahbaz242630\/agent-x-login:(?<version>v\d+\.\d+\.\d+)-(?<commit>[0-9a-f]{40})@(?<digest>sha256:[0-9a-f]{64})$/;

/** A pinned login image, read: whose it is, Zitadel's version, and for ours the commit that built and signed it. */
type LoginImage =
  | { readonly ours: false; readonly version: string; readonly digest: string }
  | { readonly ours: true; readonly version: string; readonly commit: string; readonly digest: string };

/** The pinned reference read, or undefined when it is neither Zitadel's own nor ours, each by tag and digest. */
export function readLoginImage(image: string): LoginImage | undefined {
  const vendor = VENDOR.exec(image)?.groups;
  if (vendor?.version !== undefined && vendor.digest !== undefined) {
    return { ours: false, version: vendor.version, digest: vendor.digest };
  }
  const ours = OURS.exec(image)?.groups;
  if (ours?.version === undefined || ours.commit === undefined || ours.digest === undefined) return undefined;
  return { ours: true, version: ours.version, commit: ours.commit, digest: ours.digest };
}

/** The login image apps sends: staging.apps.bicepparam's zitadelLoginImage, as written there. */
export function pinnedLoginImage(params: string = readFileSync(APPS_PARAMS, 'utf8')): string {
  return /^param zitadelLoginImage = '([^']+)'$/m.exec(params)?.[1] ?? '';
}

/**
 * The pinned login image checked before apps sends anything: Zitadel's own is
 * taken as pinned (a third party's, as Zitadel's server is); ours only once
 * verify.ts finds it signed by the Login image workflow on main. Throws, in
 * plain words, when it can't be sent.
 */
export function checkLoginImage(
  image: string,
  verify: (image: string, commit: string, signer: Signer) => Outcome,
  say: (line: string) => void,
): void {
  const read = readLoginImage(image);
  if (read === undefined) {
    throw new Error(
      `staging.apps.bicepparam pins the login pages as "${image}", which is neither Zitadel's own image nor our build of it, each by version and digest (${VENDOR_LOGIN_REPOSITORY}:vX.Y.Z@sha256:… or ${LOGIN_SIGNER.repository}:vX.Y.Z-<commit>@sha256:…). Nothing was deployed. Pin one of them there and in the compose stack, then run apps again.`,
    );
  }
  if (!read.ours) {
    say(`The login pages: Zitadel's own image ${read.version}, pinned by digest.`);
    return;
  }
  const byDigest = `${LOGIN_SIGNER.repository}@${read.digest}`;
  say(`The login pages: our build of Zitadel's ${read.version} (${byDigest}).`);
  say(`Checking it was signed by the Login image workflow on main at commit ${read.commit}, with its SBOM...`);
  const outcome = verify(byDigest, read.commit, LOGIN_SIGNER);
  if (!outcome.verified) {
    throw new Error(
      `The login pages' image was refused (${outcome.reason}), so nothing was deployed: ${outcome.detail}. Sign-in on staging is unchanged. If its package (${LOGIN_SIGNER.repository}) is still private, make it public in its package settings first: nothing here signs in to the registry. Otherwise pin a login image the Login image workflow built and signed on main (gh workflow run login-image.yml --ref main; its run's summary gives the line to pin), or Zitadel's own, then run apps again.`,
    );
  }
  say('Verified.');
}
