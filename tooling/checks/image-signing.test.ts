// SEC-SC-02's second half (ADR-002 Amendment E2): the image is published and
// signed only by CI's image jobs, only from main after every other check has
// passed, where the deploy check (deploy/image/verify.ts) looks, and each of
// that check's refusals is proven against the real image on every publish.
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  EXIT,
  identityOf,
  IMAGE_REPOSITORY,
  LOAD_SIGNER,
  LOGIN_SIGNER,
  type Signer,
  SIGNER_IDENTITY,
  SIGNING_WORKFLOW,
  SOURCE_REPOSITORY,
} from '../../deploy/image/verify.ts';
import { RELEASE_WORKFLOW } from '../../deploy/image/published.ts';

interface Step {
  name?: string;
  uses?: string;
  run?: string;
  if?: string;
  env?: Record<string, string>;
  with?: Record<string, string>;
}

interface Job {
  if?: string;
  needs?: string[] | string;
  permissions?: Record<string, string>;
  env?: Record<string, string>;
  steps?: Step[];
}

interface Workflow {
  jobs: Record<string, Job>;
}

const WORKFLOW_DIR = '.github/workflows';
const workflows = readdirSync(WORKFLOW_DIR)
  .filter((file) => /\.ya?ml$/.test(file))
  .map((file) => ({
    file: path.posix.join(WORKFLOW_DIR, file),
    workflow: parse(readFileSync(path.join(WORKFLOW_DIR, file), 'utf8')) as Workflow,
  }));

const ci = workflows.find(({ file }) => file === SIGNING_WORKFLOW)?.workflow;
if (ci === undefined) throw new Error(`${SIGNING_WORKFLOW} is missing`);
const jobs = ci.jobs;

const IMAGE_JOBS = ['image-publish', 'image-sbom', 'image-attest'];
const MAIN_PUSH_ONLY = "github.event_name == 'push' && github.ref == 'refs/heads/main'";

/** A workflow's jobs and steps by name, failing loudly on one that isn't there. */
function helpersFor(file: string, workflow: Workflow) {
  const job = (name: string): Job => {
    const found = workflow.jobs[name];
    if (found === undefined) throw new Error(`${file} has no job ${name}`);
    return found;
  };
  const steps = (name: string): Step[] => job(name).steps ?? [];
  const indexOf = (name: string, found: (step: Step) => boolean): number => {
    const index = steps(name).findIndex(found);
    if (index < 0) throw new Error(`${name} has no such step`);
    return index;
  };
  return { job, steps, indexOf };
}
const { job, steps, indexOf } = helpersFor(SIGNING_WORKFLOW, ci);
// The release, the prune and the check of the kept images run in a push-only workflow of their own (AZ2d).
const releasing = workflows.find(({ file }) => file === RELEASE_WORKFLOW)?.workflow;
if (releasing === undefined) throw new Error(`${RELEASE_WORKFLOW} is missing`);
const { job: releaseJob, steps: releaseSteps } = helpersFor(RELEASE_WORKFLOW, releasing);
const expecting = (code: number) => (step: Step) => step.env?.EXPECTED_EXIT === String(code);
const running = (command: string) => (step: Step) => step.run?.includes(command) === true;

describe('SEC-SC-02 the image is signed only by CI on main, and verified before deploy', () => {
  it('lets only the publishing and attesting jobs push packages or ask for a signing token, and the prune remove them', () => {
    const holding = (scope: string) =>
      workflows.flatMap(({ file, workflow }) =>
        Object.entries(workflow.jobs)
          .filter(([, candidate]) => candidate.permissions?.[scope] === 'write')
          .map(([name]) => `${file}: ${name}`),
      );
    // The prune job holds it too, to remove old versions (G4-5b): it asks for no signing token (below),
    // runs no code but ours, and never logs in to the registry, so nothing it could push would verify.
    // The load test's image and our login image are published and signed the same way by their own workflows (below).
    expect(holding('packages').sort()).toEqual([
      `${SIGNING_WORKFLOW}: image-attest`,
      `${SIGNING_WORKFLOW}: image-publish`,
      `${LOAD_SIGNER.workflow}: load-image-attest`,
      `${LOAD_SIGNER.workflow}: load-image-publish`,
      `${LOGIN_SIGNER.workflow}: login-image-attest`,
      `${LOGIN_SIGNER.workflow}: login-image-publish`,
      `${RELEASE_WORKFLOW}: image-prune`,
    ]);
    expect(
      releaseSteps('image-prune').some((step) =>
        /cosign|docker|oras|crane|curl|wget|\bgh\b/.test(`${step.uses ?? ''} ${step.run ?? ''}`),
      ),
    ).toBe(false);
    expect(releaseSteps('image-prune').filter((step) => step.run !== undefined)).toHaveLength(1);
    expect(releaseSteps('image-prune').find((step) => step.run !== undefined)?.run).toMatch(
      /^node deploy\/image\/prune\.ts prune /,
    );
    // The release job and the job-start watch ask for a token too, but Azure's (release-job.test.ts): they push
    // nothing and sign nothing, and a signature from any workflow but SIGNING_WORKFLOW fails the deploy check.
    expect(holding('id-token').sort()).toEqual(
      [
        `${SIGNING_WORKFLOW}: image-attest`,
        `${SIGNING_WORKFLOW}: image-publish`,
        '.github/workflows/job-starts.yml: watch',
        `${LOAD_SIGNER.workflow}: load-image-attest`,
        `${LOAD_SIGNER.workflow}: load-image-publish`,
        `${LOGIN_SIGNER.workflow}: login-image-attest`,
        `${LOGIN_SIGNER.workflow}: login-image-publish`,
        // AZ5: the infrastructure plan and its approved deploy, Azure's tokens too.
        `${RELEASE_WORKFLOW}: infra-deploy`,
        `${RELEASE_WORKFLOW}: infra-plan`,
        `${RELEASE_WORKFLOW}: release`,
        // PL-26: the console watch, and the weekly certificate check, as the infrastructure plan's read-only identity.
        '.github/workflows/console-watch.yml: watch',
        '.github/workflows/security-weekly.yml: certificates',
      ].sort(),
    );
    // It checks the image with the pinned cosign (release.ts), and never signs, attests or pushes one.
    expect(
      releaseSteps('release').some((step) =>
        /cosign (?:sign|attest)|cosign-installer|docker (?:push|login)/.test(`${step.uses ?? ''} ${step.run ?? ''}`),
      ),
    ).toBe(false);
  });

  it('gives every push its own run, so no merged commit is left without a signed image', () => {
    // GitHub cancels all but one waiting run in a concurrency group, whatever cancel-in-progress says.
    const { concurrency } = parse(readFileSync(SIGNING_WORKFLOW, 'utf8')) as {
      concurrency?: { group?: string; 'cancel-in-progress'?: string };
    };
    expect(concurrency?.group).toBe("ci-${{ github.event_name == 'pull_request' && github.ref || github.sha }}");
    expect(concurrency?.['cancel-in-progress']).toBe("${{ github.event_name == 'pull_request' }}");
  });

  it('runs the image jobs only on a push to main', () => {
    for (const name of IMAGE_JOBS) expect(job(name).if).toBe(MAIN_PUSH_ONLY);
  });

  it('publishes nothing until every other job on a push has passed, and releases only what it published', () => {
    // The release comes after the image jobs, waiting for them from its own workflow and releasing what they
    // published (release-job.test.ts), and the prune after the release (image-prune.test.ts).
    const others = Object.entries(jobs)
      .filter(
        ([name, candidate]) =>
          !IMAGE_JOBS.includes(name) && name !== 'image-scan' && candidate.if !== "github.event_name == 'pull_request'",
      )
      .map(([name]) => name);
    expect(others.length).toBeGreaterThanOrEqual(5);
    expect([job('image-publish').needs ?? []].flat().toSorted()).toEqual(others.toSorted());
    expect([job('image-sbom').needs ?? []].flat()).toEqual(['image-publish']);
    expect([job('image-attest').needs ?? []].flat().sort()).toEqual(['image-publish', 'image-sbom']);
    // And the infrastructure deploy a merge needs, once approved (AZ5), which waits for the same image.
    expect([releaseJob('release').needs ?? []].flat()).toEqual(['ci-image', 'infra-plan', 'infra-deploy']);
    expect([releaseJob('infra-plan').needs ?? []].flat()).toEqual(['ci-image']);
  });

  it('scans the published image by its digest, report only, in a job that can write nothing but code scanning', () => {
    expect(job('image-scan').if).toBe(MAIN_PUSH_ONLY);
    expect([job('image-scan').needs ?? []].flat()).toEqual(['image-publish']);
    // Nothing waits on it: a new advisory never holds a release back.
    expect(Object.values(jobs).filter((other) => [other.needs ?? []].flat().includes('image-scan'))).toEqual([]);
    expect(job('image-scan').permissions).toEqual({ contents: 'read', 'security-events': 'write' });
    const scan = steps('image-scan').find((step) => step.uses?.startsWith('anchore/scan-action@') === true);
    expect(scan?.with?.image).toBe('ghcr.io/shahbaz242630/agent-x@${{ needs.image-publish.outputs.digest }}');
    expect(scan?.with?.['fail-build']).toBe(false);
    expect(
      steps('image-scan').some((step) =>
        /docker login|registry-/.test(`${step.run ?? ''} ${JSON.stringify(step.with ?? {})}`),
      ),
    ).toBe(false);
  });

  it('keeps the SBOM scanner, outside code, in a job that can only read the image', () => {
    expect(job('image-sbom').permissions).toEqual({ packages: 'read' });
  });

  it('gives the scanner no registry login: the image is pulled, and the login ended, before it runs', () => {
    const pull = indexOf('image-sbom', running('docker pull'));
    const scan = indexOf('image-sbom', (step) => step.uses?.startsWith('anchore/sbom-action@') === true);
    expect(pull).toBeLessThan(scan);
    expect(steps('image-sbom')[pull]?.run).toMatch(/^trap 'docker logout ghcr\.io' EXIT\n/);
    expect(Object.keys(steps('image-sbom')[scan]?.with ?? {}).filter((input) => input.startsWith('registry-'))).toEqual(
      [],
    );
  });

  it('installs cosign 3.1.3 or later wherever it runs (GHSA-fx35-mq7g-6g98)', () => {
    const installs = workflows.flatMap(({ workflow }) =>
      Object.values(workflow.jobs).flatMap((candidate) =>
        (candidate.steps ?? []).filter((step) => step.uses?.startsWith('sigstore/cosign-installer@') === true),
      ),
    );
    // Two for the app's image, two for the load test's, two for our login image's.
    expect(installs).toHaveLength(6);
    for (const step of installs) {
      const [major = 0, minor = 0, patch = 0] = (step.with?.['cosign-release'] ?? '')
        .replace(/^v/, '')
        .split('.')
        .map(Number);
      expect(step.with?.['cosign-release']).toMatch(/^v\d+\.\d+\.\d+$/);
      expect(major * 1_000_000 + minor * 1_000 + patch).toBeGreaterThanOrEqual(3_001_003);
    }
  });

  it('publishes where the deploy check looks, signs as the identity it expects, and links the package to the repository', () => {
    expect(job('image-publish').env?.IMAGE).toBe(IMAGE_REPOSITORY);
    expect(job('image-attest').env?.IMAGE).toBe(IMAGE_REPOSITORY);
    const scan = steps('image-sbom').find((step) => step.uses?.startsWith('anchore/sbom-action@') === true);
    expect(scan?.with?.image).toBe(`${IMAGE_REPOSITORY}@\${{ needs.image-publish.outputs.digest }}`);
    expect(SIGNER_IDENTITY).toBe(`https://github.com/${SOURCE_REPOSITORY}/${SIGNING_WORKFLOW}@refs/heads/main`);
    expect(readFileSync('Dockerfile', 'utf8')).toContain(
      `org.opencontainers.image.source="https://github.com/${SOURCE_REPOSITORY}"`,
    );
  });

  it('signs and attests the image by its digest, never by a tag', () => {
    const signing = steps('image-publish').filter(running('cosign sign '));
    const attesting = steps('image-attest').filter(running('cosign attest '));
    expect(signing).toHaveLength(1);
    expect(attesting).toHaveLength(1);
    expect(signing[0]?.run).toMatch(/cosign sign --yes "\$\{IMAGE\}@\$\{DIGEST\}"$/);
    expect(signing[0]?.env?.DIGEST).toBe('${{ steps.push.outputs.digest }}');
    expect(attesting[0]?.run).toMatch(
      /cosign attest --yes --type cyclonedx --predicate "\$\{files\[0\]\}" "\$\{IMAGE\}@\$\{DIGEST\}"\n?$/,
    );
    expect(attesting[0]?.env?.DIGEST).toBe('${{ needs.image-publish.outputs.digest }}');
  });

  it('signs the digest this push uploaded, read from the local image, never from the movable tag', () => {
    const push = steps('image-publish').find((step) => step.name === 'Push');
    expect(push?.run).toContain(
      'docker image inspect "${IMAGE}:${COMMIT}" --format \'{{range .RepoDigests}}{{.}} {{end}}\'',
    );
    expect(push?.run).toContain('if [ "${#digests[@]}" -ne 1 ]; then');
    expect(push?.run).toContain('docker buildx imagetools inspect "${IMAGE}@${digest}"');
    expect(push?.run).not.toContain('imagetools inspect "${IMAGE}:${COMMIT}"');
  });

  it('tries the push three times before failing, since the registry sometimes refuses one ("unknown blob")', () => {
    const run = steps('image-publish').find((step) => step.name === 'Push')?.run ?? '';
    expect(run.match(/docker push /g)).toHaveLength(1);
    expect(run).toContain(
      'pushed=false\nfor attempt in 1 2 3; do\n  if docker push --quiet "${IMAGE}:${COMMIT}"; then\n    pushed=true\n    break\n  fi\n',
    );
    expect(run).toContain(
      `if [ "\${pushed}" != true ]; then\n  echo "::error::The image \${IMAGE}:\${COMMIT} could not be pushed to GitHub's registry in 3 tries. Nothing was released; staging is unchanged. Re-run this job; if it fails again, check GitHub's status page."\n  exit 1\nfi\n`,
    );
    expect(run.indexOf('docker push ')).toBeLessThan(run.indexOf('docker image inspect'));
  });

  it("uses the runner image's own Node, not a same-day download, in the jobs that can sign", () => {
    for (const name of ['image-publish', 'image-attest']) {
      const setupNode = steps(name).find((step) => step.uses?.startsWith('actions/setup-node@') === true);
      expect(setupNode?.with?.['check-latest']).toBe(false);
    }
  });

  it('proves each refusal against the real image, in order: unsigned, then no SBOM, then another commit', () => {
    const unsigned = indexOf('image-publish', expecting(EXIT.IMAGE_UNSIGNED));
    const sign = indexOf('image-publish', running('cosign sign '));
    const noSbom = indexOf('image-publish', expecting(EXIT.SBOM_MISSING));
    expect(unsigned).toBeLessThan(sign);
    expect(sign).toBeLessThan(noSbom);

    const attest = indexOf('image-attest', running('cosign attest '));
    const accepted = indexOf(
      'image-attest',
      (step) => running('node deploy/image/verify.ts')(step) && step.env?.EXPECTED_EXIT === undefined,
    );
    const otherCommit = indexOf('image-attest', expecting(EXIT.SIGNATURE_REFUSED));
    expect(attest).toBeLessThan(accepted);
    expect(accepted).toBeLessThan(otherCommit);
    expect(steps('image-attest')[accepted]?.env?.COMMIT).toBe('${{ github.sha }}');
    expect(steps('image-attest')[otherCommit]?.env?.COMMIT).toMatch(/^[0-9a-f]{40}$/);
  });

  it('runs every proof as the deploy check itself, with the exit code it expects', () => {
    const proofs = IMAGE_JOBS.flatMap(steps).filter((step) => step.env?.EXPECTED_EXIT !== undefined);
    expect(proofs).toHaveLength(3);
    for (const proof of proofs) {
      expect(proof.run).toContain('node deploy/image/verify.ts "${IMAGE}@${DIGEST}" "${COMMIT}" || status=$?');
      expect(proof.run).toContain('if [ "${status}" -ne "${EXPECTED_EXIT}" ]; then');
    }
  });

  it('logs out of the registry even when a step fails', () => {
    for (const name of ['image-publish', 'image-attest']) {
      expect(steps(name).at(-1)).toMatchObject({ if: 'always()', run: 'docker logout ghcr.io' });
    }
  });
});

// The load test's image (D2c, partner S153) and our build of Zitadel's login pages (ADR-003), each held to the app
// image's rules above by its own workflow.
describe.each([
  {
    what: "the load test's image",
    signer: LOAD_SIGNER,
    prefix: 'load-image',
    dockerfile: 'tooling/load/Dockerfile',
    smoke: 'k6 version',
    tag: 'COMMIT',
  },
  {
    what: 'our login image',
    signer: LOGIN_SIGNER,
    prefix: 'login-image',
    dockerfile: 'deploy/login/Dockerfile',
    smoke: 'docker image inspect "${BASE}"',
    tag: 'TAG',
  },
] satisfies { what: string; signer: Signer; prefix: string; dockerfile: string; smoke: string; tag: string }[])(
  'SEC-SC-02 $what is signed only by its workflow, from main, started by hand',
  ({ signer, prefix, dockerfile, smoke, tag }) => {
    const own = workflows.find(({ file }) => file === signer.workflow)?.workflow as
      (Workflow & { on: Record<string, unknown> }) | undefined;
    if (own === undefined) throw new Error(`${signer.workflow} is missing`);
    const { job: ownJob, steps: ownSteps, indexOf: ownIndex } = helpersFor(signer.workflow, own);
    const [publish, sbom, scan, attest] = ['publish', 'sbom', 'scan', 'attest'].map((part) => `${prefix}-${part}`) as [
      string,
      string,
      string,
      string,
    ];

    it('runs only when started by hand, and every job only from main', () => {
      expect(Object.keys(own.on)).toEqual(['workflow_dispatch']);
      expect(signer.trigger).toBe('workflow_dispatch');
      expect(Object.keys(own.jobs).sort()).toEqual([attest, publish, sbom, scan]);
      for (const candidate of Object.values(own.jobs)) expect(candidate.if).toBe("github.ref == 'refs/heads/main'");
    });

    it("publishes where the deploy check's signer looks, from its own Dockerfile", () => {
      expect(identityOf(signer)).toContain(`/${signer.workflow}@refs/heads/main`);
      for (const name of Object.keys(own.jobs)) expect(ownJob(name).env?.IMAGE).toBe(signer.repository);
      const action = ownSteps(sbom).find((step) => step.uses?.startsWith('anchore/sbom-action@') === true);
      expect(action?.with?.image).toBe(`${signer.repository}@\${{ needs.${publish}.outputs.digest }}`);
      expect(ownSteps(publish).find((step) => step.name === 'Build the image')?.run).toContain(`--file ${dockerfile}`);
    });

    it.each([
      [sbom, 'anchore/sbom-action@'],
      [scan, 'anchore/scan-action@'],
    ])('gives %s, outside code, no registry login: the image is pulled, and the login ended, first', (name, action) => {
      const pull = ownIndex(name, running('docker pull'));
      const scanner = ownIndex(name, (step) => step.uses?.startsWith(action) === true);
      expect(pull).toBeLessThan(scanner);
      expect(ownSteps(name)[pull]?.run).toMatch(/^trap 'docker logout ghcr\.io' EXIT\n/);
      expect(Object.keys(ownSteps(name)[scanner]?.with ?? {}).filter((input) => input.startsWith('registry-'))).toEqual(
        [],
      );
    });

    it('keeps the SBOM in a job that can only read, and the scan report only, waited on by nothing', () => {
      expect(ownJob(sbom).permissions).toEqual({ packages: 'read' });
      expect(ownJob(scan).permissions).toEqual({
        contents: 'read',
        packages: 'read',
        'security-events': 'write',
      });
      expect([ownJob(scan).needs ?? []].flat()).toEqual([publish]);
      const action = ownSteps(scan).find((step) => step.uses?.startsWith('anchore/scan-action@') === true);
      expect(action?.with?.image).toBe(`${signer.repository}@\${{ needs.${publish}.outputs.digest }}`);
      expect(action?.with?.['fail-build']).toBe(false);
      expect(Object.values(own.jobs).filter((other) => [other.needs ?? []].flat().includes(scan))).toEqual([]);
    });

    it('checks the built image before it pushes, and signs and attests by the digest it pushed', () => {
      const checked = ownIndex(publish, running(smoke));
      const push = ownIndex(publish, (step) => step.name === 'Push');
      expect(checked).toBeLessThan(push);
      expect(ownSteps(publish)[push]?.run).toContain(
        `docker image inspect "\${IMAGE}:\${${tag}}" --format '{{range .RepoDigests}}{{.}} {{end}}'`,
      );
      const signing = ownSteps(publish).filter(running('cosign sign '));
      expect(signing.map((step) => [step.run, step.env?.DIGEST])).toEqual([
        ['cosign sign --yes "${IMAGE}@${DIGEST}"', '${{ steps.push.outputs.digest }}'],
      ]);
      const attesting = ownSteps(attest).filter(running('cosign attest '));
      expect(attesting).toHaveLength(1);
      expect(attesting[0]?.run).toMatch(
        /cosign attest --yes --type cyclonedx --predicate "\$\{files\[0\]\}" "\$\{IMAGE\}@\$\{DIGEST\}"\n?$/,
      );
    });

    it('proves each refusal against the real image, in order: unsigned, then no SBOM, then another commit', () => {
      const unsigned = ownIndex(publish, expecting(EXIT.IMAGE_UNSIGNED));
      const sign = ownIndex(publish, running('cosign sign '));
      const noSbom = ownIndex(publish, expecting(EXIT.SBOM_MISSING));
      expect(unsigned).toBeLessThan(sign);
      expect(sign).toBeLessThan(noSbom);
      const attested = ownIndex(attest, running('cosign attest '));
      const accepted = ownIndex(
        attest,
        (step) => running('node deploy/image/verify.ts')(step) && step.env?.EXPECTED_EXIT === undefined,
      );
      const otherCommit = ownIndex(attest, expecting(EXIT.SIGNATURE_REFUSED));
      expect(attested).toBeLessThan(accepted);
      expect(accepted).toBeLessThan(otherCommit);
      expect(ownSteps(attest)[accepted]?.env?.COMMIT).toBe('${{ github.sha }}');
      expect(ownSteps(attest)[otherCommit]?.env?.COMMIT).toMatch(/^[0-9a-f]{40}$/);
      const proofs = Object.keys(own.jobs)
        .flatMap(ownSteps)
        .filter((step) => step.env?.EXPECTED_EXIT !== undefined);
      expect(proofs).toHaveLength(3);
      for (const proof of proofs) {
        expect(proof.run).toContain('node deploy/image/verify.ts "${IMAGE}@${DIGEST}" "${COMMIT}" || status=$?');
        expect(proof.run).toContain('if [ "${status}" -ne "${EXPECTED_EXIT}" ]; then');
      }
    });

    it("uses the runner's own Node where it signs, and logs out of the registry even when a step fails", () => {
      for (const name of [publish, attest]) {
        const setupNode = ownSteps(name).find((step) => step.uses?.startsWith('actions/setup-node@') === true);
        expect(setupNode?.with?.['check-latest']).toBe(false);
        expect(ownSteps(name).at(-1)).toMatchObject({ if: 'always()', run: 'docker logout ghcr.io' });
      }
    });
  },
);

// The login image's tag names the commit that signed it (deploy/azure/login-image.ts reads it back).
describe('our login image is tagged with Zitadel’s version and the commit it was built at', () => {
  const login = workflows.find(({ file }) => file === LOGIN_SIGNER.workflow)?.workflow;
  if (login === undefined) throw new Error(`${LOGIN_SIGNER.workflow} is missing`);
  const { steps: loginSteps } = helpersFor(LOGIN_SIGNER.workflow, login);

  it('builds and pushes under <version>-<commit>, and gives that line to pin only once the deploy check accepts it', () => {
    const naming = loginSteps('login-image-publish').find((step) => step.name === "Name the image's tag");
    expect(naming?.run).toContain('echo "tag=${version}-${COMMIT}" >> "${GITHUB_OUTPUT}"');
    expect(naming?.env?.COMMIT).toBe('${{ github.sha }}');
    const steps = loginSteps('login-image-attest');
    const accepted = steps.findIndex(
      (step) => running('node deploy/image/verify.ts')(step) && step.env?.EXPECTED_EXIT === undefined,
    );
    const pin = steps.findIndex((step) => step.name === 'Say what to pin');
    expect(accepted).toBeGreaterThan(-1);
    expect(pin).toBeGreaterThan(accepted);
    expect(steps[pin]?.run).toContain('echo "${IMAGE}:${TAG}@${DIGEST}"');
  });
});
