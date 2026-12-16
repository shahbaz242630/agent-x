// The release to staging (G4; ADR-002 "Deploying"): the one job that signs in
// to Azure as CI's identity. What keeps it narrow is held here: it runs only on
// a push to main, in a workflow nothing else starts (AZ2d), after CI's image of
// the commit is published and attested, in GitHub's `staging` environment
// (the only subject Azure trusts, and only main may use it), one at a time,
// with no permission but reading the code and asking for Azure's token, and
// with nothing of Azure's printed. It releases (G4-4c): the image checked, the
// migration run, then the API updated and waited for (deploy/azure/release.ts).
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import { ATTEST_JOB, DIGEST_ARTIFACT, RELEASE_WORKFLOW } from '../../deploy/image/published.ts';
import { SIGNING_WORKFLOW } from '../../deploy/image/verify.ts';

interface Step {
  id?: string;
  name?: string;
  uses?: string;
  run?: string;
  if?: string;
  env?: Record<string, string>;
  with?: Record<string, unknown>;
}

interface Job {
  name?: string;
  if?: string;
  needs?: string[] | string;
  'runs-on'?: string;
  'timeout-minutes'?: number;
  environment?: unknown;
  concurrency?: unknown;
  permissions?: Record<string, string>;
  outputs?: Record<string, string>;
  env?: Record<string, string>;
  steps?: Step[];
}

const WORKFLOW_DIR = '.github/workflows';
const workflows = readdirSync(WORKFLOW_DIR)
  .filter((file) => /\.ya?ml$/.test(file))
  .map((file) => ({
    file: path.posix.join(WORKFLOW_DIR, file),
    text: readFileSync(path.join(WORKFLOW_DIR, file), 'utf8'),
  }))
  .map(({ file, text }) => ({ file, text, jobs: (parse(text) as { jobs: Record<string, Job> }).jobs }));

const releaseFile = workflows.find(({ file }) => file === RELEASE_WORKFLOW);
if (releaseFile === undefined) throw new Error(`${RELEASE_WORKFLOW} is missing`);
const release = releaseFile.jobs.release;
if (release === undefined) throw new Error(`${RELEASE_WORKFLOW} has no release job`);
const steps = release.steps ?? [];
const ciImage = releaseFile.jobs['ci-image'];
if (ciImage === undefined) throw new Error(`${RELEASE_WORKFLOW} has no ci-image job`);
const ci = workflows.find(({ file }) => file === SIGNING_WORKFLOW);
if (ci === undefined) throw new Error(`${SIGNING_WORKFLOW} is missing`);

const AZURE_LOGIN = /^azure\/login@[0-9a-f]{40}$/;

/** The job-start watch (Carry-Forward S175), the one other job that signs in to Azure. */
const WATCH_WORKFLOW = '.github/workflows/job-starts.yml';

/** The console watch (PL-26), which signs in as the infrastructure plan's read-only identity. */
const CONSOLE_WATCH_WORKFLOW = '.github/workflows/console-watch.yml';

/** The weekly sweep, whose certificate check signs in as that identity too. */
const WEEKLY_WORKFLOW = '.github/workflows/security-weekly.yml';

/** Each Azure sign-in's three IDs, secrets of the job's environment: a variable in a step's env is printed in the public log (S68). */
const AZURE_IDS = ['AZURE_CLIENT_ID', 'AZURE_SUBSCRIPTION_ID', 'AZURE_TENANT_ID'];

describe('the release job', () => {
  it('is, with the infrastructure plan and deploy (AZ5), the only job anywhere that names an environment or signs in to Azure but the two watches', () => {
    const naming = workflows.flatMap(({ file, jobs }) =>
      Object.entries(jobs)
        .filter(([, job]) => job.environment !== undefined)
        .map(([name]) => `${file}: ${name}`),
    );
    expect(naming).toEqual([
      `${CONSOLE_WATCH_WORKFLOW}: watch`,
      `${RELEASE_WORKFLOW}: release`,
      `${RELEASE_WORKFLOW}: infra-plan`,
      `${RELEASE_WORKFLOW}: infra-deploy`,
      `${WEEKLY_WORKFLOW}: certificates`,
    ]);
    const signingIn = workflows.flatMap(({ file, jobs }) =>
      Object.entries(jobs)
        .filter(([, job]) => (job.steps ?? []).some((step) => step.uses?.startsWith('azure/') === true))
        .map(([name]) => `${file}: ${name}`),
    );
    expect(signingIn.toSorted()).toEqual(
      [
        `${CONSOLE_WATCH_WORKFLOW}: watch`,
        `${WATCH_WORKFLOW}: watch`,
        `${RELEASE_WORKFLOW}: infra-deploy`,
        `${RELEASE_WORKFLOW}: infra-plan`,
        `${RELEASE_WORKFLOW}: release`,
        `${WEEKLY_WORKFLOW}: certificates`,
      ].toSorted(),
    );
  });

  it.each([
    [CONSOLE_WATCH_WORKFLOW, 'watch', 'node deploy/azure/console-watch.ts'],
    [WEEKLY_WORKFLOW, 'certificates', 'node deploy/azure/certificate-watch.ts'],
  ])('lets %s %s only read, on main, in staging-whatif, as the plan does', (file, name, command) => {
    const job = workflows.find((each) => each.file === file)?.jobs[name];
    if (job === undefined) throw new Error(`${file} has no ${name} job`);
    expect(job.if).toBe("github.ref == 'refs/heads/main'");
    expect(job.environment).toBe('staging-whatif');
    expect(job.permissions).toEqual({ contents: 'read', 'id-token': 'write' });
    const runs = (job.steps ?? []).flatMap((step) => (step.run === undefined ? [] : [step.run.trim()]));
    // realAz needs the pinned Bicep compiler before any az call (the console watch's first run failed without it, S207).
    expect(runs.filter((run) => run.startsWith('node '))).toEqual(['node tooling/bicep/install.ts', command]);
    expect(runs.at(-1)).toBe('az account clear');
  });

  it('runs only on a push to main, after CI’s image is published and attested, in the staging environment', () => {
    // A workflow that runs on nothing but a push to main, so it may read the environment's secrets (AZ2d).
    expect((parse(releaseFile.text) as { on: unknown }).on).toEqual({ push: { branches: ['main'] } });
    // After the infrastructure deploy (AZ5): only once it went or wasn't needed; a plan that failed skips it.
    expect(release.if).toBe(
      "!cancelled() && github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.ci-image.result == 'success' && (needs.infra-deploy.result == 'success' || needs.infra-deploy.result == 'skipped')",
    );
    expect([release.needs ?? []].flat()).toEqual(['ci-image', 'infra-plan', 'infra-deploy']);
    // Azure trusts a job in this environment, which only main may use (the handoff: read back S23).
    expect(release.environment).toBe('staging');
  });

  it('runs one release at a time and never cancels one that has started', () => {
    expect(release.concurrency).toEqual({ group: 'release-staging', 'cancel-in-progress': false });
  });

  it('may read the code, ask for Azure’s token and read GitHub’s deployments, and nothing else', () => {
    // deployments: read, for the last release GitHub recorded (AZ2c), which an Azure sign-in can't touch.
    expect(release.permissions).toEqual({ contents: 'read', 'id-token': 'write', deployments: 'read' });
  });

  it('is started by nothing that runs code a pull request controls with the trusted context', () => {
    // pull_request_target, workflow_run and issue_comment run on main's ref with its secrets and environments.
    for (const { file, text } of workflows) {
      expect({ file, trigger: /\b(?:pull_request_target|workflow_run|issue_comment)\b/.test(text) }).toEqual({
        file,
        trigger: false,
      });
    }
  });

  it('checks out the whole history without keeping credentials, and masks the three IDs before signing in', () => {
    const [checkout] = steps;
    expect(checkout?.with).toEqual({ 'persist-credentials': false, 'fetch-depth': 0 });
    const masking = steps.findIndex((step) => step.run?.includes('::add-mask::') === true);
    const signingIn = steps.findIndex((step) => AZURE_LOGIN.test(step.uses ?? ''));
    expect(masking).toBeGreaterThan(0);
    expect(signingIn).toBeGreaterThan(masking);
    expect(steps[masking]?.env).toEqual({
      AZURE_CLIENT_ID: '${{ secrets.AZURE_CLIENT_ID }}',
      AZURE_TENANT_ID: '${{ secrets.AZURE_TENANT_ID }}',
      AZURE_SUBSCRIPTION_ID: '${{ secrets.AZURE_SUBSCRIPTION_ID }}',
    });
  });

  it('signs in by OIDC alone, with the environment’s three IDs and no stored credential', () => {
    const logins = steps.filter((step) => step.uses?.startsWith('azure/login@') === true);
    expect(logins).toHaveLength(1);
    expect(logins[0]?.uses).toMatch(AZURE_LOGIN);
    expect(logins[0]?.with).toEqual({
      'client-id': '${{ secrets.AZURE_CLIENT_ID }}',
      'tenant-id': '${{ secrets.AZURE_TENANT_ID }}',
      'subscription-id': '${{ secrets.AZURE_SUBSCRIPTION_ID }}',
    });
    // No stored credential: a client secret or certificate would be one to leak. The job's only secrets are the
    // three pins, given to the release step alone (below), and its three Azure IDs, secrets so the public log never
    // prints them (S68).
    const named = [...JSON.stringify(release).matchAll(/secrets\.([A-Z0-9_]+)/g)].map((match) => match[1]);
    expect([...new Set(named)].toSorted()).toEqual([
      'AGENTX_APP_HOST_SHA256',
      'AGENTX_AUTH_HOST_SHA256',
      'AGENTX_OIDC_CLIENT_ID_SHA256',
      ...AZURE_IDS,
    ]);
    expect(JSON.stringify(release)).not.toMatch(/\bvars\./);
  });

  it('releases the commit it runs for, with the digest CI’s image job left, the three pins, and signs out whatever happens', () => {
    const releaseSteps = steps.filter((step) => step.run?.startsWith('node deploy/azure/release.ts ') === true);
    expect(releaseSteps).toEqual([
      {
        name: 'Release this commit to staging',
        env: {
          COMMIT: '${{ github.sha }}',
          DIGEST: '${{ needs.ci-image.outputs.digest }}',
          AGENTX_DEPLOYMENTS_TOKEN: '${{ github.token }}',
          // Each pin by the name release.ts reads it by (PINS); an empty one is held to shape alone.
          AGENTX_AUTH_HOST_SHA256: '${{ secrets.AGENTX_AUTH_HOST_SHA256 }}',
          AGENTX_APP_HOST_SHA256: '${{ secrets.AGENTX_APP_HOST_SHA256 }}',
          AGENTX_OIDC_CLIENT_ID_SHA256: '${{ secrets.AGENTX_OIDC_CLIENT_ID_SHA256 }}',
        },
        run: 'node deploy/azure/release.ts release "${COMMIT}" "${DIGEST}"',
      },
    ]);
    expect(steps.at(-1)).toMatchObject({ if: 'always()', run: 'az account clear' });
  });

  it('has the pinned Bicep and cosign in hand, and signs in just before it releases, its token fresh', () => {
    const at = (found: (step: Step) => boolean): number => steps.findIndex(found);
    const bicep = at((step) => step.run === 'node tooling/bicep/install.ts');
    const cosign = at((step) => step.run === 'node tooling/cosign/install.ts');
    const signingIn = at((step) => AZURE_LOGIN.test(step.uses ?? ''));
    const releasing = at((step) => step.run?.startsWith('node deploy/azure/release.ts release ') === true);
    expect(bicep).toBeGreaterThan(0);
    expect(cosign).toBeGreaterThan(0);
    expect(Math.max(bicep, cosign)).toBeLessThan(signingIn);
    expect(releasing).toBe(signingIn + 1);
  });

  it('has an end past every wait of the release, within the sign-in token’s life', () => {
    expect(release['timeout-minutes']).toBe(60);
  });
});

// AZ2d: the release can't `need` CI's image jobs from a workflow of its own, so
// a first job waits for them (deploy/image/published.ts) and hands on the
// digest CI's last image job left, once every check of that run had passed.
describe('the wait for CI’s image', () => {
  const waitSteps = ciImage.steps ?? [];
  const ciJobs = ci.jobs;

  it('runs only on a push to main, can only read, and has an end past the wait’s own', () => {
    expect(ciImage.if).toBe("github.event_name == 'push' && github.ref == 'refs/heads/main'");
    expect(ciImage.permissions).toEqual({ contents: 'read', actions: 'read' });
    expect(ciImage.environment).toBeUndefined();
    expect(ciImage['timeout-minutes']).toBe(160);
    expect(JSON.stringify(ciImage)).not.toMatch(/secrets\./);
  });

  it('waits for CI’s run of this commit, then downloads the digest from that run alone and checks its shape', () => {
    expect(waitSteps.map((step) => step.uses?.replace(/@.*/, '') ?? 'run')).toEqual([
      'actions/checkout',
      'actions/setup-node',
      'run',
      'actions/download-artifact',
      'run',
    ]);
    expect(waitSteps[0]?.with).toEqual({ 'persist-credentials': false });
    expect(waitSteps[2]).toMatchObject({
      id: 'ci',
      env: { COMMIT: '${{ github.sha }}', AGENTX_ACTIONS_TOKEN: '${{ github.token }}' },
      run: 'node deploy/image/published.ts "${COMMIT}"',
    });
    expect(waitSteps[3]?.with).toEqual({
      name: DIGEST_ARTIFACT,
      path: DIGEST_ARTIFACT,
      'run-id': '${{ steps.ci.outputs.run-id }}',
      'github-token': '${{ github.token }}',
    });
    expect(waitSteps[4]?.run).toContain(`digest="$(cat ${DIGEST_ARTIFACT}/digest)"`);
    expect(waitSteps[4]?.run).toContain('if ! [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then');
    expect(ciImage.outputs).toEqual({ digest: '${{ steps.digest.outputs.digest }}' });
  });

  it('reads the digest CI’s last image job leaves, as its last step before logging out, once every check has passed', () => {
    const attest = ciJobs['image-attest'];
    expect(attest?.name).toBe(ATTEST_JOB);
    const attestSteps = attest?.steps ?? [];
    const upload = attestSteps.findIndex((step) => step.uses?.startsWith('actions/upload-artifact@') === true);
    expect(attestSteps[upload]?.with).toEqual({
      name: DIGEST_ARTIFACT,
      path: `${DIGEST_ARTIFACT}/digest`,
      'if-no-files-found': 'error',
      'retention-days': 30,
    });
    expect(attestSteps[upload - 1]).toEqual({
      name: 'Hand the digest to the release',
      env: { DIGEST: '${{ needs.image-publish.outputs.digest }}' },
      run: `mkdir -p ${DIGEST_ARTIFACT}\necho "\${DIGEST}" > ${DIGEST_ARTIFACT}/digest\n`,
    });
    expect(upload).toBe(attestSteps.length - 2);
    // Every check of the image comes before it.
    const lastCheck = attestSteps.findLastIndex((step) => step.run?.includes('node deploy/image/verify.ts') === true);
    expect(lastCheck).toBeLessThan(upload - 1);
  });

  it('leaves CI with no release, prune or job in an environment: they live in the release workflow alone', () => {
    for (const name of ['release', 'image-prune', 'image-kept-verify']) expect(ciJobs[name]).toBeUndefined();
    expect(Object.keys(releaseFile.jobs)).toEqual([
      'ci-image',
      'release',
      'image-prune',
      'image-kept-verify',
      'infra-plan',
      'infra-deploy',
      'release-landed',
    ]);
  });
});

// The job-start watch (S175): a scheduled read of every job's recent runs, as
// its own read-only identity. Held as narrow as the release: main alone (Azure
// trusts main's own subject for it, never CI's environment's), in no GitHub
// environment, its IDs repository secrets, and with nothing but reading the
// code and asking for Azure's token.
describe('the job-start watch', () => {
  const found = workflows.find(({ file }) => file === WATCH_WORKFLOW);
  const text = found?.text ?? '';
  const watch = found?.jobs.watch ?? {};
  const watchSteps = watch.steps ?? [];
  const on = (parse(text) as { on: unknown }).on;

  it('runs every half hour and by hand, on main alone, in no environment, one at a time', () => {
    expect(on).toEqual({ schedule: [{ cron: '7,37 * * * *' }], workflow_dispatch: null });
    expect(watch.if).toBe("github.ref == 'refs/heads/main'");
    // No environment: it never stands in CI's `staging` subject, and creates no deployment (the smoke test's trigger).
    expect(watch.environment).toBeUndefined();
    expect((parse(text) as { concurrency: unknown }).concurrency).toEqual({
      group: 'job-starts-staging',
      'cancel-in-progress': false,
    });
    expect(watch['timeout-minutes']).toBe(15);
  });

  it('may read the code, ask for Azure’s token and read GitHub’s deployments, and nothing else; its only secrets are its three IDs', () => {
    expect(watch.permissions).toEqual({ contents: 'read', 'id-token': 'write', deployments: 'read' });
    const named = [...text.matchAll(/secrets\.([A-Z_]+)/g)].map((match) => match[1]);
    expect([...new Set(named)].sort()).toEqual([
      'AZURE_WATCH_CLIENT_ID',
      'AZURE_WATCH_SUBSCRIPTION_ID',
      'AZURE_WATCH_TENANT_ID',
    ]);
    // A variable in a step's env is printed in the public log.
    expect(text).not.toMatch(/\bvars\./);
  });

  it('signs in as its own identity, the IDs masked first, and only reads; then signs out whatever happens', () => {
    const at = (match: (step: Step) => boolean): number => watchSteps.findIndex(match);
    const masking = at((step) => step.run?.includes('::add-mask::') === true);
    const bicep = at((step) => step.run === 'node tooling/bicep/install.ts');
    const signingIn = at((step) => AZURE_LOGIN.test(step.uses ?? ''));
    expect(watchSteps[0]?.with).toEqual({ 'persist-credentials': false, 'fetch-depth': 0 });
    expect(watchSteps[masking]?.env).toEqual({
      CLIENT: '${{ secrets.AZURE_WATCH_CLIENT_ID }}',
      TENANT: '${{ secrets.AZURE_WATCH_TENANT_ID }}',
      SUBSCRIPTION: '${{ secrets.AZURE_WATCH_SUBSCRIPTION_ID }}',
    });
    expect(masking).toBeGreaterThan(0);
    expect(bicep).toBeGreaterThan(masking);
    expect(signingIn).toBeGreaterThan(bicep);
    expect(watchSteps.filter((step) => step.uses?.startsWith('azure/login@') === true)).toHaveLength(1);
    expect(watchSteps[signingIn]?.with).toEqual({
      'client-id': '${{ secrets.AZURE_WATCH_CLIENT_ID }}',
      'tenant-id': '${{ secrets.AZURE_WATCH_TENANT_ID }}',
      'subscription-id': '${{ secrets.AZURE_WATCH_SUBSCRIPTION_ID }}',
    });
    expect(watchSteps[signingIn + 1]).toEqual({
      name: 'Check every job run of the last six hours',
      env: { AGENTX_DEPLOYMENTS_TOKEN: '${{ github.token }}' },
      run: 'node deploy/azure/job-starts.ts',
    });
    expect(watchSteps.at(-1)).toMatchObject({ if: 'always()', run: 'az account clear' });
    // The release identity's ID is never named here: the watch signs in as itself alone.
    expect(text).not.toMatch(/AZURE_CLIENT_ID/);
  });
});

// AZ5 (decision 40): the infrastructure deploy a merge needs, planned by a
// read-only identity in `staging-whatif`, sent only after the partner's Approve
// in `staging-infra` by an identity Azure trusts only there (deployers.bicep).
// Both environments are main's alone; a pull request's run reaches neither.
describe('the infrastructure plan and its approved deploy', () => {
  const infraPlan = releaseFile.jobs['infra-plan'];
  const infraDeploy = releaseFile.jobs['infra-deploy'];
  if (infraPlan === undefined || infraDeploy === undefined) throw new Error(`${RELEASE_WORKFLOW} has no infra jobs`);
  const planSteps = infraPlan.steps ?? [];
  const deploySteps = infraDeploy.steps ?? [];
  /**
   * The five answers to deploy.ts's prompts (infra.ts ANSWER_VARIABLES), and the add-a-passkey page's host (SA6), which
   * apps reads from the shell and, missing, turns the page off (as CI's apps did on 7 Dec, S234): each from the
   * environment's secret of its name.
   */
  const ANSWERS = [
    'AGENTX_AZURE_ALERT_EMAIL',
    'AGENTX_AZURE_AUTH_HOST',
    'AGENTX_AZURE_APP_HOST',
    'AGENTX_AZURE_ZITADEL_ADMIN_EMAIL',
    'AGENTX_AZURE_API_OIDC_CLIENT_ID',
    'AGENTX_AZURE_ADD_PASSKEY_HOST',
  ];
  const answersEnv = Object.fromEntries(ANSWERS.map((name) => [name, `\${{ secrets.${name} }}`]));
  const LOGIN = {
    'client-id': '${{ secrets.AZURE_CLIENT_ID }}',
    'tenant-id': '${{ secrets.AZURE_TENANT_ID }}',
    'subscription-id': '${{ secrets.AZURE_SUBSCRIPTION_ID }}',
  };

  it('plans on a push to main alone, after CI’s image, in staging-whatif, reading the code and asking Azure’s token', () => {
    expect(infraPlan.if).toBe("github.event_name == 'push' && github.ref == 'refs/heads/main'");
    expect(infraPlan.needs).toEqual(['ci-image']);
    expect(infraPlan.environment).toBe('staging-whatif');
    expect(infraPlan.permissions).toEqual({ contents: 'read', 'id-token': 'write' });
    expect(infraPlan.outputs).toEqual({
      plan: '${{ steps.plan.outputs.plan }}',
      needed: '${{ steps.plan.outputs.needed }}',
    });
  });

  it('deploys only a plan that needs it, once approved in staging-infra, one at a time, never cancelled part-way', () => {
    expect(infraDeploy.if).toBe("needs.infra-plan.outputs.needed == 'true'");
    expect(infraDeploy.needs).toEqual(['ci-image', 'infra-plan']);
    expect(infraDeploy.environment).toBe('staging-infra');
    expect(infraDeploy.concurrency).toEqual(release.concurrency);
    expect(infraDeploy.permissions).toEqual({ contents: 'read', 'id-token': 'write' });
    expect(infraDeploy['timeout-minutes']).toBe(120);
  });

  it('checks out the history without credentials, masks the IDs, signs in by OIDC alone and signs out whatever happens', () => {
    for (const steps of [planSteps, deploySteps]) {
      expect(steps[0]?.with).toEqual({ 'persist-credentials': false, 'fetch-depth': 0 });
      const masking = steps.findIndex((step) => step.run?.includes('::add-mask::') === true);
      const firstLogin = steps.findIndex((step) => AZURE_LOGIN.test(step.uses ?? ''));
      expect(masking).toBeGreaterThan(0);
      expect(firstLogin).toBeGreaterThan(masking);
      for (const login of steps.filter((step) => step.uses?.startsWith('azure/login@') === true)) {
        expect(login.uses).toMatch(AZURE_LOGIN);
        expect(login.with).toEqual(LOGIN);
      }
      expect(steps.at(-1)).toMatchObject({ if: 'always()', run: 'az account clear' });
    }
  });

  it('names no secret but the five answers, each in the step that runs infra.ts, never the job’s environment, and its three IDs', () => {
    for (const job of [infraPlan, infraDeploy]) {
      const named = [...JSON.stringify(job).matchAll(/secrets\.([A-Z0-9_]+)/g)].map((match) => match[1]);
      expect([...new Set(named)].toSorted()).toEqual([...ANSWERS, ...AZURE_IDS].toSorted());
      expect(JSON.stringify(job)).not.toMatch(/\bvars\./);
    }
    expect(JSON.stringify(infraDeploy.env ?? {})).not.toMatch(/secrets\./);
    expect(planSteps.filter((step) => step.env?.AGENTX_AZURE_AUTH_HOST !== undefined)).toEqual([
      {
        name: 'Plan the infrastructure deploy this merge needs',
        id: 'plan',
        env: {
          COMMIT: '${{ github.sha }}',
          DIGEST: '${{ needs.ci-image.outputs.digest }}',
          ...answersEnv,
          GH_TOKEN: '${{ github.token }}',
        },
        run: 'node deploy/azure/infra.ts plan "${COMMIT}" "${DIGEST}"',
      },
    ]);
    // The foundation's GitHub-ranges check signs in, as the plan's does: anonymous, it shares the runner's limit (403, S233).
    expect(
      deploySteps.filter((step) => step.env?.AGENTX_AZURE_AUTH_HOST !== undefined).map((step) => step.env),
    ).toEqual([{ ...answersEnv, GH_TOKEN: '${{ github.token }}' }, answersEnv, answersEnv]);
  });

  it('runs each planned step in order, each just after its own sign-in, and the set-up job after apps', () => {
    const planned = (step: string) => `contains(fromJSON(needs.infra-plan.outputs.plan).steps, '${step}')`;
    const runs = deploySteps.filter((step) => step.run?.startsWith('node deploy/azure/') === true);
    expect(runs.map((step) => [step.if, step.run])).toEqual([
      [planned('foundation'), 'node deploy/azure/infra.ts deploy foundation "${COMMIT}"'],
      [planned('secrets'), 'node deploy/azure/infra.ts deploy secrets "${COMMIT}"'],
      [planned('apps'), 'node deploy/azure/infra.ts deploy apps "${COMMIT}"'],
      [planned('db-setup'), 'node deploy/azure/jobs.ts run db-setup'],
    ]);
    for (const step of runs) {
      const before = deploySteps[deploySteps.indexOf(step) - 1];
      expect(before?.uses).toMatch(AZURE_LOGIN);
      expect(before?.if).toBe(step.if);
    }
    expect(infraDeploy.env).toEqual({ COMMIT: '${{ github.sha }}', PLAN: '${{ needs.infra-plan.outputs.plan }}' });
  });
});

// Review S190: the approved deploy shares the release's concurrency group, where GitHub cancels an older waiting
// job grey; the run's last job says whether staging got the merge, red when it is main's newest and didn't.
describe('the run’s last word, whether staging got this merge', () => {
  const landed = releaseFile.jobs['release-landed'];
  if (landed === undefined) throw new Error(`${RELEASE_WORKFLOW} has no release-landed job`);

  it('runs after everything, whatever happened, on a push to main, reading the code alone', () => {
    expect(landed.if).toBe("always() && github.event_name == 'push' && github.ref == 'refs/heads/main'");
    expect(landed.needs).toEqual(['ci-image', 'infra-plan', 'infra-deploy', 'release']);
    expect(landed.permissions).toEqual({ contents: 'read' });
    expect(landed.environment).toBeUndefined();
    expect(JSON.stringify(landed)).not.toMatch(/secrets\.|vars\./);
    expect(landed.steps?.at(-1)).toEqual({
      name: 'Say whether staging got this merge',
      env: {
        COMMIT: '${{ github.sha }}',
        RESULT: '${{ needs.release.result }}',
        AGENTX_ACTIONS_TOKEN: '${{ github.token }}',
      },
      run: 'node deploy/azure/landed.ts "${COMMIT}" "${RESULT}"',
    });
  });
});
