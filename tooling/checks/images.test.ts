// SEC-SC-02: every container image the repository names is pinned by digest,
// so a changed image can't slip in under the same tag, and carries a version
// tag, so a human can see what it is. The compose stack's Postgres is the same
// image the database tests run on, and its Node is the image the app is built
// on, so one weekly bump moves them together.
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import { readLoginImage } from '../../deploy/azure/login-image.ts';
import { SCANNER_IMAGES } from '../dast/scan.ts';
import { POSTGRES_IMAGES } from '../test-db/postgres-images.ts';

const COMPOSE_FILE = 'deploy/compose/compose.yaml';
const DOCKERFILE = 'Dockerfile';
/** The load test's image (D2c), built only when a run is near (.github/workflows/load-image.yml). */
const LOAD_DOCKERFILE = 'tooling/load/Dockerfile';
/** Our build of Zitadel's login pages (.github/workflows/login-image.yml). */
const LOGIN_DOCKERFILE = 'deploy/login/Dockerfile';

/** `name:tag@sha256:<64 hex>`, with a registry and path allowed in the name. */
const PINNED = /^(?<name>[a-z0-9][a-z0-9._/-]*):(?<tag>[A-Za-z0-9][A-Za-z0-9._-]*)@sha256:(?<digest>[0-9a-f]{64})$/g;

/** Why an image reference is not acceptable, or nothing. */
export function imageProblems(images: readonly string[]): string[] {
  return images.flatMap((image) => {
    const tag = [...image.matchAll(PINNED)][0]?.groups?.tag;
    if (tag === undefined) return [`${image}: not written as name:tag@sha256:<64 hex digits>`];
    if (tag === 'latest' || !/[0-9]/.test(tag)) return [`${image}: the tag must name a version (not latest)`];
    return [];
  });
}

interface ComposeFile {
  services: Record<string, { image?: string }>;
}

/** Every `image:` in a compose file, by service. */
export function composeImages(text: string): Record<string, string> {
  const { services } = parse(text, { merge: true }) as ComposeFile;
  return Object.fromEntries(
    Object.entries(services).flatMap(([name, service]) => (service.image === undefined ? [] : [[name, service.image]])),
  );
}

/** Every `FROM` in a Dockerfile, in order, without the stage name. */
export function dockerfileImages(text: string): string[] {
  return text
    .split('\n')
    .map((line) => [...line.matchAll(/^FROM\s+(\S+)/g)][0]?.[1])
    .filter((image): image is string => image !== undefined);
}

const compose = composeImages(readFileSync(COMPOSE_FILE, 'utf8'));
const dockerfile = dockerfileImages(readFileSync(DOCKERFILE, 'utf8'));
const loginDockerfile = dockerfileImages(readFileSync(LOGIN_DOCKERFILE, 'utf8'));

/** The image built from the Dockerfile is named, not pulled; it has no digest to pin. */
const OUR_IMAGE = 'agentx-app:local';

describe('SEC-SC-02 container images are pinned by digest', () => {
  it('finds the images (so the checks below are not vacuous)', () => {
    expect(Object.keys(compose).length).toBeGreaterThanOrEqual(5);
    // The dependencies, the console's build, the place file and the image itself (Dockerfile).
    expect(dockerfile).toHaveLength(4);
  });

  it('pins every third-party image in the compose stack', () => {
    const pulled = Object.values(compose).filter((image) => image !== OUR_IMAGE);
    expect(pulled.length).toBeGreaterThanOrEqual(4);
    expect(imageProblems(pulled)).toEqual([]);
  });

  it("pins the load test's k6 and network delay (Phase 4 D2, 4D2d P0)", () => {
    const load = composeImages(readFileSync('tooling/load/compose.load.yaml', 'utf8'));
    expect(Object.keys(load)).toEqual(['k6', 'delay']);
    expect(imageProblems(Object.values(load))).toEqual([]);
  });

  it("pins the dynamic scan's scanners (B7)", () => {
    expect(Object.keys(SCANNER_IMAGES)).toEqual(['zap', 'schemathesis']);
    expect(imageProblems(Object.values(SCANNER_IMAGES))).toEqual([]);
  });

  it('pins the base image of every Dockerfile stage, and uses the same one for all', () => {
    expect(imageProblems(dockerfile)).toEqual([]);
    expect(new Set(dockerfile).size).toBe(1);
  });

  it('takes a file from the internet only by its SHA-256 (L4: the place file)', () => {
    // Each instruction on one line: its continued lines joined.
    const text = readFileSync(DOCKERFILE, 'utf8').replaceAll('\r\n', '\n').replaceAll('\\\n', ' ');
    const downloads = text.split('\n').filter((line) => /^ADD\s/.test(line) && /https?:\/\//.test(line));
    expect(downloads).not.toEqual([]);
    for (const line of downloads) expect(line).toMatch(/^ADD\s+--checksum=sha256:[0-9a-f]{64}\s/);
  });

  it('copies the place file into the image readable by the API’s user (L4: a download is root’s alone)', () => {
    const text = readFileSync(DOCKERFILE, 'utf8');
    expect(text).toMatch(/^RUN gzip --decompress \S+ && chmod 0444 \/places\/dbip-city-lite\.mmdb$/m);
    // --chmod would also close the folder it makes (S127, tried in a local build).
    expect(text).toMatch(/^COPY --from=places \/places\/dbip-city-lite\.mmdb geo\/dbip-city-lite\.mmdb$/m);
    expect(text).toMatch(/^USER node$/m);
  });

  it.each([DOCKERFILE, LOAD_DOCKERFILE])(
    "%s: no package manager, and Debian's security updates, in the image that runs",
    (file) => {
      const text = readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
      const runtime = text.slice(text.lastIndexOf('\nFROM '));
      const removed = [
        '/usr/local/lib/node_modules/npm',
        '/usr/local/lib/node_modules/corepack',
        '/usr/local/bin/npm',
        '/usr/local/bin/npx',
        '/usr/local/bin/corepack',
        '/usr/local/bin/yarn',
        '/usr/local/bin/yarnpkg',
        '/opt/yarn-',
      ];
      expect(removed.filter((path) => !runtime.includes(path))).toEqual([]);
      // The lists first, then the upgrade, as root before the image drops to its unprivileged user.
      const update = runtime.indexOf('apt-get update');
      const upgrade = runtime.indexOf('DEBIAN_FRONTEND=noninteractive apt-get upgrade --yes');
      expect(update).toBeGreaterThan(-1);
      expect(upgrade).toBeGreaterThan(update);
      expect(upgrade).toBeLessThan(runtime.indexOf('USER node'));
    },
  );

  it("builds the load test's image (D2c) on the app's own base, with the laptop run's own k6", () => {
    const text = readFileSync(LOAD_DOCKERFILE, 'utf8');
    const load = dockerfileImages(text);
    expect(imageProblems(load)).toEqual([]);
    const { k6 } = composeImages(readFileSync('tooling/load/compose.load.yaml', 'utf8'));
    expect(load).toEqual([dockerfile[0], k6, dockerfile[0]]);
    expect(text).toMatch(/^COPY --from=k6 \/usr\/bin\/k6 \/usr\/local\/bin\/k6$/m);
  });

  it('builds on the exact Node the repository runs (.nvmrc)', () => {
    const version = readFileSync('.nvmrc', 'utf8').trim();
    expect(dockerfile[0]?.startsWith(`node:${version}-`)).toBe(true);
  });

  it('runs the compose stack on the newest Postgres the database tests run on', () => {
    const newest = Object.keys(POSTGRES_IMAGES).sort().at(-1) ?? '';
    expect(newest).not.toBe('');
    expect(compose.db).toBe(POSTGRES_IMAGES[newest]);
  });

  it('uses the app image itself for the jobs that share it, and the base image for the volume step and the stand-in email service', () => {
    expect(compose.api).toBe(OUR_IMAGE);
    expect(compose.migrate).toBe(OUR_IMAGE);
    expect(compose['zitadel-volume']).toBe(dockerfile[0]);
    expect(compose.mail).toBe(dockerfile[0]);
  });

  it('keeps Zitadel and its login on the same version', () => {
    // Ours is tagged with Zitadel's version and the commit it was built at (deploy/azure/login-image.ts).
    const version = (image: string | undefined): string | undefined =>
      image?.match(/:(v[0-9.]+)(?:-[0-9a-f]{40})?@/)?.[1];
    expect(version(compose.zitadel)).toMatch(/^v4\./);
    expect(version(compose['zitadel-init'])).toBe(version(compose.zitadel));
    expect(version(compose.login)).toBe(version(compose.zitadel));
    // Our build's base too, so a Zitadel bump moves the login image it is built from with it.
    expect(version(loginDockerfile[0])).toBe(version(compose.zitadel));
  });

  it("runs Zitadel's own login image or our build of it, each by version and digest (ADR-003)", () => {
    expect(readLoginImage(compose.login ?? '')).toBeDefined();
    // The check reads both forms, and nothing else, so a pin it can't read is refused at deploy rather than sent.
    const digest = `sha256:${'a'.repeat(64)}`;
    const commit = 'b'.repeat(40);
    expect(readLoginImage(`ghcr.io/zitadel/zitadel-login:v4.20.8@${digest}`)).toEqual({
      ours: false,
      version: 'v4.20.8',
      digest,
    });
    expect(readLoginImage(`ghcr.io/shahbaz242630/agent-x-login:v4.20.8-${commit}@${digest}`)).toEqual({
      ours: true,
      version: 'v4.20.8',
      commit,
      digest,
    });
    for (const unread of [
      `ghcr.io/shahbaz242630/agent-x-login:v4.20.8@${digest}`,
      `ghcr.io/shahbaz242630/agent-x-login:${commit}@${digest}`,
      `ghcr.io/shahbaz242630/agent-x-login:v4.20.8-${commit}`,
      `ghcr.io/shahbaz242630/agent-x-logins:v4.20.8-${commit}@${digest}`,
      `ghcr.io/zitadel/zitadel-login:latest@${digest}`,
    ]) {
      expect({ unread, read: readLoginImage(unread) }).toEqual({ unread, read: undefined });
    }
  });

  it("builds our login image on Zitadel's, pinned, with Alpine's updates and no package manager (deploy/login)", () => {
    expect(loginDockerfile).toHaveLength(1);
    expect(imageProblems(loginDockerfile)).toEqual([]);
    expect(loginDockerfile[0]?.startsWith('ghcr.io/zitadel/zitadel-login:')).toBe(true);
    const text = readFileSync(LOGIN_DOCKERFILE, 'utf8').replaceAll('\r\n', '\n');
    const removed = [
      '/usr/local/lib/node_modules/npm',
      '/usr/local/lib/node_modules/corepack',
      '/usr/local/bin/npm',
      '/usr/local/bin/npx',
      '/usr/local/bin/corepack',
      '/usr/local/bin/yarn',
      '/usr/local/bin/yarnpkg',
      '/opt/yarn-',
    ];
    expect(removed.filter((file) => !text.includes(file))).toEqual([]);
    // As root for the upgrade alone, then Zitadel's own user again: nothing else of Zitadel's is changed.
    const root = text.indexOf('\nUSER root\n');
    const upgrade = text.indexOf('RUN apk upgrade --no-cache');
    expect(root).toBeGreaterThan(-1);
    expect(upgrade).toBeGreaterThan(root);
    expect(text.endsWith('\nUSER nextjs\n')).toBe(true);
    expect(text).not.toMatch(/^(?:ENTRYPOINT|CMD|WORKDIR|ENV|HEALTHCHECK|EXPOSE|COPY|ADD)\b/m);
  });

  it('runs the same Zitadel images on Azure as the compose stack, so one bump moves both', () => {
    const named = (text: string, parameter: string): string | undefined =>
      [...text.matchAll(new RegExp(`^param ${parameter} = '([^']+)'$`, 'gm'))][0]?.[1];
    const azure = readFileSync('deploy/azure/staging.apps.bicepparam', 'utf8');
    // Both of them: the server and its login pages, each against the service
    // that runs it here (ADR-003 Amendment S10).
    for (const [parameter, service] of [
      ['zitadelImage', 'zitadel'],
      ['zitadelLoginImage', 'login'],
    ] as const) {
      expect({ parameter, problems: imageProblems([named(azure, parameter) ?? '']) }).toEqual({
        parameter,
        problems: [],
      });
      expect({ parameter, image: named(azure, parameter) }).toEqual({ parameter, image: compose[service] });
    }
    // Ours is named by digest alone there, which CI gives the deployment.
    expect(azure).toContain("param appImageRepository = 'ghcr.io/shahbaz242630/agent-x'");
  });

  it('lets Dependabot propose digests, minors and patches, never a major, which moves by hand', () => {
    const { updates } = parse(readFileSync('.github/dependabot.yml', 'utf8')) as {
      updates: { 'package-ecosystem': string; ignore?: { 'dependency-name': string; 'update-types'?: string[] }[] }[];
    };
    const docker = updates.filter((update) => update['package-ecosystem'] === 'docker');
    expect(docker).toHaveLength(1);
    expect(docker[0]?.ignore).toEqual([
      { 'dependency-name': '*', 'update-types': ['version-update:semver-major'] },
      // Our login image is built from deploy/login, whose base Dependabot moves; its own tags name commits.
      { 'dependency-name': '*agent-x-login' },
    ]);
    expect((docker[0] as { directories?: string[] } | undefined)?.directories).toContain('/deploy/login');
  });

  it('the check catches every way an image can be left unpinned', () => {
    const digest = 'a'.repeat(64);
    expect(
      imageProblems([
        'postgres',
        'postgres:18.6-trixie',
        `postgres@sha256:${digest}`,
        `postgres:latest@sha256:${digest}`,
        `postgres:trixie@sha256:${digest}`,
        `postgres:18.6-trixie@sha256:${'a'.repeat(63)}`,
        `postgres:18.6-trixie@sha1:${digest}`,
        `ghcr.io/zitadel/zitadel:v4.17.3@sha256:${digest}`,
        `node:24.21.0-trixie-slim@sha256:${digest}`,
      ]),
    ).toEqual([
      'postgres: not written as name:tag@sha256:<64 hex digits>',
      'postgres:18.6-trixie: not written as name:tag@sha256:<64 hex digits>',
      `postgres@sha256:${digest}: not written as name:tag@sha256:<64 hex digits>`,
      `postgres:latest@sha256:${digest}: the tag must name a version (not latest)`,
      `postgres:trixie@sha256:${digest}: the tag must name a version (not latest)`,
      `postgres:18.6-trixie@sha256:${'a'.repeat(63)}: not written as name:tag@sha256:<64 hex digits>`,
      `postgres:18.6-trixie@sha1:${digest}: not written as name:tag@sha256:<64 hex digits>`,
    ]);
  });

  it('reads FROM lines and compose images as written', () => {
    expect(dockerfileImages('FROM a:1@sha256:x AS build\nRUN x\nFROM a:1@sha256:x\n')).toEqual([
      'a:1@sha256:x',
      'a:1@sha256:x',
    ]);
    expect(composeImages('services:\n  a:\n    image: img:1\n  b:\n    build: .\n')).toEqual({ a: 'img:1' });
  });
});
