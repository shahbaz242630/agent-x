/**
 * The Postgres versions every database test runs against: the oldest and the
 * newest we support (ADR-001, ADR-010). Each image is pinned by its digest, so
 * a changed image can't slip in under the same tag. The weekly update check
 * moves them to the newest patch release. Each Vitest project is named after
 * its version (db-pg16, db-pg18).
 */
export const POSTGRES_IMAGES: Readonly<Record<string, string>> = {
  'db-pg16': 'postgres:16.16-trixie@sha256:ecbbbb0453093dc78b6b392958709fe7a7c631c1e860f0123ef4938c2c5246ea',
  'db-pg18': 'postgres:18.7-trixie@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579',
};
