"""Fill an EMPTY test database to the design target of the requirements (NFR-3), for load and page tests.

2,000 projects, 50,000 packages, 500,000 versions, each project's latest SBOM with 200 dependencies, and one
day of history at 20,000 SBOMs a day. Written with plain SQL (generate_series), so it takes minutes, not hours.
Never run it against a real installation.

    SBOMINATOR_DATABASE_URL=postgresql+psycopg://... python scripts/fill_design_size.py [--history 20000]
"""

import argparse
import os
import sys
import time

import psycopg

PROJECTS, PACKAGES, VERSIONS_PER_PACKAGE, DEPS_PER_SBOM = 2_000, 50_000, 10, 200


def run(cur, label: str, sql: str, **params) -> None:
    t = time.monotonic()
    cur.execute(sql, params or None)
    print(f"{label}: {time.monotonic() - t:.1f} s", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--history", type=int, default=20_000, help="older SBOMs to add, spread over the projects")
    args = ap.parse_args()
    url = os.environ["SBOMINATOR_DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM packages")
        if cur.fetchone()[0]:
            print("The database already has packages: this script only fills an empty test database.",
                  file=sys.stderr)
            return 1
        licences = "ARRAY['MIT','Apache-2.0','BSD-3-Clause','ISC','MPL-2.0','LGPL-3.0-only','unknown']"
        run(cur, "packages", f"""
            INSERT INTO packages (key, purl_type, namespace, name, origin, status, note, first_seen_at, reviewed_at)
            SELECT CASE WHEN i % 2 = 0 THEN 'pkg:npm/fill-' || i ELSE 'pkg:maven/org.fill.g' || (i % 500) || '/a' || i END,
                   CASE WHEN i % 2 = 0 THEN 'npm' ELSE 'maven' END,
                   CASE WHEN i % 2 = 0 THEN '' ELSE 'org.fill.g' || (i % 500) END,
                   CASE WHEN i % 2 = 0 THEN 'fill-' || i ELSE 'a' || i END,
                   'third_party', CASE WHEN i % 200 = 0 THEN 'blocked' ELSE 'allowed' END::status, '',
                   now() - (i % 365) * interval '1 day',
                   CASE WHEN i % 5 = 0 THEN now() END
            FROM generate_series(1, {PACKAGES}) i""")
        run(cur, "versions", f"""
            INSERT INTO package_versions (package_id, version, note, first_seen_at, vulns_checked_at, license, license_ids)
            SELECT p.id, v || '.' || (p.id % 7) || '.0', '', p.first_seen_at, now(),
                   ({licences})[1 + p.id % 7], ARRAY[({licences})[1 + p.id % 7]]
            FROM packages p, generate_series(1, {VERSIONS_PER_PACKAGE}) v""")
        run(cur, "projects", f"""
            INSERT INTO projects (path) SELECT 'fill/team-' || (i % 50) || '/app-' || i FROM generate_series(1, {PROJECTS}) i""")
        run(cur, "history", f"""
            INSERT INTO sbom_submissions (project_id, received_at, format, spec_version, component_count, new_count,
                                          blocked_count, verdict, ref, commit_sha, pipeline_url)
            SELECT p.id, now() - (n * interval '1 day' / {max(args.history // PROJECTS, 1)}) - interval '1 minute',
                   'cyclonedx', '1.6', {DEPS_PER_SBOM}, 0, 0, 'allowed', 'main', md5(p.id || '-' || n), ''
            FROM projects p, generate_series(1, {max(args.history // PROJECTS, 1)}) n""")
        run(cur, "latest SBOMs", f"""
            INSERT INTO sbom_submissions (project_id, received_at, format, spec_version, component_count, new_count,
                                          blocked_count, verdict, ref, commit_sha, pipeline_url)
            SELECT id, now(), 'cyclonedx', '1.6', {DEPS_PER_SBOM}, 0, 0, 'allowed', 'main', md5(id::text), ''
            FROM projects""")
        run(cur, "projects' latest SBOM", """
            UPDATE projects p SET last_submission_id = s.id
            FROM (SELECT project_id, max(id) AS id FROM sbom_submissions GROUP BY project_id) s
            WHERE s.project_id = p.id""")
        # each project uses 200 versions, picked spread over the whole set
        deps = f"""
            SELECT s.id AS submission_id, s.project_id, v.id AS version_id, pk.key || '@' || v.version AS purl,
                   CASE WHEN pk.status = 'blocked' THEN 'blocked' WHEN pk.reviewed_at IS NULL THEN 'unverified'
                        ELSE 'allowed' END AS status, v.license
            FROM sbom_submissions s
            CROSS JOIN generate_series(0, {DEPS_PER_SBOM - 1}) d
            JOIN package_versions v ON v.id = 1 + ((s.project_id * 7919 + d * 2477) % {PACKAGES * VERSIONS_PER_PACKAGE})
                                            + (SELECT min(id) - 1 FROM package_versions)
            JOIN packages pk ON pk.id = v.package_id"""
        run(cur, "dependencies of every SBOM", f"""
            INSERT INTO submission_dependencies (submission_id, purl, status, reason, new, vulnerabilities, license)
            SELECT submission_id, purl, status, '', false, '[]', license FROM ({deps}) x
            ON CONFLICT DO NOTHING""")
        run(cur, "projects' current dependencies", f"""
            INSERT INTO project_dependencies (project_id, version_id, first_seen_at, last_seen_at, last_submission_id)
            SELECT project_id, version_id, now(), now(), submission_id FROM ({deps}) x
            WHERE submission_id IN (SELECT last_submission_id FROM projects)
            ON CONFLICT DO NOTHING""")
        run(cur, "statistics", "ANALYZE")
        for table in ("packages", "package_versions", "projects", "sbom_submissions", "submission_dependencies",
                      "project_dependencies"):
            cur.execute(f"SELECT count(*) FROM {table}")
            print(f"  {table}: {cur.fetchone()[0]:,}")
        cur.execute("SELECT pg_size_pretty(pg_database_size(current_database()))")
        print(f"  database size: {cur.fetchone()[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
