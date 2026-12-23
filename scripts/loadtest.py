"""Load test for the verdict API (`POST /api/v1/sbom` and `/check`).

Seeds a policy and a set of known packages, then sends SBOMs from many parallel clients for a while and
reports throughput, latency percentiles and errors. Use it against a test installation, never production:
it creates projects and packages.

    python scripts/loadtest.py --url http://localhost:8000 --key sbom_... \
        --concurrency 20 --duration 60 --components 200

Exit code 1 if any request failed or the p99 latency is over --max-p99-ms.
"""

import argparse
import asyncio
import json
import random
import statistics
import sys
import time

import httpx


def bom(components: int, seed: int, known: int, new_ratio: float) -> bytes:
    rnd = random.Random(seed)
    comps = []
    for i in range(components):
        if rnd.random() < new_ratio:
            name, version = f"loadtest-new-{seed}-{i}", "1.0.0"  # a package nobody has seen yet
        else:
            name, version = f"loadtest-pkg-{rnd.randrange(known)}", f"1.{rnd.randrange(5)}.0"
        comps.append({"type": "library", "name": name, "version": version, "purl": f"pkg:npm/{name}@{version}"})
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps}).encode()


async def seed(http: httpx.AsyncClient, known: int) -> None:
    """Make `known` packages known (by checking them in once with wait) and block a few."""
    body = bom(known, -1, known, 0)
    comps = json.loads(body)["components"]
    comps = [{**c, "name": f"loadtest-pkg-{i}", "version": "1.0.0", "purl": f"pkg:npm/loadtest-pkg-{i}@1.0.0"}
             for i, c in enumerate(comps)]
    r = await http.post("/api/v1/sbom", params={"project": "loadtest/seed", "wait_for_vulnerabilities": "true"},
                        content=json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps}))
    r.raise_for_status()
    policy = {"format": "sbominator-policy", "version": 1,
              "packages": [{"package": f"pkg:npm/loadtest-pkg-{i}", "status": "blocked", "note": "load test"}
                           for i in range(0, known, 50)]}
    r = await http.post("/api/v1/policy?reason=load+test", content=json.dumps(policy))
    if r.status_code == 403:
        print("Note: the key is not admin-scoped, so no packages were blocked for the test.")
    else:
        r.raise_for_status()


async def run(args) -> int:
    headers = {"Authorization": f"Bearer {args.key}", "Content-Type": "application/json"}
    limits = httpx.Limits(max_connections=args.concurrency, max_keepalive_connections=args.concurrency)
    async with httpx.AsyncClient(base_url=args.url, headers=headers, timeout=60, limits=limits,
                                 verify=not args.insecure) as http:
        if not args.no_seed:
            print(f"Seeding {args.known} known packages ...")
            await seed(http, args.known)
        bodies = [bom(args.components, s, args.known, args.new_ratio) for s in range(50)]
        latencies: list[float] = []
        errors: dict[str, int] = {}
        verdicts: dict[str, int] = {}
        deadline = time.monotonic() + args.duration

        async def client(n: int) -> None:
            i = n
            while time.monotonic() < deadline:
                body = bodies[i % len(bodies)]
                i += args.concurrency
                params = {"project": f"loadtest/app-{i % args.projects}"} if args.endpoint == "sbom" else None
                t = time.perf_counter()
                try:
                    r = await http.post(f"/api/v1/{args.endpoint}", params=params, content=body)
                    took = (time.perf_counter() - t) * 1000
                    if r.status_code != 200:
                        errors[str(r.status_code)] = errors.get(str(r.status_code), 0) + 1
                        continue
                    verdicts[r.json()["verdict"]] = verdicts.get(r.json()["verdict"], 0) + 1
                    latencies.append(took)
                except httpx.HTTPError as e:
                    errors[type(e).__name__] = errors.get(type(e).__name__, 0) + 1

        print(f"POST /api/v1/{args.endpoint}: {args.concurrency} clients, {args.components} components, "
              f"{args.duration} s ...")
        start = time.monotonic()
        await asyncio.gather(*(client(n) for n in range(args.concurrency)))
        elapsed = time.monotonic() - start

    if not latencies:
        print("No successful requests.", errors)
        return 1
    q = statistics.quantiles(latencies, n=100)
    p50, p95, p99 = q[49], q[94], q[98]
    total = len(latencies) + sum(errors.values())
    print(f"requests   {total} ({len(latencies) / elapsed:.0f} req/s, "
          f"{len(latencies) * args.components / elapsed:,.0f} components/s)")
    print(f"latency    p50 {p50:.0f} ms, p95 {p95:.0f} ms, p99 {p99:.0f} ms, max {max(latencies):.0f} ms")
    print(f"verdicts   {verdicts}")
    print(f"errors     {errors or 'none'}")
    ok = not errors and (args.max_p99_ms is None or p99 <= args.max_p99_ms)
    return 0 if ok else 1


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--key", required=True, help="API key (admin scope also lets it block a few packages)")
    ap.add_argument("--endpoint", choices=["sbom", "check"], default="sbom")
    ap.add_argument("--concurrency", type=int, default=20)
    ap.add_argument("--duration", type=int, default=30, help="seconds")
    ap.add_argument("--components", type=int, default=200, help="components per SBOM")
    ap.add_argument("--known", type=int, default=2000, help="packages seeded as known")
    ap.add_argument("--new-ratio", type=float, default=0.02, help="share of components never seen before")
    ap.add_argument("--projects", type=int, default=100)
    ap.add_argument("--max-p99-ms", type=float, default=None)
    ap.add_argument("--no-seed", action="store_true")
    ap.add_argument("--insecure", action="store_true", help="don't verify TLS (self-signed test proxy)")
    sys.exit(asyncio.run(run(ap.parse_args())))


if __name__ == "__main__":
    main()
