# Vuln Exposure Tracker

`vxt` is a command-line tool for tracking vulnerability exposure. It reads
**CycloneDX SBOMs** and **OSV advisories**, stores which components are in which
deployment in a SQLite graph, and answers the questions a security response team
asks when a disclosure lands:

- *Which deployments are affected by this CVE?*
- *Where is this component running?*
- *What still needs fixing?*

Missing data is never treated as safe. If a deployment has no SBOM, has an SBOM
older than the staleness window, or lists a component without a version or purl,
`vxt` reports it as **UNKNOWN**, not as "not affected".

## Architecture

```
  CycloneDX SBOM (JSON)            OSV advisory (JSON)
          │                                 │
   import sbom --deployment X        import advisory
          │                                 │
          ▼                                 ▼
 ┌─────────────────┐              ┌──────────────────┐
 │ internal/sbom   │              │ internal/osv     │
 │ purl → OSV      │              │ aliases, affected│
 │ ecosystem/name  │              │ versions/ranges  │
 └────────┬────────┘              └────────┬─────────┘
          ▼                                ▼
 ┌──────────────────────── SQLite (internal/store) ───────────────────────┐
 │ deployments ──< sboms ──< sbom_components >── components               │
 │ advisories ──< advisory_aliases     advisories ──< affected            │
 │ remediations (advisory × deployment)                                   │
 └───────────────────────────────────┬────────────────────────────────────┘
                                     ▼
                     ┌────────────────────────────────┐
                     │ internal/exposure              │
                     │ latest SBOM per deployment     │
                     │ × affected ranges              │
                     │ (internal/version)             │
                     │ → AFFECTED / UNKNOWN / not     │
                     │ + staleness + remediation      │
                     └───────────────┬────────────────┘
                                     ▼
                    query cve · query component · fixlist
```

| Path | Role |
|---|---|
| `cmd/vxt` | CLI commands |
| `internal/sbom` | CycloneDX parsing; maps purls to OSV ecosystem/package names (npm, PyPI, Maven, Go, crates.io, RubyGems, NuGet, Packagist, …) |
| `internal/osv` | OSV advisory parsing (one advisory or an array per file) |
| `internal/version` | Version comparison and evaluation of OSV `SEMVER`/`ECOSYSTEM` ranges and explicit `versions` lists |
| `internal/store` | SQLite schema and queries |
| `internal/exposure` | Exposure verdicts, staleness rules, remediation state |

### Exposure rules

For each deployment, `vxt` uses the **latest imported SBOM**:

| Situation | Verdict |
|---|---|
| No SBOM imported | `UNKNOWN` |
| SBOM has a component in an affected range | `AFFECTED` (or `AFFECTED (stale SBOM)` if the SBOM is older than `--max-age`) |
| Component matches by name, but its version is missing, it has no purl ecosystem, or the advisory only has `GIT` ranges | `UNKNOWN` |
| SBOM is stale and has no match | `UNKNOWN` (the deployment may have changed since) |
| SBOM is fresh and has no match | `not affected` |

How old an SBOM is comes from its `metadata.timestamp`. If the SBOM has no
timestamp, `vxt` uses the time it was imported. The default `--max-age` is `720h` (30 days).

### Remediation state

Marking a deployment as `patched` records a claim. A new SBOM decides whether the
claim holds:

| State | Meaning |
|---|---|
| `open` | Affected, not marked patched |
| `patched (awaiting new SBOM)` | Marked patched, but no SBOM has been generated since the mark |
| `patched (SBOM confirms)` | Marked patched, and the current fresh SBOM shows no vulnerable version |
| `REOPENED (newer SBOM still vulnerable)` | Marked patched, but an SBOM generated *after* the mark still has the vulnerable version |
| `verify` / `patched (unverified)` | Exposure is UNKNOWN |

## Running

### Local (Go 1.27+)

```sh
go build -o vxt ./cmd/vxt
./vxt --help
```

The database defaults to `./vxt.db`. To use a different file, set `VXT_DB` or pass `--db PATH` before the command.

### Docker

```sh
docker build -t vuln-exposure-tracker .
docker run --rm -v vxt-data:/data vuln-exposure-tracker \
  import sbom --deployment checkout-api --env prod /examples/sboms/checkout-api.cdx.json
docker run --rm -v vxt-data:/data vuln-exposure-tracker query cve CVE-2021-23337
```

The image includes the `examples/` directory at `/examples`. The database is stored at `/data/vxt.db`.

## Commands

```
vxt deployment add    --name NAME [--env ENV]
vxt deployment list   [--max-age DUR]
vxt import sbom       --deployment NAME [--env ENV] FILE
vxt import advisory   FILE [FILE...]
vxt query cve         ID [--max-age DUR]          # OSV id or alias (CVE)
vxt query component   --name PKG [--version V] [--ecosystem E] [--max-age DUR]
vxt remediate         --advisory ID --deployment NAME [--status patched|open] [--note TEXT]
vxt fixlist           [--max-age DUR]
```

## Example walkthrough

The `examples/` directory has five deployments and three real OSV advisories:
Log4Shell (`CVE-2021-44228`), lodash command injection (`CVE-2021-23337`) and
requests `verify=False` (`CVE-2024-35195`):

- `checkout-api`, `payments-svc`: fresh SBOMs
- `billing-worker`: SBOM dated 2025-01-10, so it is stale
- `report-ui`: lists `lodash` without a version
- `legacy-batch`: registered, but has no SBOM

```sh
for d in checkout-api payments-svc billing-worker; do
  ./vxt import sbom --deployment $d --env prod examples/sboms/$d.cdx.json
done
./vxt import sbom --deployment report-ui --env staging examples/sboms/report-ui.cdx.json
./vxt deployment add --name legacy-batch --env prod
./vxt import advisory examples/advisories/*.json
```

**Coverage overview**

```
$ ./vxt deployment list
DEPLOYMENT      ENV      COMPONENTS  SBOM GENERATED        COVERAGE
billing-worker  prod     2           2025-01-10T08:00:00Z  STALE (692d old)
checkout-api    prod     4           2026-12-03T22:24:15Z  fresh
legacy-batch    prod     0           -                     UNKNOWN (no SBOM)
payments-svc    prod     4           2026-12-03T22:24:15Z  fresh
report-ui       staging  2           2026-12-03T22:24:15Z  fresh
```

**What is affected by Log4Shell?**

```
$ ./vxt query cve CVE-2021-44228
GHSA-jfh8-c2jp-5v3q [CVE-2021-44228]: Remote code injection in Log4j
  affects Maven:org.apache.logging.log4j:log4j-core

DEPLOYMENT      ENV      EXPOSURE               REMEDIATION  COMPONENTS                                        DETAIL
billing-worker  prod     AFFECTED (stale SBOM)  open         Maven:org.apache.logging.log4j:log4j-core@2.12.1  vulnerable version in SBOM; SBOM is 692d old, current state unverified
checkout-api    prod     not affected           -            -                                                 fresh SBOM, no matching component
legacy-batch    prod     UNKNOWN                verify       -                                                 no SBOM imported for this deployment
payments-svc    prod     AFFECTED               open         Maven:org.apache.logging.log4j:log4j-core@2.14.1  vulnerable version in SBOM
report-ui       staging  not affected           -            -                                                 fresh SBOM, no matching component

summary: 1 affected, 1 affected on stale SBOM, 1 unknown, 2 not affected (of 5 deployments)
UNKNOWN means missing, stale or unresolvable SBOM data: these deployments are NOT confirmed safe.
```

**Where is lodash running?**

```
$ ./vxt query component --name lodash
DEPLOYMENT      ENV      CONTAINS  COMPONENTS          SBOM
billing-worker  prod     UNKNOWN   -                   STALE (692d old)
checkout-api    prod     yes       npm:lodash@4.17.20  fresh
legacy-batch    prod     UNKNOWN   -                   none
report-ui       staging  yes       npm:lodash          fresh

2 deployments contain lodash, 2 UNKNOWN (no SBOM, stale SBOM, or unversioned/unresolved component)
```

`--name` takes either the full OSV name or just its last segment, so
`--name log4j-core` finds `org.apache.logging.log4j:log4j-core`.

**What still needs fixing?**

```
$ ./vxt fixlist
NEEDS FIXING (4)
  DEPLOYMENT      ADVISORY             EXPOSURE               STATE  COMPONENTS
  billing-worker  GHSA-9wx4-h78v-vm56  AFFECTED (stale SBOM)  open   PyPI:requests@2.31.0
  billing-worker  GHSA-jfh8-c2jp-5v3q  AFFECTED (stale SBOM)  open   Maven:org.apache.logging.log4j:log4j-core@2.12.1
  checkout-api    GHSA-35jh-r3h4-6jhm  AFFECTED               open   npm:lodash@4.17.20
  payments-svc    GHSA-jfh8-c2jp-5v3q  AFFECTED               open   Maven:org.apache.logging.log4j:log4j-core@2.14.1

NEEDS VERIFICATION (1)
  DEPLOYMENT  ADVISORY             STATE   DETAIL
  report-ui   GHSA-35jh-r3h4-6jhm  verify  component present but version/ecosystem cannot be evaluated

COVERAGE GAPS (2)
  billing-worker  SBOM stale (692d old)  exposure to 1 advisory UNKNOWN
  legacy-batch    no SBOM                exposure to 3 advisories UNKNOWN
```

**Remediate and confirm with a new SBOM**

```sh
./vxt remediate --advisory CVE-2021-44228 --deployment payments-svc --note CHG-1042
# REMEDIATION column: patched (awaiting new SBOM)

./vxt import sbom --deployment payments-svc examples/sboms/payments-svc-patched.cdx.json
./vxt query cve CVE-2021-44228
# payments-svc  prod  not affected  patched (SBOM confirms)  ...
```

If you later import an SBOM that still contains `log4j-core@2.14.1`, the pair
shows up again in `fixlist` as `REOPENED (newer SBOM still vulnerable)`.

## Limitations

- Versions are compared with one generic ordering (numeric segments, with
  pre-release suffixes sorting before the release). It is accurate for SemVer,
  npm, PyPI, Maven, Go and Cargo. It does not implement Debian epochs or
  distro-specific revision rules.
- `GIT` ranges are not resolved. A name match against one is reported as UNKNOWN.
- Only the latest SBOM of each deployment is used. Older snapshots stay in the
  database as history.
- The CycloneDX `dependencies` graph is not used, because exposure is computed
  from the flat component inventory.
