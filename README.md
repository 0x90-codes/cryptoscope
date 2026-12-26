# Cryptoscope

**How much build evidence is enough to identify a software release?**

Cryptoscope compares ELF artifacts and plans which components to collect when build records are incomplete. Its strongest guarantee is conditional on the supplied catalog. It cannot infer an unseen build's provenance from an exact digest.

[Upstream experiment](EXPERIMENT.md) · [Raw measurements](validation/releases.json) · [Planner methods](RESEARCH.md) · [CLI reference](USAGE.md)

### What happened on real source code?

We compiled three upstream example programs from four zlib tags under four GCC profiles. All 48 pairs of repeated builds were byte-identical. A catalog covering all four profiles distinguished **16 of 16** known release/profile combinations with one component. With each profile withheld in turn, it rejected **16 of 16** unseen builds. The first number measures catalog coverage. The second measures transfer.

These programs link to a common host library. They do not establish the version of the installed zlib runtime.

### Try it offline

```sh
python -m unittest -q
python -m cryptoscope compare /bin/ls /bin/cat
python -m cryptoscope sbom /bin/ls --format cyclonedx
python -m cryptoscope graph /bin/ls /bin/cat --changed libc.so.6
```

Python 3.11+ on Linux. The test suite also uses GNU readelf and OpenSSH. No compiler, downloaded sources or network access is needed to replay the committed results.

## Planning under missing evidence
[Research and replication](RESEARCH.md) · [Experiment results](validation/resilience.json) · [Example catalog](examples/releases.json)

A release team has multiple candidate builds. Reading a component costs time, some expected values are missing, and a collection may fail. Which component should the team request first? Which request follows each possible answer?

```sh
# Python 3.11+, no third-party runtime dependencies
python -m cryptoscope adapt examples/releases.json --failures 1 > policy.json
python -c 'import json; p=json.load(open("policy.json")); print(p["nodes"][0]["field"], p["worst_cost"])'
python -m unittest -q
```

The example distinguishes 16 synthetic releases with one failed read allowed for a worst-case cost of 14 units. The policy starts at node 0. Follow a matching value edge, the other edge for an unlisted value consistent with missing metadata, or the failure edge for a lost read. Stop on an unmatched observation and reassess the catalog. A leaf identifies a candidate under the model.

| Experiment | Result |
|---|---:|
| Paired synthetic scenarios | 400 |
| Guaranteed identification possible | 269 |
| Adaptive policy cheaper than best fixed set | 169 of 269 |
| Aggregate worst-case cost on feasible cases | 3,161 adaptive vs 3,709 fixed |

These are simulated costs. The same 200 catalogs appear under two failure budgets. See [methods and limitations](RESEARCH.md#adaptive-collection-under-read-failures). The software makes no claim about authenticity or runtime security.

### Commands

| Command | Purpose |
|---|---|
| `adapt` | Compute a worst-case decision policy or report impossibility |
| `plan` | Select a fixed measurement set and show pairwise witnesses |
| `scan` | Inventory an ELF and review an optional build declaration |
| `report` / `serve` | Browse inventory reports offline |
| `selftest` | Check the host SHA-256 implementation |

## Fixed collection

**Which release components do you need to collect to distinguish candidate builds?**

Cryptoscope combines offline ELF inventory with a minimum-cost evidence planner for release teams. Given a trusted catalog of expected component values, already observed values and acquisition costs, it returns a fixed collection plan. Every distinguishable pair gets a witness. Missing evidence stays unknown.

```sh
python -m cryptoscope plan examples/releases.json > plan.json
python -c 'import json; p=json.load(open("plan.json")); print(p["selected"], p["cost"], len(p["witnesses"]))'
# ['agent', 'worker'] 8 120
```

The demo has sixteen releases with six components each. The cheapest individual measurements tempt a greedy planner into paying 10 units. The exact plan costs 8. See [the experiment](RESEARCH.md) for the construction, algorithm, limitations and independent oracle.

### Input contract

```json
{
  "costs": {"client": 3, "codec": 1},
  "builds": {
    "R1": {"client": "a", "codec": "x"},
    "R2": {"client": "a", "codec": "y"},
    "R3": {"client": "b"}
  },
  "observed": {"client": "a"}
}
```

Here R3 contradicts the observed client. Collect codec to distinguish R1 from R2. Use stable strings such as SHA-256 values from inventory reports. Omit unavailable entries. Costs are positive integer units up to one billion. Limits are 32 candidates, 32 fields and 1 MiB. Use trusted, independently obtained catalogs. Inventory and planning are separate operations.

Exit 0 indicates unique or separable candidates and an exact plan. Exit 1 signals incomplete separation, no consistent candidate or a solver budget fallback. Exit 2 indicates input error. A unique candidate is relative to the supplied catalog. No release is authenticated by this procedure.

## Inventory and policy review

Offline ELF inventory and TLS client build declaration review. Python 3.11+, standard library at runtime. No target execution or remote scanning endpoint.

## Reproduce a review

From the extracted project root, run

```sh
python -m cryptoscope selftest
python examples/demo.py
python -m cryptoscope scan demo/fixture.bin --profile demo/profile.json --out demo/report
python -m cryptoscope serve demo/report/findings.json
```

Visit http://127.0.0.1:8765/ or open demo/report/index.html directly. The synthetic example has one high and one medium deviation and one match. Stop the server with Ctrl+C. The included examples/sample.html is a prebuilt copy.

For an inventory without declarations and a combined offline review, run

```sh
python -m cryptoscope scan /bin/ls --out demo/ls
python -m cryptoscope report demo/ls/findings.json demo/report/findings.json --out demo/review.html
```

Optional installation in a virtual environment with `python -m pip install .` provides the cryptoscope command. Use dedicated output directories. Existing report names are replaced atomically per file, with no transaction across the pair. Reports are owner-only by default.

## Evidence and policy

Schema 1 separates artifact observations from claims. SHA-256 identifies the bytes read. The profile must contain the exact lowercase sha256 printed by scan. The profile digest covers its raw JSON bytes. Neither digest authenticates the declaration. A build pipeline should produce the profile from its own configuration and maintain provenance separately.

The project-specific tls-client/1 baseline expects JSON booleans peer_verification and hostname_verification set to true and minimum_tls equal to the string "1.3". The other recognized version is "1.2". A deviation is a project policy difference. Apply this baseline only to relevant TLS clients. Each omitted setting remains unknown. Duplicate fields, malformed values and mismatched artifact digests are errors. The self-test checks only the host Python SHA-256 implementation.

Scan exits 0 on completed review, 1 with --strict if any declaration deviates or is unknown, and 2 on invalid input. Strict mode only gates declarations. No result establishes runtime behavior or overall security.

## Coverage and limits

Regular inputs through 128 MiB are read into memory. ELF32/64 header and section parsing supports both byte orders. Architecture labels cover ARM32, AArch64 and x86-64. Direct names come from SHT_DYNAMIC DT_NEEDED entries. A null needed field means unavailable, while [] means no entries in the parsed table. Names do not prove resolved versions, static linkage or use. Extended section numbering and sectionless binaries receive header-only coverage. UBI and SquashFS labels use leading signatures only. Other bytes remain opaque.

Use trusted local profiles and generated reports. The viewer validates schema fields and recomputes declared policy outcomes, sorts files by modification time and serves an in-memory snapshot. Anyone with local loopback access may read it. Review filenames, hashes and dependencies before sharing. Only inspect authorized builds. Report suspected issues privately to maintainers and coordinate publication.

## Validation

Run `python -m unittest -v` on Linux with GNU binutils. Tests compare /bin/ls against readelf, exercise synthetic ARM and x86 headers, truncated records, invalid profiles, HTML escaping and strict exit codes. CI targets Python 3.11–3.13 on Ubuntu x86-64 and ARM64 runners, plus a separate Chromium integration job. Synthetic headers do not establish native ARM compatibility.

For a broader evaluation, stratify a held-out build corpus by architecture, linker and section availability. Record exact dependency-set agreement with readelf separately from the fraction of samples with available metadata. Compare profile states against independently reviewed manifests. Publish denominators and unsupported cases. No target vulnerability detection rate has been measured.

## Reproduce the 0.2 study

Run `python -m validation.study > local.json` from the source root on Linux with readelf installed. The shipped validation/results.json contains the original per-file reference sets, observations, hashes and seven warm timing observations per file. Selection takes the first 100 distinct regular non-symlink ELF files in sorted /usr/bin order up to 8 MiB each. Compare hashes before comparing across machines. File selection depends on installed software.

The x86-64 run matched 100 of 100 direct dependency sets, with 100 available. Median per-file time was 121.6 microseconds and nearest-rank p95 was 1236.5 microseconds. Each file contributes its median of seven measurements including file access, hashing and parsing. CLI startup, report rendering and readelf are excluded. This convenience sample is biased toward small host tools. It cannot establish firmware coverage, native ARM results or cold-cache latency.

## Validation boundaries

Profile limit 64 KiB. Viewer limit 64 files, 4 MiB each, 16 MiB combined. Imported reports must match schema 1 and the bundled baseline, including exact check order, declared types, derived severity and remediation text. Regenerate reports if the baseline changes. Internal consistency checks cannot authenticate evidence. Input bytes and output paths should be under your control.

The policy test enumerates 27 combinations including missing fields. Synthetic ELF tests exercise both byte orders and each supported machine ID with dynamic sections and every truncation after the magic. Reproduce the browser test after running the demo in a virtual environment with `python -m pip install playwright==1.51.0`, `python -m playwright install chromium` and `python -m validation.browser`. It checks filtering, expansion, selection, JSON fidelity, standalone HTML reopening and exclusion of the other target. CI jobs require available hosted runners. Native ARM32 is outside this test matrix.
