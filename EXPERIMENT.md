# Exact release identification under compiler variation

## Question and design

Does a minimal set of component digests selected on one build profile distinguish source tags after the compiler settings change?

The inputs come from [madler/zlib](https://github.com/madler/zlib). Each tag (v1.2.11, v1.2.13, v1.3, v1.3.1) contributes test/example.c, test/minigzip.c and examples/zpipe.c. The source lock contains upstream URLs and hashes after trimming trailing whitespace and adding one newline. Only source snapshots are fetched. No upstream build scripts or resulting executables run.

Each translation unit is linked against the host zlib using GCC 14.2.0 on x86-64, with unistd.h included. Profiles are -O0, -O2, -Os and -O2 -s. The debug label refers to -O0, without debug symbols. Two separate temporary directories per combination yield 96 compilations. These are repeat builds on one host, not independent toolchains. Costs are one unit per component.

## Results

| Evaluation | Outcome | Denominator |
|---|---:|---|
| Equal whole-file SHA-256 on repeat | 48 | 48 source/profile pairs |
| Within-profile identification | 16 | 4 tags × 4 profiles |
| Off-diagonal transfer rejected | 48 | 12 ordered profile changes × 4 tags |
| All profiles cataloged, release only | 16 correct | 16 known builds |
| Three profiles cataloged, fourth held out | 16 rejected | 16 unseen builds |
| Guaranteed identification after any one read failure | Impossible | 4 cross-tag variant pairs lack redundancy |

The same-profile and all-profile results are self-consistency checks. The held-out result is the transfer test. No production accuracy or population confidence interval is inferred from these dependent observations. Each program family comes from one project. CPU, headers, linker, paths and toolchain versions can change the bytes. Tag labels are metadata and never enter the measured feature vector.

## Variant model

Each release may have multiple allowed rows. Only pairs belonging to different releases must be separated. For every such pair, collect at least b+1 fields with mutually known unequal values to survive b failed reads. This is necessary because the failures could remove every distinction. It suffices because at least one distinction survives for every rival row. Removing supersets of smaller constraints preserves feasibility. Search in increasing subset size returns a minimum-cardinality fixed plan. No profile probabilities or costs other than unit reads are assumed. The search is exponential and capped at 16 fields and 128 rows.

## Replication

```sh
python -m validation.releases ./upstream --download --cc gcc > local.json
python -m validation.releases ./upstream --cc clang > clang.json
python -m unittest test_artifacts.ArtifactTests.test_replay
```

Use GCC or Clang and the host zlib development package. The first command fetches pinned inputs. Omit --download for offline builds from an existing cache. Different environments need not reproduce the committed digests. Inspect repeats, results, variants and held_out in the JSON. The local results include GCC only. CI separately requests both compilers.

An empty candidate set means insufficient catalog coverage or inconsistent evidence. It cannot establish tampering. A practical evaluation should next vary builders independently and hold out entire release families.
