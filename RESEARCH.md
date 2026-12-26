# Selecting release evidence under incomplete observations

## Question

For a fixed catalog, how much does an exact weighted test cover improve on a deterministic greedy baseline? How often does missing metadata prevent complete separation?

The optimization problem is classical weighted set cover on candidate pairs. The contribution here is an auditable application, controlled fixture generator and reproducible comparison. No new complexity result or field performance claim is intended.

## Method

Reject builds contradicting an observation. A missing value cannot contradict anything. Form one universe element per surviving pair with at least one known difference on an unobserved field. Report all other pairs separately. This is a pairwise relation. Unknowns can make indistinguishability nontransitive, so grouping these pairs into equivalence classes would be unsound.

Let M_i be the bit mask of pairs distinguished by field i. For uncovered pairs U, select a pivot p with fewest available fields. Compute

    F(empty) = 0
    F(U) = min over i covering p of cost(i) + F(U minus M_i)

Every feasible cover has a field covering p. Removing its covered pairs leaves a smaller instance. Conversely, adjoining that field to any residual cover covers U. Induction on the uncovered pair count establishes optimality. Positive costs and strict progress prevent repeated field selection. Equal costs break ties by lexicographic field list.

With m fields and q pairs, reachable residual sets number at most min(2^m, 2^q). Each state scans at most q pivots and m branches with bit-mask operations. Memory grows with memoized states and their selected fields. After 50,000 states the implementation returns a greedy cover explicitly marked unproven. Witnesses demonstrate coverage only. To verify optimality independently on small cases, enumerate subsets.

The greedy comparison maximizes newly distinguished pairs per unit cost, breaking ties by field name. All costs are additive and fixed. Adaptive follow-up choices, collection failures and correlated costs are outside the model.

## Replication

From the repository root with Python 3.12 and GCC 14.2.0 on x86-64 Linux run

```sh
python -m validation.builds > regenerated.json
python -m cryptoscope plan regenerated.json > plan.json
python -m validation.oracle > comparison.json
python -m unittest -v
```

The build generator compiles 96 inert C objects. Each embeds a subset of four binary settings. The agent reads bits 0 and 3, worker reads 1 and 2. Together they distinguish 120 pairs. Their combined cost is 8. The weights were chosen to demonstrate greedy suboptimality. Compiler differences can change hashes. The objects model overlapping build settings, not production software.

The independent oracle enumerates 256 subsets per case, checking set intersections without the planner's bit masks or recursion. Seed 20261226 generates eight builds and eight fields per trial, independent uniform ternary values, integer costs uniform from 1 to 10 and independent missingness. All trials start without observations.

| Missing probability | Trials | Exact cost agrees | Greedy costs more | Incomplete separation | Exact / greedy total cost |
|---|---:|---:|---:|---:|---:|
| 0% | 250 | 250 | 86 | 2 | 2544 / 2757 |
| 25% | 250 | 250 | 134 | 107 | 4983 / 5383 |
| 50% | 250 | 250 | 58 | 249 | 6744 / 6921 |

The exact method saved 790 of 15,061 aggregate cost units across the three regimes. Even with complete inputs, identical rows can occur. At 50% missingness almost all catalogs retain ambiguity. Lower costs cannot compensate for unavailable observations. Costs across regimes cover different sets of pairs. These synthetic distributions do not estimate production savings. A useful external replication would freeze real release manifests and independently measure acquisition costs before selecting plans.

Machine-readable totals are in validation/oracle-results.json. The earlier inventory comparison in validation/results.json concerns a separate task.

## Adaptive collection under read failures

A failed collection costs the full amount and consumes the field. A missing catalog entry means an arbitrary successful value is possible. Failures are observable and may occur on any path up to the budget. There are no retries or erroneous known values.

For survivors S, unread fields R and remaining failures b, define V as the minimum worst-case future cost. One survivor costs zero. For each field, consider all listed values, one other-value class for wildcard rows, and a failure branch when b is positive. Successful observations keep matching and wildcard rows. Failure retains all rows and decrements b. Each branch removes the field. Minimize the field cost plus the maximum child V. Induction on |R| proves optimality because every policy must choose a first field and must handle every possible response. A field with fewer than two known values admits an uninformative successful response, so it cannot improve the minimax objective.

**Feasibility criterion.** Every pair must differ on more than b mutually known unread fields. Otherwise all distinguishing reads for that pair can fail and the other responses can coincide. Conversely, reading all fields suffices when the condition holds. This also explains why adaptivity can reduce cost but cannot rescue infeasibility here.

The implementation memoizes states and prunes a field when its running worst cost cannot beat the incumbent. The state space is bounded by 2^|S| times 2^|R| times (b+1). Limits are 24 survivors, 12 unread fields, zero or one failure, and 30,000 states. Exceeding the budget produces an error. Exit 1 denotes impossibility or inconsistent evidence, 2 denotes invalid input or exhaustion. The policy graph records reachable decisions only.

### Paired experiment

Run `python -m validation.resilience`. Seed 71219 generates 100 catalogs per missingness level with six candidates, six fields, uniform ternary entries and integer costs from 1 through 9. The same catalogs are reused across budgets. An independent baseline enumerates all 64 fixed sets. A separate traversal replays every viable build, wildcard outcome and allowed failure along each emitted policy. It verifies identification and worst cost. Replay alone cannot establish optimality.

| Missing | Failures allowed | Feasible / 100 | Adaptive cheaper | Fixed total | Adaptive total |
|---|---:|---:|---:|---:|---:|
| 0% | 0 | 99 | 44 | 907 | 802 |
| 0% | 1 | 78 | 66 | 1473 | 1251 |
| 15% | 0 | 72 | 40 | 874 | 751 |
| 15% | 1 | 20 | 19 | 455 | 357 |

The largest proportional saving occurs in the most selective group, where only 20 catalogs qualify. Comparing totals across groups confounds difficulty and feasibility. The within-group comparisons use identical catalogs and loss assumptions. No claim of algorithmic novelty or external validity follows from these tests.
