# DP cover for the egress batch count: design

Status: design only, 2026-12-26. Nothing here is implemented. Steps C1-C3 in
[NEXT_STEPS.md](NEXT_STEPS.md) implement it and C4 evaluates its cost.

## Cost warning

For a **total** budget of epsilon = 1 and delta = 1e-6 per participating user,
split evenly by basic composition over the epochs in which that user is active:

| Active epochs k | Epsilon per epoch | Delta per epoch | Mean cover per epoch |
| ---: | ---: | ---: | ---: |
| 1 | 1 | 1e-6 | about 15 messages |
| 20 | 0.05 | 5e-8 | 337 |
| 100 | 0.01 | 1e-8 | 1,843 |

Fixed-rate cover costs one message per enrolled client. DP cover is cheaper
only when the number of **inactive** clients exceeds the mean noise, so it
cannot help the current one-to-four-client runtime. The deliverable is a
library mechanism and an honest crossover curve, not a runtime default.

**Decision for C4.** Use these shifts. Mean cover equals the shift exactly;
the maximum is twice the shift.

| Epsilon per epoch | Delta target per epoch | Shift s | Mean cover | Maximum cover | Mean cover over k epochs |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1e-6 | **15** | 15 | 30 | 15 (k = 1) |
| 0.05 | 5e-8 | **337** | 337 | 674 | 6,740 (k = 20) |
| 0.01 | 1e-8 | **1,843** | 1,843 | 3,686 | 184,300 (k = 100) |

## Claim and its conditions

The claim is: releasing `Y_e = R_e + X_e` once per epoch, where `R_e` is the
number of real submissions, satisfies (epsilon, delta)-DP per epoch, and
(k epsilon, k delta)-DP for a user active in at most k epochs.

| Item | Value |
| --- | --- |
| Released value | Egress batch **count** for each epoch, real + X |
| Adjacency | Add or remove one user's single submission in one epoch |
| Sensitivity | 1 |
| Horizon | Public epoch schedule; loss accrues only in epochs where the user is active, at most k |
| Composition | Basic sequential composition |
| Sampler | Two-sided geometric, clamped to [-s, s], shifted by s; 64-bit integer weight table |
| Randomness | One fresh `u64` from `OsRng` per epoch, assumed uniform, independent and secret |
| Observer | Untrusted; sees the released counts and public parameters only |
| Trust | A trusted component adds the noise before the untrusted observer sees the batch |

The observer may know epsilon, delta, s, the weight table, the enrolled
population N, every other user's submissions and the source code.

Because `OsRng` is a cryptographic generator and not a source of ideal random
bits, the statistical statement is conditional on treating its output as
uniform. A seeded or replayed generator gives no DP guarantee.

**The trust requirement is not met by today's topology.** The
[threat model](THREAT_MODEL.md) treats batching as untrusted. An untrusted
batcher learns `R_e` directly, so the mechanism must run in a trusted
component upstream of the observer. It gives nothing against an observer who
also sees ingress.

## 1. Sampler: weights, clamp and mapping

### Ideal distribution

With `q = exp(-epsilon)`, G has `P[G = g] = (1-q)/(1+q) * q^|g|` over all
integers. For an integer shift `s >= 1`:

    X = s + clamp(G, -s, s),   X in {0, ..., 2s}

The clamp moves each tail onto its boundary value. Since
`P[G >= d] = q^d/(1+q)` for d >= 1:

    P[X = 0] = P[X = 2s] = q^s/(1+q)                    boundary atoms
    P[X = x] = (1-q)/(1+q) * q^|x-s|   for 0 < x < 2s   interior

X is never negative, so no real submission is ever dropped to realise the
noise. X is symmetric about s, so `E[X] = s` exactly.
`s = 0` is invalid: X would be constant and delta would be 1.

### Integer parameters

Accept epsilon as a rational `num/den` with `0 < num <= den < 2^32`. The bound
epsilon <= 1 is what makes all the arithmetic below fit in `u128`. Let
`F = 62` and `S = 2^62`.

1. **E, a lower bound on `exp(epsilon) * 2^62`.** Use the Taylor series with
   every term floored: `a_0 = S`, `a_j = floor(a_{j-1} * num / (den * j))`,
   stop when `a_j = 0`, and set `E = sum a_j`. All series terms are positive,
   and both flooring and truncation only reduce the sum, so
   `E/S <= exp(epsilon)`.
2. **Q, an upper bound on `q * 2^62`.** `Q = ceil(2^124 / E)`, so
   `Q/S >= S/E >= exp(-epsilon)`. A slightly large q means slightly more noise.

Do not use floating point for E, Q, the weights or the accounting.

### Weights that sum to exactly 2^64

Build integer tails, then take differences:

    t_1     = floor(2^64 * Q / (S + Q))
    t_{d+1} = floor(t_d * Q / S)              for d = 1, ..., s-1

    w[s]           = 2^64 - 2*t_1             centre
    w[s-d] = w[s+d] = t_d - t_{d+1}           for 1 <= d <= s-1
    w[0] = w[2s]   = t_s                      clamped boundary atoms

The differences telescope: each side sums to `(t_1 - t_s) + t_s = t_1`, so the
total is `2*t_1 + 2^64 - 2*t_1 = 2^64` **by construction**, with no
correction step. The centre absorbs the rounding. Every weight fits in `u64`
because `t_1 >= 1`. The total does not fit in `u64`; sum in `u128`.

The implemented probability is `P[X = x] = w[x]/2^64` exactly. Every privacy
statement below is about these integers, not about the ideal q.

### Mapping a u64 to X

Let `C_x = w[0] + ... + w[x]`, so `C_{2s} = 2^64`. For a uniform `u` in
`[0, 2^64 - 1]`:

    X(u) = number of x in {0, ..., 2s} with C_x <= u

This is the unique x with `C_{x-1} <= u < C_x` (taking `C_{-1} = 0`), so
exactly `w[x]` values of u map to x. Comparison is `<=`, not `<`.

| u | X |
| --- | --- |
| 0 | 0 |
| w[0] - 1 | 0 |
| w[0] | 1 |
| C_{x-1} (first value for x) | x |
| C_x - 1 (last value for x) | x |
| 2^64 - w[2s] | 2s |
| 2^64 - 1 | 2s |

Visit all `2s+1` entries every time, with a `u128` running sum and an
accumulated comparison result. Do not break early or binary-search. The last
entry always contributes 0 because `C_{2s} = 2^64 > u`. The full scan removes
an obvious value-dependent loop length. It is not a constant-time claim: the
compiler, caches and all code that uses X afterwards are unaddressed.

Draw with `OsRng.try_fill_bytes` on eight bytes and return the existing
`Error::Randomness` on failure. In `rand` 0.8, `OsRng.next_u64` panics instead.

### Worked example: epsilon = 1, s = 15

**Why 15.** The selection rule is the smallest s whose two boundary atoms
together fit in the target: `2*w[0] <= floor(2^64 * delta)`. It gives 15, 337
and 1,843, the figures in the cost warning. The exact accounting in section 3
shows that 14 would already pass at epsilon = 1 (exact delta 6.079e-7). We keep
15 because one rule then covers all three settings; its extra cost is one
message per epoch. At epsilon = 0.05 and 0.01 the exact minimum equals the
rule's answer, so nothing is wasted there.

    E   = 12535862302449814161
    Q   = 1696544475317221320
    t_1 = 4961093570831980856
    t_15 = 4125291782306

| X | Weight | First u | Last u | Probability |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 4125291782306 | 0 | 4125291782305 | 2.236e-7 |
| 1 | 7088413906629 | 4125291782306 | 11213705688934 | 3.843e-7 |
| 2 | 19268306714987 | 11213705688935 | 30482012403921 | 1.045e-6 |
| ... | | | | |
| 14 | 3136009240395076433 | 1825084330436904423 | 4961093570831980855 | 0.1700 |
| 15 | 8524556932045589904 | 4961093570831980856 | 13485650502877570759 | 0.4621 |
| 16 | 3136009240395076433 | 13485650502877570760 | 16621659743272647192 | 0.1700 |
| ... | | | | |
| 29 | 7088413906629 | 18446732860003862681 | 18446739948417769309 | 3.843e-7 |
| 30 | 4125291782306 | 18446739948417769310 | 18446744073709551615 | 2.236e-7 |

The mean is 15 and the standard deviation is 1.357. Four real submissions give
a released count between 4 and 34, 19 on average.

## 2. Sensitivity and the backlog rule

### Rules the trusted component must enforce

1. Each enrolled user has at most one accepted submission per epoch.
2. Capacity is at least the enrolled population N. A submission is never
   rejected or deferred because other users submitted.
3. A submission names one epoch and is accepted only for the current one.
   Duplicate and late submissions are rejected, never queued.
4. Emission releases **every** accepted submission and clears the epoch.
5. The epoch schedule, N, s and the weight table are public and do not depend
   on submissions. Noise is added in every epoch, including empty ones.
6. X is drawn once per epoch, independently of `R_e`. If emission fails after
   the draw, a retry reuses the stored X; nothing is released on failure. A
   redraw after a failure whose chance depends on X would bias X.
7. Capacity for the emitted batch is at least `N + 2s`, checked at
   construction. The batch is never truncated.

`EpochBatcher` already has this queue behaviour: one slot per user, exact epoch
match, `Duplicate` and `Epoch` errors, and `pending.fill(None)` after emission.
It checks only the cleartext header, so a forged frame can occupy a user's slot
and block the real one. The count still changes by at most 1, because a slot is
either occupied or not, but the DP component should authenticate submissions so
that `R_e` counts real ones.

### Argument

Let `b(u,e)` be 1 if user u has an accepted submission in epoch e, else 0.
By rules 1 to 4, the pending set at the start of every epoch is empty and

    R_e = sum over enrolled u of b(u,e)

Take neighbouring inputs that differ only in user v's submission in epoch e*.

- **Epoch e\*.** Only the term `b(v,e*)` changes. By rule 2 no other user's
  acceptance depends on v. So `|R_{e*} - R'_{e*}| <= 1`.
- **Every other epoch.** `R_e` has no term indexed by e*. Carry-over is the
  only way a submission could affect a later epoch, and rules 2 to 4 leave no
  carry-over state. So `R_e = R'_e`.

The count vector therefore changes by at most 1 in exactly one coordinate, and
the sensitivity is 1.

**Why the rule is needed.** Suppose capacity were 1 with a first-in,
first-out backlog and other users kept the queue non-empty. One extra
submission would extend the busy period and change the count of a later epoch,
with every queued message shifted as well. Single-epoch sensitivity 1 would no
longer describe the whole transcript.

**What adjacency does not absorb.** Other users' later behaviour may depend on
the released counts; section 4 covers that. It may not depend on v's submission
through another route, for example a reply that v's message provokes. A client
that resubmits after a rejection makes a second submission, in a second active
epoch.

## 3. Delta bound

### Exact expression

Let neighbouring true counts be n and n+1. Subtract the common n and set
`w[x] = 0` outside `[0, 2s]`. The two output laws on `y = 0, ..., 2s+1` have
weights `w[y]` and `w[y-1]`. Compute both directions:

    D_a = sum_{y=0}^{2s+1} max(0, S*w[y]   - E*w[y-1])
    D_b = sum_{y=0}^{2s+1} max(0, S*w[y-1] - E*w[y])

    delta = max(D_a, D_b) / 2^126

This is the hockey-stick divergence, the largest value over all events A of
`P(A) - (E/S) * P'(A)`. The scale is `2^126 = 2^62 * 2^64`. The table is
symmetric, so reflecting y shows `D_a = D_b`; the code must still compute both,
which catches an asymmetric table.

### Rounding direction

- E is rounded **down**. Each term `max(0, S*p - E*p')` is non-increasing in E,
  so a smaller E gives a larger, conservative delta. Rounding E up would be
  unsound.
- The sum itself is exact. To compare in 2^-64 units, round the result **up**
  and the target **down**:
  `ceil(max(D_a, D_b) / 2^62) <= floor(2^64 * delta_target)`.
- For a target `a/b`, compute the right side as an integer: `floor(2^64*a/b)`.

No term overflows `u128`. For epsilon <= 1, `E < 2^63.45` and `w < 2^64`, so
`E*w < 2^127.45`. Each D is at most `2^62 * 2^64 = 2^126`.

### Where the loss is

For the ideal distribution, interior neighbours have ratio exactly
`exp(epsilon)` and contribute nothing. Two outputs remain:

- `y = 0` has weight under one input and none under the other. It costs the
  whole boundary atom, `q^s/(1+q)`.
- At the other boundary the atom sits next to a smaller interior value. It
  costs `max(0, P[X=0] - exp(epsilon) * P[X=1])`.

Adding them gives

    delta_ideal = q^s/(1+q)          if epsilon >= ln((1+sqrt(5))/2) = 0.4812...
    delta_ideal = q^(s-2) * (2q-1)   otherwise

The change occurs where `q^2 + q = 1`. In both cases
`delta_ideal <= 2*q^s/(1+q)`, which motivates the selection rule. Using only
`q^s/(1+q)` at small epsilon would understate delta by nearly a factor of two.

Integer rounding also leaves small positive interior terms, because each
weight is off by about one unit of 2^-64. They total under 7 units at s = 15,
57 at s = 337 and 316 at s = 1,843 (about 1.7e-17). The exact sum includes
them. The closed form and `2*w[0]` do not, so the **exact integer check is the
authority** and must pass for every configuration, whatever chose s.

### Values for the chosen shifts

| Epsilon | s | w[0] | Delta, 2^-64 units (rounded up) | Delta | Target units |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 15 | 4125291782306 | 4125291782313 | 2.236e-7 | 18446744073709 |
| 0.05 | 337 | 454725559415 | 884941492312 | 4.797e-8 | 922337203685 |
| 0.01 | 1,843 | 91835050440 | 182737867716 | 9.906e-9 | 184467440737 |

### Small shifts for brute-force checks

These cases lie on both sides of the 0.4812 crossover. For s <= 3 there are at
most 8 outputs, so all 256 events can be enumerated and the largest
`S*P(A) - E*P'(A)` compared with `D` for equality.

| Epsilon | s | Weights w[0..s] (mirror the rest) | D (scale 2^126) | Delta |
| ---: | ---: | --- | ---: | ---: |
| 1 | 1 | 4961093570831980856, 8524556932045589904 | 22879005856715850123644627242213965824 | 0.268941 |
| 1 | 2 | 1825084330436904423, 3136009240395076433, 8524556932045589904 | 8416715889126782935704639592867652895 | 0.098938 |
| 1/4 | 1 | 8076418037615682951, 2293907998478185714 | 60908381466181994428068519945345494608 | 0.715975 |
| 1/4 | 2 | 6289920692107112908, 1786497345508570043, 2293907998478185714 | 47435495181474380284984983311605827064 | 0.557602 |

By hand, for epsilon = 1 and s = 1: the laws are `(p0, p1, p0, 0)` and
`(0, p0, p1, p0)` with p0 = 0.26894 and p1 = 0.46212. Only `y = 0` is positive
since `p1 < e*p0` and `p0 < e*p1`, so delta = p0. For epsilon = 1/4 and s = 1,
p0 = 0.43782 and p1 = 0.12435, so `y = 2` adds
`0.43782 - 1.28403*0.12435 = 0.27815` and delta = 0.71597. An accountant that
omits the second term fails this case.

For epsilon = 1 and s = 2, the first u for X = 0, 1, 2, 3, 4 is: 0,
1825084330436904423, 4961093570831980856, 13485650502877570760,
16621659743272647193.

These numbers come from a throwaway exact-integer calculation made while
writing this document. It confirmed the event enumeration in both directions
for epsilon = 1 and 1/4 with s = 1, 2, 3. It is not retained evidence; C2 must
reproduce the values independently.

## 4. Composition over k epochs

Let user v be active in at most k epochs. Remove all of v's submissions. By
section 2, `R_e` changes by at most 1 in each of those epochs and not at all in
the others. Draws are independent across epochs, so by basic composition the
whole count transcript satisfies

    (epsilon_total, delta_total) = (k * epsilon, k * delta)

This is a user-level statement for a user bounded to k active epochs. It is
unaffected by how long the service runs.

**Proof step.** Suppose the first release has law P1 against Q1 with
`P1(y) <= e^epsilon * Q1(y) + r(y)` and `sum r(y) = delta`. Given y, the second
satisfies `P2(A_y) <= min(1, e^epsilon * Q2(A_y)) + delta`. Then

    P(A) <= sum_y P1(y) * min(1, e^epsilon * Q2(A_y)) + delta
         <= sum_y (e^epsilon * Q1(y) + r(y)) * min(1, e^epsilon * Q2(A_y)) + delta
         <= e^(2*epsilon) * Q(A) + 2*delta

and induction gives k. The step allows the second mechanism's input to depend
on y, so other users may adapt to earlier counts. In an epoch where v is
inactive the two laws are identical and cost nothing.

- To meet a total (1, 1e-6), use `epsilon = 1/k` and a delta target of
  `floor(2^64 / (10^6 * k))` units. Report `k *` the achieved delta: 2.24e-7,
  9.59e-7 and 9.91e-7 for k = 1, 20 and 100.
- **k is an assumption unless something enforces it.** The library reports the
  cost for a caller-supplied k. A user active in k' > k epochs gets only
  (k' epsilon, k' delta). Enforcement needs a trusted per-identity counter.
- Moving a submission from one epoch to another changes two epochs and costs
  (2 epsilon, 2 delta).
- m users changing in one epoch are not neighbours. At small m epsilon the
  protection degrades gradually; for a bulk change such as 0% against 100%
  load it is negligible. The roadmap's Variant B acceptance test for equal
  distributions at 0%, 50% and 100% load is therefore **not** met by this
  mechanism, and C4 should expect bulk-load inference to succeed.
- Tighter composition theorems could lower the cost for large k. The project
  has fixed basic composition, so this document does not use them.

## 5. Crossover against fixed-rate cover

With N enrolled and A active in an epoch, fixed-rate egress is N messages, of
which N - A are cover. DP egress averages A + s. DP cover is cheaper exactly
when

    N - E[A] > s,   or   N > s / (1 - a)   for active fraction a

| Active fraction a | Smallest N, s = 15 | s = 337 | s = 1,843 |
| ---: | ---: | ---: | ---: |
| 0 | 16 | 338 | 1,844 |
| 0.1 | 17 | 375 | 2,048 |
| 0.5 | 31 | 675 | 3,687 |
| 0.9 | 151 | 3,371 | 18,431 |

`EpochBatcher` accepts at most 1,024 slots, so at epsilon = 0.01 the crossover
is out of reach at any activity level. Plot this curve with the infeasible
region marked. State beside it that the two options are not equivalent:
fixed-rate egress count is constant and leaks nothing through this value, while
DP cover leaks a bounded amount. Below the crossover, fixed-rate is both
cheaper and stronger.

## 6. Constraints on the implementation

- **Do not reuse the current `Batch` as the DP release.** `missing_slots` lists
  absent users, each `Envelope` carries its slot in a cleartext header, and
  slot-ordered output reveals participation. Any of these voids the claim. X
  can also exceed the number of missing slots, so cover cannot be assigned
  unique slot labels.
- A batch, rather than a bare count, is covered only if it depends on the
  submissions through the count alone: uniform size, no slot or user label, a
  fresh random order, and real and cover messages indistinguishable to the
  observer. Existing random cover fails endpoint authentication and would need
  equivalent trusted downstream processing. The library should therefore
  expose the noise sampler, accountant and count release, and leave message
  construction out until a design covers it.
- Keep `EpochBatcher` and the runtime default unchanged.
- Refuse to construct a mechanism that fails the exact delta check, has
  `s = 0`, has epsilon outside (0, 1], or whose capacity is below `N + 2s`.
  Bound s before allocating the table.
- Never log or return u, X or `R_e` to the observer. For tests, inject u only
  through a non-public function, so no public path accepts a seed.

## 7. What a reviewer should check

1. The table sums to exactly 2^64 in `u128` and is symmetric.
2. E is a lower bound on `exp(epsilon) * 2^62`, checked with independent
   high-precision arithmetic. A test that rounds E up should fail.
3. Both hockey-stick directions are computed from the **same table the sampler
   uses**, including `y = 0` and `y = 2s+1`.
4. Brute-force enumeration equals D for the small shifts above, on both sides
   of the 0.4812 crossover.
5. First and last u of every cell map to the right X, for small shifts and for
   s = 15. No random sampling is needed for this test.
6. The scan has no early exit, and there is one draw per epoch with no redraw
   on retry.
7. Backlog rules hold: full enrolment is accepted, duplicates and late
   submissions are rejected, and adding one submission changes one epoch's
   real count by 1 and no other.
8. No other released field depends on participation.
9. Every report states epsilon, delta, k, adjacency and observer together.

## 8. What is not claimed

- **No ingress privacy.** An observer of client connections sees who submits.
  Connection metadata and participation at ingress are out of scope.
- **No timing privacy.** Emission time, lateness, batch construction time and
  sampler run time are not covered.
- **No downstream privacy.** PIR, storage, execution and reply traffic after
  the batch are out of scope, including their dependence on batch size.
- No protection of message contents, function selection or identities; other
  mechanisms address those.
- No protection against a compromised trusted component or a predictable
  random source.
- No protection for enrolment, for aggregate load, or for users beyond their
  assumed k.
- No end-to-end DP claim for Oblivion, and no DP claim for the current
  fixed-slot batcher.
- No independent review. This argument has not been audited.

## References

- The two-sided geometric distribution and its source are already cited in
  [AUTOSCALER_DP.md](AUTOSCALER_DP.md). That mechanism uses a different clamp
  and delta bound; do not reuse its formula here.
- [SAMPLER_AUDIT.md](SAMPLER_AUDIT.md) shows the project's earlier exact
  hockey-stick checks.
- Vuvuzela, which motivates noisy cover, is listed in
  [RELATED_WORK.md](RELATED_WORK.md). This design does not inherit its
  guarantees.
