# jit-sc — JIT timing side-channel harness

Status: harness only. Nothing here measures ML-KEM, and nothing here supports a
claim about any cipher.

## Why this directory exists

`fibemate/docs/research/sca-claims.md` lists six controls, and every one of them
proves that the analysis engine **rejects** things it should reject. None proves
that it can **detect** a leak that is really there. That gap is recorded in that
file as the `missing` row of the controls table, and this is where it gets
closed.

`positive-control.cjs` builds a deliberate timing defect and asks the engine to
find it, plus two arms that must stay quiet so that "it fired" cannot be
confused with "it always fires".

| arm | what it does | expected |
|---|---|---|
| `leaky` | the secret bit decides the iteration count (150 vs 300 units) | must fire |
| `balanced` | identical instruction stream for both bits; only a final blend depends on the bit | must stay quiet |
| `idle` | no secret at all | must stay quiet |

## Results (node v22.22.3, Ryzen 5 5600U, 2,000 samples per group, 200 permutations)

| seed | leaky t | leaky Δ | balanced t | idle t | verdict |
|---:|---:|---:|---:|---:|---|
| 20261212 | −25.75 | −5,223 ns | −0.24 | 0.31 | qualify |
| 7 | −27.93 | −4,236 ns | 0.17 | 0.66 | qualify |
| 20261213 | −26.94 | −6,110 ns | −0.87 | 0.21 | qualify |

`null_p99` is 2.4-2.9 across the three runs, so the leak clears the null by an
order of magnitude while both quiet arms sit inside it.

Note that the absolute means move a lot between runs (the `idle` arm measured
14.7 µs in one run and 20.9 µs in another, because core frequency and load are
not controlled). The paired differences do not move. That is the whole argument
for paired sampling: absolute timings are not comparable across runs, paired
deltas are.

## The fixture bug the harness caught

The first version of `balanced` split the work as `work(UNITS + extra) +
work(UNITS - extra)`, which is 300 iterations in both cases. It fired at
`t = 2.98`, just past `null_p99 = 2.34`, with a 180 ns gap. That was not a false
positive: one long loop plus one zero-iteration loop genuinely does not cost the
same as two medium loops. The harness was right and the fixture was wrong.

The current version has a single loop body and selects the result arithmetically,
so the executed instruction stream is the same for both bits.

## Run it

```bash
node jit-sc/positive-control.cjs                          # defaults
node jit-sc/positive-control.cjs --n 4000 --seed 7        # more samples
node jit-sc/positive-control.cjs --units 400 --n 500      # bigger effect
```

Exit codes: `0` both requirements met, `1` an arm behaved wrongly, `2` shape
failure. The shape check prints before any number, and a shape failure prints no
conclusion.

## What this does not establish

- That the engine can see a leak smaller than ~4 µs at n = 2,000. The detection
  floor has not been characterised; a power analysis at several effect sizes is
  the next step, not a claim that can be inferred from one arm.
- Anything about Wasm, ML-KEM, or hardware. A JS branch is not a cache line.
- That `balanced` is a constant-time primitive. It is a harness fixture whose
  instruction stream is bit-independent, nothing more.
