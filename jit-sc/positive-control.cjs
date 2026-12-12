#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// positive-control.cjs - can the paired-sampling engine see a leak that is
// really there?
//
// The SCA work in fibemate/docs/research/sca-claims.md rests on six controls
// that all prove the engine rejects things it should reject. None of them
// proves it can detect a leak that exists. This file supplies that missing
// positive control, and pairs it with a specificity check so that "it fired"
// cannot be confused with "it always fires".
//
// Three arms, same measurement loop, same warmup:
//   leaky     secret bit decides the iteration count        -> must fire
//   balanced  total work is equal for both bits             -> must not fire
//   idle      no secret at all                              -> must not fire
//
// Exit codes: 0 both requirements met, 1 an arm behaved wrongly, 2 shape fail.
//
// What this establishes: the statistic detects a timing difference of the size
// built into `leaky`, in this runtime, at this sample size.
// What it does not establish: anything about ML-KEM, WASM, or real hardware.

'use strict';

const { hrtime } = process;

const argv = process.argv.slice(2);
const arg = (name, dflt) => {
  const i = argv.indexOf('--' + name);
  return i === -1 ? dflt : Number(argv[i + 1]);
};

const N = arg('n', 2000);
const SHUFFLES = arg('shuffles', 200);
const UNITS = arg('units', 150);
let seed = arg('seed', 20261212) >>> 0;

const sink = { v: 0 };
const A = new Float64Array(64).fill(1.0000001);
const B = new Float64Array(64).fill(0.9999999);

// A fixed cost per unit that the optimiser cannot delete: the result is read.
function work(units) {
  let acc = 0;
  for (let u = 0; u < units; u++) {
    for (let i = 0; i < 64; i++) acc += A[i] * B[i];
  }
  sink.v += acc;
}

// The defect under test: the iteration count is a function of the secret bit.
function leaky(bit) {
  work(bit ? UNITS * 2 : UNITS);
}

// Balanced: the instruction stream is identical for both bits. The loop count
// is always 2 * UNITS; only the final blend depends on the bit, and that is one
// multiply-add. This is the specificity check for the harness, not a real
// constant-time primitive.
//
// First version of this arm split the work as work(UNITS+extra) +
// work(UNITS-extra). That variant fired at t = 2.98 (two calls, 300 iterations
// total, both cases) and the gap was real: one long loop and one zero-iteration
// loop do not cost the same as two medium loops. The harness was right and the
// fixture was wrong, which is the reason this arm now has a single loop body.
function balanced(bit) {
  let a = 0;
  let b = 0;
  for (let u = 0; u < UNITS; u++) {
    for (let i = 0; i < 64; i++) a += A[i] * B[i];
    for (let i = 0; i < 64; i++) b += A[i] * B[i];
  }
  sink.v += a + (b - a) * bit;
}

function idle() {
  work(UNITS * 2);
}

function timeOne(fn, bit) {
  const t0 = hrtime.bigint();
  fn(bit);
  const t1 = hrtime.bigint();
  return Number(t1 - t0);
}

function mean(xs) {
  let s = 0;
  for (const x of xs) s += x;
  return s / xs.length;
}

function variance(xs, m) {
  let s = 0;
  for (const x of xs) s += (x - m) * (x - m);
  return xs.length > 1 ? s / (xs.length - 1) : 0;
}

function welch(a, b) {
  const ma = mean(a);
  const mb = mean(b);
  const va = variance(a, ma);
  const vb = variance(b, mb);
  const se = Math.sqrt(va / a.length + vb / b.length);
  return { t: se === 0 ? 0 : (ma - mb) / se, ma, mb, va, vb, se };
}

// Deterministic xorshift so a run is reproducible from the seed alone.
function rand() {
  seed ^= seed << 13;
  seed ^= seed >>> 17;
  seed ^= seed << 5;
  return (seed >>> 0) / 4294967296;
}

// Interleaved sampling: measure a fixed-secret sample and a random-secret
// sample next to each other, in a coin-flip order, so drift hits both groups.
function sample(fn, n) {
  const fixed = [];
  const random = [];
  for (let i = 0; i < n; i++) {
    const bitR = rand() < 0.5 ? 0 : 1;
    if (rand() < 0.5) {
      fixed.push(timeOne(fn, 0));
      random.push(timeOne(fn, bitR));
    } else {
      random.push(timeOne(fn, bitR));
      fixed.push(timeOne(fn, 0));
    }
  }
  return { fixed, random };
}

function permutationNull(a, b, shuffles) {
  const pool = a.concat(b);
  const n = a.length;
  const out = [];
  for (let s = 0; s < shuffles; s++) {
    for (let i = pool.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1));
      const tmp = pool[i];
      pool[i] = pool[j];
      pool[j] = tmp;
    }
    out.push(Math.abs(welch(pool.slice(0, n), pool.slice(n)).t));
  }
  out.sort((x, y) => x - y);
  return out;
}

function warmup(fn, rounds) {
  for (let i = 0; i < rounds; i++) fn(i & 1);
}

function runArm(name, fn, wantSignal) {
  warmup(fn, 40000);
  const { fixed, random } = sample(fn, N);
  const w = welch(fixed, random);
  const nulls = permutationNull(fixed, random, SHUFFLES);
  const p99 = nulls[Math.floor(nulls.length * 0.99)];
  const over = nulls.filter((v) => v >= Math.abs(w.t)).length;
  return {
    arm: name,
    wantSignal,
    n: N,
    mean_fixed_ns: Math.round(w.ma),
    mean_random_ns: Math.round(w.mb),
    delta_ns: Math.round(w.ma - w.mb),
    t: Number(w.t.toFixed(2)),
    null_p99: Number(p99.toFixed(2)),
    null_max: Number(nulls[nulls.length - 1].toFixed(2)),
    perm_p: Number(((over + 1) / (nulls.length + 1)).toFixed(4)),
    fired: Math.abs(w.t) > p99,
  };
}

function main() {
  if (!Number.isFinite(N) || N < 100) {
    console.log('SHAPE CHECK: FAIL - n must be >= 100');
    console.log('NO CONCLUSION PRODUCED');
    return 2;
  }
  console.log('=== SHAPE CHECK ===');
  console.log('samples per group :', N);
  console.log('permutations      :', SHUFFLES);
  console.log('work units        :', UNITS, '(leaky doubles for bit=1)');
  console.log('seed              :', seed);
  console.log('node              :', process.version);
  console.log('SHAPE CHECK: OK');
  console.log('=== END SHAPE CHECK ===\n');

  const arms = [
    runArm('leaky', (b) => leaky(b), true),
    runArm('balanced', (b) => balanced(b), false),
    runArm('idle', () => idle(), false),
  ];

  console.log('arm        want    mean_fixed_ns  mean_random_ns   delta_ns       t   null_p99  perm_p  fired');
  for (const a of arms) {
    console.log(
      a.arm.padEnd(10) +
        String(a.wantSignal).padEnd(8) +
        String(a.mean_fixed_ns).padStart(13) +
        String(a.mean_random_ns).padStart(16) +
        String(a.delta_ns).padStart(11) +
        String(a.t).padStart(8) +
        String(a.null_p99).padStart(11) +
        String(a.perm_p).padStart(8) +
        String(a.fired).padStart(7)
    );
  }

  const leakyArm = arms[0];
  const quietArms = arms.slice(1);
  const okSignal = leakyArm.fired === true;
  const okSpecificity = quietArms.every((a) => a.fired === false);

  console.log('\npositive control (leaky must fire)      :', okSignal ? 'PASS' : 'FAIL');
  console.log('specificity (balanced/idle must not)    :', okSpecificity ? 'PASS' : 'FAIL');
  if (okSignal && okSpecificity) {
    console.log('\nENGINE QUALIFIED: it detects a deliberate timing leak of ~' +
      Math.abs(leakyArm.delta_ns) + ' ns at n=' + N + ', and stays quiet otherwise.');
    console.log('This is a statement about the harness, not about any cipher.');
    return 0;
  }
  if (okSignal && !okSpecificity) {
    console.log('\nNOT QUALIFIED: an arm that must stay quiet fired. The engine is');
    console.log('not specific; any negative result it produces is uninterpretable.');
    return 1;
  }
  console.log('\nNOT QUALIFIED: the deliberate leak was not detected. Either the');
  console.log('effect is too small for this sample size, or the measurement is');
  console.log('buried in noise. Do not cite negative results from this engine.');
  return 1;
}

process.exitCode = main();
