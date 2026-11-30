#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

/**
 * check-evidence-freshness — is the committed evidence snapshot still a
 * faithful measurement of the corpus?
 *
 * `check-docs-sync` compares README against `verifact/evidence-latest.json`.
 * That keeps CI deterministic but creates one blind spot: if the corpus moves
 * and nobody refreshes the snapshot, README keeps agreeing with a stale file
 * and every gate stays green. This script closes it by re-measuring.
 *
 * It must run on a machine that owns the full tree (fibemate + fibemate-core +
 * pqc-hw-bench + lookingglass + the TSA trees). A CI checkout that only has
 * some of them measures a different artefact set, so `verified` legitimately
 * differs — running this there would produce a gate that is red for the wrong
 * reason, every time. Hence: a local/pre-release gate, skipped explicitly when
 * the sibling repository is absent (never silently passed).
 *
 * Exit codes: 0 = snapshot is current, 1 = stale or unsupported environment,
 *             2 = snapshot missing/unreadable.
 */

const path = require('path');
const fs = require('fs');
const { crossRepoNumbers, readEvidence } = require('./check-docs-sync.cjs');

const FIELDS = ['docs', 'claims', 'verified', 'drift'];

function main() {
  const ev = readEvidence();
  if (ev.error) {
    console.error(`FAIL evidence snapshot: ${ev.error}`);
    console.error('      refresh with: node scripts/check-docs-sync.cjs --refresh-evidence');
    process.exit(2);
  }

  const live = crossRepoNumbers();
  if (live.skipped) {
    console.error(`SKIP freshness: ${live.skipped}`);
    console.error('      this check is only meaningful on a full tree; it is not counted as a pass');
    process.exit(1);
  }
  if (live.error) {
    console.error(`FAIL freshness: ${live.error} ${live.tail || ''}`.trim());
    process.exit(1);
  }

  const recorded = ev.doc.numbers;
  const diffs = FIELDS.filter((k) => Number(recorded[k]) !== Number(live[k]));
  if (diffs.length) {
    console.error('FAIL evidence snapshot is stale:');
    for (const k of diffs) console.error(`      ${k}: snapshot ${recorded[k]} != live ${live[k]}`);
    console.error('      the README still matches the snapshot, so docs-sync alone would stay green');
    console.error('      refresh with: node scripts/check-docs-sync.cjs --refresh-evidence');
    process.exit(1);
  }

  console.log(
    `OK   evidence snapshot is current: ${live.docs} docs / ${live.claims} claims / ` +
    `verified ${live.verified} / drift ${live.drift} (snapshot ${String(ev.doc.generatedAt).slice(0, 10)} @ ${String(ev.doc.source.commit).slice(0, 7)})`
  );
}

if (require.main === module) main();
