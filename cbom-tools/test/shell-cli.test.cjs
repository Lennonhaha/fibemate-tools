// SPDX-License-Identifier: Apache-2.0
'use strict';

// A shell script names its algorithm in an argument, so the library-call
// readers cannot see it and the bare-name rules see a name glued to '-'.
// These tests pin the reader that does see it, and pin the four shapes that
// must stay silent: a comment, a log line, a listing command, and a name
// that comes from a variable.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const SCAN_SCRIPT = path.join(__dirname, '..', 'cbom-scan.cjs');

function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-shell-'));
  try {
    for (const [rel, body] of Object.entries(files)) {
      const abs = path.join(dir, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, body, 'utf8');
    }
    const out = path.join(dir, 'bom.json');
    execFileSync(process.execPath, [SCAN_SCRIPT, '--dir', dir, '--out', out], {
      stdio: 'pipe',
      timeout: 15000,
    });
    return JSON.parse(fs.readFileSync(out, 'utf8'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function component(bom, name) {
  return bom.components.find((c) => c.name === name) || null;
}

function languagesOf(bom, name) {
  const comp = component(bom, name);
  assert.ok(comp, 'expected a ' + name + ' component');
  const prop = (comp.properties || []).find((p) => p.name === 'fibemate:implementationLanguages');
  return prop ? prop.value : null;
}

describe('shell command arguments are read as algorithm evidence', () => {
  it('openssl enc -aes-256-cbc reports AES-CBC, in shell', () => {
    const bom = scan({
      'deploy/encrypt.sh': '#!/bin/sh\nopenssl enc -aes-256-cbc -pbkdf2 -in plain.txt -out cipher.bin\n',
    });
    assert.ok(component(bom, 'AES-CBC'));
    assert.equal(languagesOf(bom, 'AES-CBC'), 'shell');
  });

  it('openssl dgst -sha256 reports SHA-256', () => {
    const bom = scan({
      'sign.sh': '#!/bin/bash\nopenssl dgst -sha256 -sign key.pem -out sig.bin message.txt\n',
    });
    assert.ok(component(bom, 'SHA-256'));
  });

  it('gpg --cipher-algo AES256 reports AES', () => {
    const bom = scan({
      'seal.sh': '#!/bin/sh\ngpg --cipher-algo AES256 --symmetric --output secret.gpg secret.txt\n',
    });
    assert.ok(component(bom, 'AES'));
  });

  it('.bash is read the same way as .sh', () => {
    const bom = scan({
      'run.bash': '#!/usr/bin/env bash\nopenssl enc -aes-128-gcm -in plain.txt -out sealed.bin\n',
    });
    assert.equal(languagesOf(bom, 'AES-GCM'), 'shell');
  });
});

describe('shapes that must stay silent', () => {
  it('a commented-out command is a mention, not a use', () => {
    const bom = scan({
      'note.sh': '#!/bin/sh\n# openssl enc -aes-256-cbc was the old call\necho done\n',
    });
    assert.equal(component(bom, 'AES-CBC'), null);
  });

  it('a quoted command passed to echo is a log line', () => {
    const bom = scan({
      'log.sh': '#!/bin/sh\necho "openssl enc -aes-256-cbc -pbkdf2"\n',
    });
    assert.equal(component(bom, 'AES-CBC'), null);
  });

  it('an unquoted command passed to echo is still a log line', () => {
    const bom = scan({
      'log2.sh': '#!/bin/sh\necho openssl enc -aes-256-cbc -pbkdf2\n',
    });
    assert.equal(component(bom, 'AES-CBC'), null);
  });

  it('a listing command names no algorithm of its own', () => {
    const bom = scan({
      'list.sh': '#!/bin/sh\nopenssl list -cipher-algorithms\n',
    });
    assert.equal(component(bom, 'AES-CBC'), null);
    assert.equal(component(bom, 'AES'), null);
  });

  it('a cipher name held in a variable is not recovered', () => {
    const bom = scan({
      'var.sh': '#!/bin/sh\nopenssl enc -$CIPHER -pbkdf2 -in plain.txt\n',
    });
    assert.equal(bom.components.length, 0);
  });

  it('openssl version names no algorithm', () => {
    const bom = scan({
      'version.sh': '#!/bin/sh\nopenssl version -a\n',
    });
    assert.equal(bom.components.length, 0);
  });
});

describe('printed text is not evidence, but a pipe still runs', () => {
  it('a quoted key type inside echo is a log line, not RSA', () => {
    const bom = scan({
      'notice.sh': '#!/bin/sh\necho "pki: roles with key_type=rsa key_bits=2048 are being retired"\n',
    });
    assert.equal(component(bom, 'RSA'), null);
  });

  it('a quoted key name inside echo on stderr is a log line, not ML-KEM', () => {
    const bom = scan({
      'check_key.sh': '#!/bin/sh\necho "expected an ML-KEM-768 key (-----BEGIN PRIVATE KEY-----) in key.pem" >&2\n',
    });
    assert.equal(component(bom, 'ML-KEM-768'), null);
    assert.equal(component(bom, 'ML-KEM'), null);
  });

  it('single quotes are the same scope as double quotes', () => {
    const bom = scan({
      'sq.sh': "#!/bin/sh\necho 'key_type=rsa key_bits=2048'\n",
    });
    assert.equal(component(bom, 'RSA'), null);
  });

  it('printf format arguments are printed text', () => {
    const bom = scan({
      'pf.sh': '#!/bin/sh\nprintf "%s\\n" "key_type=rsa"\n',
    });
    assert.equal(component(bom, 'RSA'), null);
  });

  it('an indented echo is still an echo', () => {
    const bom = scan({
      'ind.sh': '#!/bin/sh\n  echo "key_type=rsa"\n',
    });
    assert.equal(component(bom, 'RSA'), null);
  });

  it('an echo after a semicolon is still an echo', () => {
    const bom = scan({
      'semi.sh': '#!/bin/sh\ntrue; echo "key_type=rsa"\n',
    });
    assert.equal(component(bom, 'RSA'), null);
  });

  it('an openssl command after a pipe is a use, not a log line', () => {
    const bom = scan({
      'pipe.sh': '#!/bin/sh\necho "backing up" | openssl enc -aes-256-cbc -in a -out b\n',
    });
    assert.ok(component(bom, 'AES-CBC'), 'the command after the pipe must be read');
  });

  it('an echo that prints a key type does not hide the command it pipes into', () => {
    const bom = scan({
      'pipe2.sh': '#!/bin/sh\necho "rsa key_type=rsa" | openssl dgst -sha256 -sign k.pem\n',
    });
    assert.ok(component(bom, 'SHA-256'));
    assert.equal(component(bom, 'RSA'), null);
  });
});
