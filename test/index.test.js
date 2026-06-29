// Tests for @jackaier/safe-multi-root-sandbox.
//
// All tests use SYNTHETIC paths under /tmp/sandbox-test-*. No real filesystem
// paths, no real company names.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { createMultiRootSandbox, SandboxError } from '../src/index.js';

const ROOT_A = fs.mkdtempSync(path.join(os.tmpdir(), 'sandbox-test-a-'));
const ROOT_B = fs.mkdtempSync(path.join(os.tmpdir(), 'sandbox-test-b-'));
const EVIL_SIBLING_A = ROOT_A + '-evil';

test('createMultiRootSandbox: requires non-empty roots array', () => {
  assert.throws(() => createMultiRootSandbox(),                 /roots.*non-empty/);
  assert.throws(() => createMultiRootSandbox({ roots: [] }),    /roots.*non-empty/);
  assert.throws(() => createMultiRootSandbox({ roots: 'x' }),  /roots.*non-empty/);
});

test('allows paths under any registered root', () => {
  const sb = createMultiRootSandbox({ roots: [ROOT_A, ROOT_B] });
  assert.equal(sb.assertSafe(ROOT_A), path.resolve(ROOT_A));
  assert.equal(sb.assertSafe(ROOT_B), path.resolve(ROOT_B));
  assert.equal(
    sb.assertSafe(path.join(ROOT_A, 'foo', 'bar.md')),
    path.resolve(path.join(ROOT_A, 'foo', 'bar.md'))
  );
});

test('isSafe returns boolean (does not throw)', () => {
  const sb = createMultiRootSandbox({ roots: [ROOT_A] });
  assert.equal(sb.isSafe(ROOT_A),                  true);
  assert.equal(sb.isSafe(path.join(ROOT_A, 'x')), true);
  assert.equal(sb.isSafe(ROOT_B),                  false);
  assert.equal(sb.isSafe('/etc/passwd'),           false);
});

test('REJECTS paths outside all roots with SandboxError', () => {
  const sb = createMultiRootSandbox({ roots: [ROOT_A, ROOT_B] });
  assert.throws(() => sb.assertSafe('/tmp/outside.txt'), (e) => {
    assert.ok(e instanceof SandboxError);
    assert.equal(e.info.resolved, path.resolve('/tmp/outside.txt'));
    assert.deepEqual(e.info.roots.sort(), [ROOT_A, ROOT_B].sort());
    return /escapes allowed directories/.test(e.message);
  });
});

test('CRITICAL: prefix-attack defense (sibling with shared prefix is rejected)', () => {
  // ROOT_A is /tmp/sandbox-test-a-XXXX.
  // ROOT_A + '-evil' is a sibling directory that SHARES the prefix.
  // The classic buggy impl uses startsWith(ROOT_A) which would accept this.
  const sb = createMultiRootSandbox({ roots: [ROOT_A] });
  assert.throws(() => sb.assertSafe(EVIL_SIBLING_A), SandboxError);
  assert.throws(() => sb.assertSafe(path.join(EVIL_SIBLING_A, 'secret.txt')), SandboxError);
  assert.equal(sb.isSafe(EVIL_SIBLING_A), false);
});

test('exact root path is allowed (no trailing slash required)', () => {
  const sb = createMultiRootSandbox({ roots: [ROOT_A] });
  // Bare root, with trailing slash, with redundant slashes — all should be allowed.
  assert.equal(sb.isSafe(ROOT_A),            true);
  assert.equal(sb.isSafe(ROOT_A + '/'),      true);
  assert.equal(sb.isSafe(ROOT_A + '//'),     true);
});

test('resolves relative segments (./, ../) before checking', () => {
  const sb = createMultiRootSandbox({ roots: [ROOT_A] });
  const messy = path.join(ROOT_A, '.', 'src', '..', 'src', 'x.md');
  assert.equal(sb.assertSafe(messy), path.join(ROOT_A, 'src', 'x.md'));
});

test('rejects paths that traverse OUT of a root via ..', () => {
  const sb = createMultiRootSandbox({ roots: [ROOT_A] });
  // ROOT_A/../ROOT_B is NOT under ROOT_A.
  const escape = path.join(ROOT_A, '..', path.basename(ROOT_B), 'secret.txt');
  assert.equal(sb.isSafe(escape), false);
  assert.throws(() => sb.assertSafe(escape), SandboxError);
});

test('roots getter exposes the normalised, de-duplicated list', () => {
  const sb = createMultiRootSandbox({
    roots: [ROOT_A + '/', ROOT_A, ROOT_B, ROOT_B + '///'],
  });
  const r = sb.roots;
  assert.equal(r.length, 2);
  assert.ok(r.includes(path.resolve(ROOT_A)));
  assert.ok(r.includes(path.resolve(ROOT_B)));
  // Should be a defensive copy.
  r.push('/tmp/mutated');
  assert.equal(sb.roots.length, 2);
});

test('handles empty / non-string inputs gracefully', () => {
  const sb = createMultiRootSandbox({ roots: [ROOT_A] });
  // Empty string → SandboxError (treated as out-of-sandbox, like cwd-relative ".").
  assert.throws(() => sb.assertSafe(''), SandboxError);
  // Non-string (null, undefined, number) → either SandboxError or TypeError.
  // We just require "throws something" — the user shouldn't be passing these anyway.
  assert.throws(() => sb.assertSafe(null));
  assert.throws(() => sb.assertSafe(undefined));
  assert.throws(() => sb.assertSafe(123));
  assert.equal(sb.isSafe(null),      false);
  assert.equal(sb.isSafe(undefined), false);
  assert.equal(sb.isSafe(''),        false);
});