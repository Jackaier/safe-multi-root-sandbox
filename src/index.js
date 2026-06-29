// safe-multi-root-sandbox — Multi-root filesystem sandbox with prefix-attack defense.
//
// PROBLEM THIS SOLVES:
//   Many tool runtimes (AI agents, code editors, build servers) need to let
//   an untrusted component reach a "sandboxed" set of paths. The naive
//   implementation is:
//
//       if (resolved.startsWith(allowedRoot)) { ... }
//
//   This is BROKEN — `/data/state-evil/foo` will pass
//   `startsWith('/data/state')`. We call this the "prefix attack".
//
//   Most tools also need to reach MULTIPLE sibling directories (code + state,
//   code + data + cache, ...). Hard-coding a single allowed root forces
//   either "too permissive" (root `/`) or "too restrictive" (only one dir).
//
// SOLUTION:
//   1. Allow a LIST of roots. Each path must equal a root OR be a strict
//      child (`root + path.sep`).
//   2. Resolve relative segments (./, ../) before checking.
//   3. Throw with a useful error message including the actual resolved
//      path and the list of allowed roots.
//
// USAGE:
//   import { createMultiRootSandbox } from '@jackaier/safe-multi-root-sandbox';
//
//   const sb = createMultiRootSandbox({
//     roots: ['/data/code', '/data/state'],
//   });
//
//   sb.assertSafe('/data/state/memory/x.md');   // ✅ ok
//   sb.assertSafe('/data/state-evil/x.md');     // ❌ throws SandboxError
//   sb.isSafe('/data/state-evil/x.md');         // false (no throw)

import path from 'node:path';

/**
 * SandboxError — thrown when a path is outside all allowed roots.
 */
export class SandboxError extends Error {
  constructor(message, info) {
    super(message);
    this.name = 'SandboxError';
    this.info = info;   // { path, resolved, roots }
  }
}

/**
 * Normalise a root path. Always returns an absolute path with no trailing
 * separator, so equality checks (`resolved === root`) work correctly.
 */
function normaliseRoot(root) {
  if (typeof root !== 'string' || root.length === 0) {
    throw new TypeError(`createMultiRootSandbox: root must be a non-empty string, got ${typeof root}`);
  }
  return path.resolve(root).replace(/[\\/]+$/, '');
}

/**
 * Create a multi-root sandbox.
 *
 * @param {object} options
 * @param {string[]} options.roots - List of allowed root directories (absolute or relative-to-cwd).
 * @returns {{ assertSafe: (p: string) => string, isSafe: (p: string) => boolean, roots: string[] }}
 */
export function createMultiRootSandbox({ roots } = {}) {
  if (!Array.isArray(roots) || roots.length === 0) {
    throw new TypeError('createMultiRootSandbox: `roots` must be a non-empty array of strings');
  }

  // Normalise once at construction time.
  const normalised = roots.map(normaliseRoot);
  // De-duplicate (a/b and a/b/ both normalise to a/b).
  const uniqueRoots = Array.from(new Set(normalised));

  /**
   * Resolve a path against each allowed root and return the first match.
   * Returns null if the path is outside all roots.
   */
  function findMatchingRoot(p) {
    if (typeof p !== 'string' || p.length === 0) return null;
    const resolved = path.resolve(p);
    for (const root of uniqueRoots) {
      if (resolved === root) return root;
      // CRITICAL: use `root + path.sep` (not bare startsWith) to prevent
      // prefix attacks where `/data/state-evil/foo` would otherwise pass
      // `startsWith('/data/state')`.
      if (resolved.startsWith(root + path.sep)) return root;
    }
    return null;
  }

  /**
   * Throw if `p` is outside all allowed roots. Returns the resolved
   * absolute path on success (useful for callers that want to chain).
   */
  function assertSafe(p) {
    const resolved = path.resolve(p);
    const matched = findMatchingRoot(resolved);
    if (matched === null) {
      throw new SandboxError(
        `Path escapes allowed directories: ${p} (resolves to ${resolved}); ` +
        `allowed roots: ${uniqueRoots.join(', ')}`,
        { path: p, resolved, roots: uniqueRoots.slice() }
      );
    }
    return resolved;
  }

  /**
   * Boolean check — does NOT throw.
   */
  function isSafe(p) {
    return findMatchingRoot(p) !== null;
  }

  return {
    assertSafe,
    isSafe,
    /** Exposed for introspection / debugging. */
    get roots() { return uniqueRoots.slice(); },
  };
}

export default { createMultiRootSandbox, SandboxError };