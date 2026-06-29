# safe-multi-root-sandbox

A multi-root filesystem sandbox for tool runtimes, with explicit defense
against the **prefix-attack** class of path-traversal bugs.

## The problem

The naive "is this path safe?" check is:

```js
if (path.resolve(p).startsWith('/data/state')) {
  // safe
}
```

This is **broken**. Consider:

```
/data/state         (allowed root)
/data/state-evil    (attacker-created sibling)
```

`'/data/state-evil/secret.txt'.startsWith('/data/state')` is `true`. The
attacker escapes the sandbox by naming a directory after the root with an
appended string.

This bug pattern shows up in:

- AI agent tool runtimes that sandbox `read_file` / `write_file` / `execute_command`
- Web servers that validate `..` traversal
- Build systems that restrict which directories a config can touch
- Code editors that restrict extension APIs

This package also handles the **multi-root** case: many tool runtimes need
to reach TWO or more sibling directories (e.g., code + state, or code +
data + cache) without granting access to the parent.

## Install

```bash
npm install @jackaier/safe-multi-root-sandbox
```

## Usage

```js
import { createMultiRootSandbox, SandboxError } from '@jackaier/safe-multi-root-sandbox';

const sb = createMultiRootSandbox({
  roots: ['/data/code', '/data/state'],
});

sb.assertSafe('/data/state/memory/x.md');    // ✅ returns resolved path
sb.assertSafe('/data/code/src/main.js');     // ✅
sb.assertSafe('/data/state-evil/x.md');      // ❌ throws SandboxError

sb.isSafe('/data/state-evil/x.md');          // false (no throw)

try {
  sb.assertSafe('/etc/passwd');
} catch (e) {
  if (e instanceof SandboxError) {
    console.error(e.info);   // { path, resolved, roots }
  }
}
```

## API

### `createMultiRootSandbox({ roots })` → sandbox

| Field     | Type       | Description                                       |
|-----------|------------|---------------------------------------------------|
| `roots`   | `string[]` | Absolute (or cwd-relative) paths of allowed roots. Required, non-empty. |

**Returns** an object with:

| Method                          | Description                                              |
|---------------------------------|----------------------------------------------------------|
| `assertSafe(p)` → `string`      | Throws `SandboxError` if `p` is outside all roots; else returns the resolved absolute path. |
| `isSafe(p)` → `boolean`         | Same check, no throw.                                    |
| `roots` (getter) → `string[]`   | The normalised, de-duplicated root list (defensive copy). |

### `SandboxError`

Subclass of `Error` with a `.info` property:

```ts
{
  path: string;       // the input path (as supplied)
  resolved: string;   // absolute, normalised
  roots: string[];    // the allowed roots (defensive copy)
}
```

## Defence details

- **Prefix-attack defence**: the check is `resolved === root || resolved.startsWith(root + path.sep)`. Bare `startsWith(root)` would re-introduce the bug.
- **Relative-segment resolution**: `./`, `../`, redundant slashes are normalised by `path.resolve` before checking, so a path that traverses OUT of a root via `..` is correctly rejected.
- **Strict equality on the root itself**: a path equal to the root is allowed (useful for `list_dir` calls on the root). A trailing slash variant (`/foo/`) is treated the same as `/foo`.

## Test

```bash
npm test
```

## License

MIT — see [LICENSE](./LICENSE).