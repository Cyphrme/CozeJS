# AGENTS.md

**CozJS** is the JavaScript implementation of the
[Coz](https://github.com/Cyphrme/Coz) cryptographic JSON messaging
specification, for browsers (W3C SubtleCrypto) and Node. The Go reference
implementation, [Cyphrme/Coz](https://github.com/Cyphrme/Coz), is the canonical
source, and CozJS must behave the same way. Any divergence is a deliberate
extra and is noted in its doc comment and in the README.

Supported algorithms are ES256, ES384, and ES512 through SubtleCrypto. The
optional noble bundle (`noble/coz_noble.min.js`) adds ES256k, Ed25519,
Ed25519ph, Ed448, Ed448ph, and BLS12-381. The optional noble PQ bundle
(`noble_pq/coz_noble_pq.min.js`) adds those and MLDSA65-Ed25519.

> [!NOTE]
> The project was formerly named "Coze" / "CozeJS". Use "Coz" and "CozJS".

## Build and test
npm is not needed. The bundles are built with esbuild, pinned to 0.27.0:

```sh
go install github.com/evanw/esbuild/cmd/esbuild@v0.27.0
COZJS=$PWD ./BUILD.sh
```

Or use esbuild's standalone binary. `BUILD.sh` builds `coz.min.js`,
`all/coz_all.min.js`, `standard/coz_standard.min.js` and the copies in
`verifier/`. It builds `noble/coz_noble.min.js` only when `NOBLE_CURVES` and
`NOBLE_HASHES` point at checkouts of the noble 2.5.0 tags (see `BUILD.sh`).
It builds `noble_pq/coz_noble_pq.min.js` only when those and
`NOBLE_POST_QUANTUM` point at checkouts of the pinned noble tags.
Commit rebuilt bundles together with their `.map` files whenever a source file
they include changes.

- Test: `node --test test/*.test.mjs` (`npm test` runs the same thing)
- In-browser tests are in the BrowserTestJS submodule at `verifier/browsertest`
  (`git submodule update --init`).
- The verifier app is `verifier/coz.html`. Serve the repo with any static
  server and open it.

## Test vectors
`test/vectors.json` and `test/errors.json` are identical copies of Coz's. Never
edit them here. Regenerate it with `cd test/gen && go run .`, which copies it
from the Coz version pinned in `test/gen/go.mod` and also rewrites
`test/golden.json`. Don't commit `golden.json` changes, since the ECDSA
signatures in it are random. Bump the pin only when asked.
`test/shared.mjs` runs `vectors.json` against the core, noble, and noble PQ
bundles.
A case for an alg a bundle lacks is skipped, with the alg named in the skip.

## Architecture
| File           | Purpose                                               |
| :------------- | :---------------------------------------------------- |
| `errors.js`    | Error codes and CozError, like Go's errors.go         |
| `canon.js`     | Canonicalization: field ordering and canonical forms  |
| `alg.js`       | Algorithm definitions: cipher suite parameter sets    |
| `coz.js`       | Signing, verification, and coz object checks          |
| `key.js`       | Key generation, thumbprints, revocation               |
| `cryptokey.js` | W3C CryptoKey conversion and SubtleCrypto integration |
| `algimpl.js`   | Registry for optional alg and hash implementations    |
| `json.js`      | Raw JSON member scanning and duplicate detection      |
| `noble/`       | Optional noble implementations                        |
| `noble_pq/`    | Optional noble PQ implementation of MLDSA65-Ed25519   |
| `typedef.js`   | JSDoc types                                           |
| `join.js`      | Entry point that re-exports the core modules          |

## Conventions
- Pure ESM, plain JavaScript, no TypeScript. Prefer `const`; never use `var`.
- No runtime dependencies in core. Only the noble bundle uses noble.
- Commit messages start with a label: `fix:`, `feat:`, `refactor:`, `test:`,
  `doc:`, `perf:`, `build:`. Use `spec:` for normative spec changes.
- Every function has a doc comment saying what it does and, if not obvious,
  why. Keep short line comments for non-obvious idioms.
- Keep tests compact: table driven, short names, nothing that repeats an
  unchanged path. New files only when they follow an existing pattern.
- Wrap Markdown at 80 columns.
- Every error Go gives a code throws a `CozError` with the same code, from
  `test/errors.json`. Error text is not specification.
- Error messages match Go's wording where JavaScript allows. JavaScript has no
  nil, so say "missing", not "is nil".

## Security
This is a cryptographic library.
- JavaScript gives no constant-time guarantees, so timing attacks are possible.
- JavaScript objects accept duplicate keys. `Verify` and `Meta` take the raw
  coz string and check the exact signed bytes of `pay`. Use `Parse` or
  `CheckJSON` on serialized JSON; they throw on duplicate names.
- ECDSA signatures must be low-S.
- Never commit private keys that protect anything real.

## Agent personas
`.agent` is an optional git submodule of extra agent instructions
(`git submodule update --init .agent`).
