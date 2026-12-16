![Coz](verifier/coz_logo_zami_white_450x273.png)

For Coz, please see the README in the [Main Coz Project.](https://github.com/Cyphrme/Coz)

# Using CozJS
CozJS needs no install step and no npm.  Download the prebuilt bundle and import
it as an ES module:

- `coz.min.js` for ES256, ES384, and ES512 with SHA-256, SHA-384, and SHA-512.
	Get it from this repository, from
	[GitHub raw](https://raw.githubusercontent.com/Cyphrme/CozJS/master/coz.min.js),
	or from [GitHub Pages](https://cyphrme.github.io/CozJS/verifier/coz.min.js).
- `noble/coz_noble.min.js`, a drop in replacement, additionally supports the
	algorithms SubtleCrypto lacks (ES256k, Ed25519, Ed25519ph, Ed448, Ed448ph,
	BLS12-381, and the hashes SHA-224, SHA3-224, SHA3-256, SHA3-384, SHA3-512,
	SHAKE128, and SHAKE256).  See "Optional noble bundle" below.
- `noble_pq/coz_noble_pq.min.js`, a drop in replacement, adds the noble
	bundle's algorithms and MLDSA65-Ed25519.  See "Optional noble PQ bundle"
	below.

Or clone the repository: `git clone https://github.com/Cyphrme/CozJS.git`.

(npm is not required.  The package is also listed on
[npm](https://www.npmjs.com/package/coze).)




## Errors
Coz errors are a `CozError` with a `code`, like Node's `err.code`.  The code
is one of the 16 in `Codes`, e.g. `MISSING_PAY`, and is the same string every
Coz implementation uses (see Go Coz's `test/errors.json`).  Error text is not
specification, so check the code:

```js
try {
	await Coz.Verify(raw, key);
} catch (e) {
	if (e.code === "MISSING_PAY") { /* ... */ }
}
```

A signature that fails to verify is not an error, so no code covers it.
`CodeMessages` describes each code.  CozJS differs from Go Coz in four ways:

- `CozError` is a JS-only extra, since Go's `Code` is itself the error.
- `CheckConsistent` is a JS-only extra that throws the error where
	`Consistent` returns false.
- Invalid JSON throws a `CozError` with code `JSON`, not a `SyntaxError`.
- `Revoke` and `RevokeWithKey` take an optional message, a JS-only extra.

A programming error, like passing an object where raw JSON is required, is
still a `TypeError`.

# Developing CozJS
## How to Build
##### Get CozJS

`git clone https://github.com/Cyphrme/CozJS.git`

##### Install esbuild

If using Go, esbuild can be installed with the following.

```
go install github.com/evanw/esbuild/cmd/esbuild@v0.27.0
```

[Alternatively, download esbuild's standalone binary from its installation
instructions][1].  esbuild can also be installed with npm, but npm is not needed.

##### Create the Coz distribution file. 

(See [join.js](join.js) for more instructions.)
```
esbuild join.js --bundle --format=esm --minify --outfile=coz.min.js
cp coz.min.js verifier/coz.min.js
```

## Simple Coz Verifier
The simple verifier is self-contained in `/verifier`.

- [Cyphr.me   hosted Power  Coz Verifier](https://cyphr.me/coz)
- [Cyphr.me   hosted Simple Coz Verifier](https://cyphr.me/coz_verifier_simple/coz.html)
- [Github.com hosted Simple Coz Verifier](https://cyphrme.github.io/CozJS/verifier/coz.html)

To run the simple verifier locally, especially useful for local development, use
the Go server.  

```sh
cd verifier
go run server.go
```

And then go to https://localhost:8082/coz.html in your browser. 


## Testing
CozJS uses <a href="https://github.com/Cyphrme/BrowserTestJS">BrowserTestJS</a>
for running unit tests in the browser. The test can run as a [Github
page.](https://cyphrme.github.io/CozJS/verifier/browsertest/browsertest.html)

For local development, use the Go server. 

```sh
cd verifier/browsertest
go run server.go
```

Then go to `https://localhost:8082`.


# CozJS Gotchas
- ⚠️ **Constant Time** ⚠️- Javascript is not constant time.  Until there's something available
	with constant time guarantees, like [constant time
	WASM](https://cseweb.ucsd.edu/~dstefan/pubs/renner:2018:ct-wasm.pdf), this
	library will be vulnerable to timing attacks as this problem is inherent to Javascript.

- ⚠️ **Duplicates** ⚠️- Duplicate detection is unavailable for Javascript objects
	as Javascript objects always have unique fields with last-value-wins. (This of
	course does not apply to strings or any serialized UTF-8 form).  The
	solution CozJS uses is that String/UTF-8/serialized form must be parsed with
	`Parse` (or checked with `CheckJSON`), which throws on duplicate names at any
	depth, lone surrogates (invalid UTF-8), and data after the top level value,
	like Go Coz.  This is slow and unfortunate, but for security reasons required
	as different versions of Javascript have different behaviors.
	
	In ES5, duplicates should fail in strict mode, which is the correct behavior
	for a JSON parser.  ES6 experienced regression, and objects in ES6
	terrifyingly permit duplicate fields with last-value-wins.  
	This is the wrong design decision for a plethora of reasons and the correct
	behavior is error-on-duplicate, but there's nothing we can do about that on
	our side without implementing our own primitives.  `Verify` and `Meta` therefore take the
	raw coz JSON string, not a parsed object, and like Go checks the exact signed
	bytes of `pay` (whitespace removed): duplicates, invalid UTF-8 and number or
	key spellings are never hidden by a parse and re-serialize.  Use `Parse` for
	any other incoming string.  Unknown members are allowed.  See notes on
	`test_Duplicate`.
	
	See also https://github.com/json5/json5-spec/issues/38#issuecomment-1224158640
 and https://262.ecma-international.org/5.1/#sec-C > It is a SyntaxError if
	strict mode code contains an ObjectLiteral with more > than one definition of
	any data property (11.1.5).


- **ES224 is not supported**.  Even though [FIPS
	186](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf) defines
	curves P-224, the [W3C recommendation omits
	it](https://www.w3.org/TR/WebCryptoAPI/#dfn-EcKeyGenParams) and thus is not
	implemented in Javascript.  Core CozJS supports ES256, ES384, and ES512, and
	the optional noble bundle adds ES256k, Ed25519, Ed25519ph, Ed448, Ed448ph,
	and BLS12-381.

- **Ed25519** — The W3C Web Cryptography API recommendation omits Ed25519, so an
	external package that implements the Ed25519 primitive is needed.  The
	optional noble bundle uses [Paul Miller's noble
	libraries](https://github.com/paulmillr/noble-curves) for Ed25519, Ed25519ph
	(prehash), and the other algorithms SubtleCrypto lacks.  The upcoming [FIPS
	186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5-draft.pdf)
	specifies Ed25519 support, which may eventually bring native SubtleCrypto
	Ed25519 to browsers.

- Javascript's `SubtleCrypto.sign(algorithm, key, data)` always hashes a message
	before signing while Go's ECDSA expects a digest to sign. This means that in
	Javascript messages must be passed for signing, while in Go only a digest is
	needed.

## Optional noble bundle
`noble/coz_noble.min.js` is a drop in replacement for `coz.min.js` that adds
ES256k, Ed25519, Ed25519ph, Ed448, Ed448ph, and BLS12-381, and the hashes
SHA-224, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, and SHAKE256, using
[@noble/curves](https://github.com/paulmillr/noble-curves) and
[@noble/hashes](https://github.com/paulmillr/noble-hashes).  The core and standard
bundles stay SubtleCrypto only with no dependencies, and without the noble bundle
these algorithms throw "unsupported alg" or "unsupported hash".  The noble
versions are pinned exactly at 2.5.0.

To build it without npm, clone noble at the 2.5.0 tags and point `BUILD.sh` at
the clones:
```
git clone --depth 1 --branch 2.5.0 https://github.com/paulmillr/noble-curves
git clone --depth 1 --branch 2.5.0 https://github.com/paulmillr/noble-hashes
NOBLE_CURVES=$PWD/noble-curves NOBLE_HASHES=$PWD/noble-hashes COZJS=$PWD ./BUILD.sh
```
esbuild bundles the TypeScript sources in noble's `src/` directories.  The
resulting `coz_noble.min.js` behaves the same as the committed one, but its
bytes differ slightly, because the npm packages hold JavaScript compiled by
noble's TypeScript build while git holds the TypeScript sources.  Both tag
commits are the commits npm published as 2.5.0.

Alternatively, `npm ci` installs the same pinned versions under
`node_modules`, and then `BUILD.sh` rebuilds the committed bundle exactly.

Like Go Coz, each algorithm signs `cad` as the message and, except
MLDSA65-Ed25519, signs deterministically, so signatures match Go byte for byte:

- ES256k signs SHA-256(`cad`) with low-S and rejects high-S.
- Ed25519 verifies with ZIP-215 rules (as Go's ed25519consensus).
- Ed25519ph verifies with ZIP-215 rules, like Ed25519 and Go Coz.
- Ed448 and Ed448ph verify cofactored, reject S >= L and non-canonical points,
	and allow low-order points, as Go Coz does.  They hash with 64 byte SHAKE256.
- BLS12-381 is min-signature BLS with the basic ciphersuite, like Go Coz.  It
	signs `cad` itself, since BLS hashes the message to the curve.  It rejects a
	prv of 0 or >= r, and a pub or sig that is infinity or outside the subgroup.
- MLDSA65-Ed25519 is the RFC 10073 composite, like Go Coz.  Both halves sign M'
	built from `cad`, and a sig is valid only if both verify.  The Ed25519 half
	verifies with ZIP-215 rules.  The ML-DSA-65 half is hedged, FIPS 204's
	default, so its sigs differ from Go's and from each other, but verify alike.
	MLDSA65-Ed25519 is only in the noble PQ bundle, described next.

## Optional noble PQ bundle
`noble_pq/coz_noble_pq.min.js` is a drop in replacement for `coz.min.js` that
adds everything the noble bundle adds, plus MLDSA65-Ed25519.  It is the only
bundle that uses
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
pinned exactly at 0.8.0.  Without it, MLDSA65-Ed25519 throws "unsupported alg".

To build it without npm, clone noble as above, plus post-quantum:
```
git clone --depth 1 -b 0.8.0 https://github.com/paulmillr/noble-post-quantum
NOBLE_CURVES=$PWD/noble-curves NOBLE_HASHES=$PWD/noble-hashes \
NOBLE_POST_QUANTUM=$PWD/noble-post-quantum COZJS=$PWD ./BUILD.sh
```
Alternatively, `npm ci` installs the pinned versions under `node_modules`.

The hashes are all of Go Coz's hashes.  Core computes the SHA-2 hashes marked
"core" and the noble bundle adds the rest, with the digest sizes Go Coz uses:

| Hash     | Digest bytes | Core | Noble bundle |
|----------|--------------|------|--------------|
| SHA-224  | 28           |      | yes          |
| SHA-256  | 32           | yes  | yes          |
| SHA-384  | 48           | yes  | yes          |
| SHA-512  | 64           | yes  | yes          |
| SHA3-224 | 28           |      | yes          |
| SHA3-256 | 32           |      | yes          |
| SHA3-384 | 48           |      | yes          |
| SHA3-512 | 64           |      | yes          |
| SHAKE128 | 32           |      | yes          |
| SHAKE256 | 64           |      | yes          |

SHAKE128 and SHAKE256 allow any output size, but like Go Coz they return a fixed
32 and 64 bytes.  Digests match Go byte for byte (`test/hashes.json`,
generated by `test/gen/hashes`).

The bundle registers its implementations with `RegisterAlgImpl` from
`algimpl.js`, which core checks before SubtleCrypto.




----------------------------------------------------------------------
# Attribution, Trademark Notice, and License
Coz and CozJS are released under The 3-Clause BSD License.

"Cyphr.me" is a trademark of Cypherpunk, LLC. The Cyphr.me logo is all rights
reserved Cypherpunk, LLC and may not be used without permission.

Coz is an open source project.  Use at your own risk.


[1]:https://esbuild.github.io/getting-started/#build-from-source
