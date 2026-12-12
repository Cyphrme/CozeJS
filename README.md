![Coz](verifier/coz_logo_zami_white_450x273.png)

For Coz, please see the README in the [Main Coz Project.](https://github.com/Cyphrme/Coz)

For your project use `coz.min.js`.  For the algorithms SubtleCrypto lacks
(ES256k, Ed25519, Ed25519ph, Ed448, Ed448ph), use the optional
`noble/coz_noble.min.js` instead.  See "Optional noble bundle" below.


# Developing CozJS
## How to Build
##### Install esbuild

If using Go, esbuild can be installed with the following.

```
go install github.com/evanw/esbuild/cmd/esbuild@v0.15.8
```

[Alternatively, see esbuild's installation instructions.][1]
Also, [CozJS npm](https://www.npmjs.com/package/coze).  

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
	the optional noble bundle adds ES256k, Ed25519, Ed25519ph, Ed448, and Ed448ph.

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
ES256k, Ed25519, Ed25519ph, Ed448, and Ed448ph using
[@noble/curves](https://github.com/paulmillr/noble-curves) and
[@noble/hashes](https://github.com/paulmillr/noble-hashes).  The core and standard
bundles stay SubtleCrypto only with no dependencies, and without the noble bundle
these algorithms throw "unsupported alg".  The noble versions are pinned exactly
in `package.json` (with integrity hashes in `package-lock.json`), so run `npm
ci` before building it.

Like Go Coz, each algorithm signs `cad` as the message and signs
deterministically, so signatures match Go byte for byte:

- ES256k signs SHA-256(`cad`) with low-S and rejects high-S.
- Ed25519 verifies with ZIP-215 rules (as Go's ed25519consensus).
- Ed25519ph verifies like Go's crypto/ed25519 (cofactorless, exact R bytes).
- Ed448 and Ed448ph verify cofactored, reject S >= L and non-canonical points,
	and allow low-order points, as Go Coz does.  They hash with 64 byte SHAKE256.

The bundle registers its implementations with `RegisterAlgImpl` from
`algimpl.js`, which core checks before SubtleCrypto.




----------------------------------------------------------------------
# Attribution, Trademark Notice, and License
Coz and CozJS are released under The 3-Clause BSD License.

"Cyphr.me" is a trademark of Cypherpunk, LLC. The Cyphr.me logo is all rights
reserved Cypherpunk, LLC and may not be used without permission.

Coz is an open source project.  Use at your own risk.


[1]:https://esbuild.github.io/getting-started/#build-from-source
