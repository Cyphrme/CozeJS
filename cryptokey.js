"use strict";

import * as Coz from './coz.js';
import * as Alg from './alg.js';
import * as CZK from './key.js';
import { CozError } from './errors.js';
import {
	isEmpty
} from './coz.js';


export {
	CryptoKey,
	SigToLowS,
	IsSigLowS,
};

/**
@typedef {import('./typedef.js').B64}      B64
@typedef {import('./typedef.js').Alg}      Alg
@typedef {import('./typedef.js').Sig}      Sig
@typedef {import('./typedef.js').Hsh}      Hsh
@typedef {import('./typedef.js').Key}      Key
@typedef {import('./typedef.js').Crv}      Crv
@typedef {import('./typedef.js').Msg}      Msg
*/


/**
verifyKeys caches the imported public CryptoKey and thumbprint of a Coz key object, with the
alg and pub they came from, since importing and hashing cost.
@type {WeakMap<Key, {alg: Alg, pub: B64, key?: Promise<CryptoKey>, tmb?: Promise<B64>}>}
 */
const verifyKeys = new WeakMap();

var CryptoKey = {
	/**
	New returns a ECDSA CryptoKeyPair. 
	https://developer.mozilla.org/en-US/docs/Web/API/CryptoKeyPair
	@param  {Alg}           [alg=ES256] - Alg of the key to generate. (e.g. "ES256")
	@return {CryptoKeyPair}
	@throws {error}         Error, SyntaxError, DOMException, TypeError
	*/
	New: async function (alg) {
		if (isEmpty(alg)) {
			alg = Alg.Algs.ES256;
		}
		// Javascript only supports ECDSA, and doesn't support ES192 or ES224.  See
		// https://developer.mozilla.org/en-US/docs/Web/API/EcdsaParams
		switch (alg) {
			case Alg.Algs.ES256:
			case Alg.Algs.ES384:
			case Alg.Algs.ES512:
				return await window.crypto.subtle.generateKey({
					name: Alg.GenAlgs.ECDSA,
					namedCurve: Alg.Curve(alg)
				},
					true,
					["sign", "verify"]
				);
			default:
				throw new CozError("UNKNOWN_ALG", "CryptoKey.New: Unsupported key algorithm:" + alg);
		}
	},

	/**
	FromCozKey returns a Javascript CryptoKey from a Coz Key.  Only supports
	ECDSA because of Crypto.subtle limitations.  Throws error on invalid keys.
	https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/importKey#JSON_Web_Key
	@param   {Key}        cozKey           Coz key.
	@param   {boolean}    [public=false]   Return only a public key.
	@returns {CryptoKey}
	@throws  {error}                Error, SyntaxError, DOMException, TypeError
	*/
	FromCozKey: async function (cozKey, onlyPublic) {
		if (Alg.Genus(cozKey.alg) != Alg.GenAlgs.ECDSA) {
			throw new CozError("UNKNOWN_ALG", "CryptoKey.FromCozKey: unsupported CryptoKey algorithm: " + cozKey.alg);
		}

		// Reuse the cached public CryptoKey unless alg or pub changed.
		const isPublic = isEmpty(cozKey.prv) || onlyPublic;
		const cached = verifyKeys.get(cozKey);
		if (isPublic && cached !== undefined && cached.alg === cozKey.alg && cached.pub === cozKey.pub
			&& cached.key !== undefined) { // An entry may hold only a thumbprint.
			return await cached.key;
		}

		// Create a new JWK that can be used to create and "import" a CryptoKey.
		// JWK fields x, y, d are W3C/JOSE standard names — NOT Coz field names.
		var jwk = {};
		jwk.use = Alg.Uses.Sig;
		jwk.crv = Alg.Curve(cozKey.alg);
		jwk.kty = Alg.FamAlgs.EC;

		let half = Alg.PubSize(cozKey.alg) / 2;
		let xyab = await Coz.B64ToUint8Array(cozKey.pub);
		jwk.x = await Coz.ArrayBufferTo64ut(xyab.slice(0, half));
		jwk.y = await Coz.ArrayBufferTo64ut(xyab.slice(half));

		// Public CryptoKey "crypto.subtle.importKey" needs key use to be "verify"
		// even though this doesn't exist in JWK RFC or IANA registry. (2021/05/12)
		// Gawd help us.  Private CryptoKey needs key `use` to be "sign".
		if (isPublic) {
			var signOrVerify = "verify";
		} else {
			signOrVerify = "sign";
			jwk.d = cozKey.prv;
		}

		const key = crypto.subtle.importKey(
			"jwk",
			jwk, {
			name: Alg.GenAlgs.ECDSA,
			namedCurve: jwk.crv,
		},
			true,
			[signOrVerify]
		);
		if (!isPublic) {
			return await key;
		}
		const entry = verifyKeys.get(cozKey);
		if (entry !== undefined && entry.alg === cozKey.alg && entry.pub === cozKey.pub) {
			entry.key = key; // Keep a thumbprint already cached for this alg and pub.
		} else {
			verifyKeys.set(cozKey, { alg: cozKey.alg, pub: cozKey.pub, key: key });
		}
		return await key;
	},

	/**
	Thumbprint returns the thumbprint of a Coz key, computed from its alg and
	pub.  It caches the result in verifyKeys, so Verify does not recompute the
	thumbprint on every call while the key object's alg and pub are unchanged.
	Thumbprint is a JS-only extra that is not in the Go reference.
	@param   {Key}  cozKey  Coz key with `alg` and `pub` minimally populated.
	@returns {B64}          Thumbprint
	@throws  {error}
	 */
	Thumbprint: async function (cozKey) {
		let entry = verifyKeys.get(cozKey);
		if (entry === undefined || entry.alg !== cozKey.alg || entry.pub !== cozKey.pub) {
			// alg or pub changed, or nothing cached: start a new entry.
			entry = { alg: cozKey.alg, pub: cozKey.pub };
			verifyKeys.set(cozKey, entry);
		}
		if (entry.tmb === undefined) {
			// Store the promise so concurrent verifies share one computation.
			entry.tmb = CZK.Thumbprint(cozKey);
		}
		return await entry.tmb;
	},

	/**
	ToPublic accepts a Javascript CryptoKey and modifies the key to remove
	any private components.
	@param   {CryptoKey} cryptoKey
	@returns {void}
	*/
	ToPublic: async function (cryptoKey) {
		delete cryptoKey.d; // Remove private `d` from the key (JWK field name).
		// Only ["verify"] is a valid `key_ops` value for a public CryptoKey.
		// `key_ops` must be an array.
		cryptoKey.key_ops = ["verify"];
	},

	/**
	CryptoKeyToCozKey returns a Coz Key from Javascript's "CryptoKey" type.
	(https://developer.mozilla.org/en-US/docs/Web/API/CryptoKey) Coz keys are
	similar to JOSE JWK's but has a few significant differences.
	See the Coz docs for more on these differences.
	
	- Coz Byte-to-string values are always b64ut, "RFC 4648 base64 URI Safe
	Truncated".
	- Coz keys also use the field `alg` to denote everything about the key:
	it's use, hashing algorithm, curve, family, signature size, private
	component size, public component size, etc...
	- A Coz key's Thumbprint's hashing algorithm must always be in alignment
	with the alg.  This is unlike JOSE which appears to use SHA-256 even for
	keys that don't use that algorithm.
	
	This function currently only supports ECDSA (ES256. ES384, ES512) as
	crypto.subtle only supports these ECDSA algorithms. From Cryptokey,
	`exported` key output should is in the following form:
	
	{
	"crv": "P-256",
	"d": "GwJgQIcbB29IfWO46QZwansE5XVVOg_CfafcpGk3K9I",
	"key_ops": [
	"sign",
	"verify"
	],
	"kty": "EC",
	"x": "bMgUwXPLFR5WPERFIdUR8f6J9znFlM4fL-TaYr7YNSo",
	"y": "vuU0bE-JafF1zEW_MbL-oaO0eGltDeMHIfc_bxkdCHU",
	"use": "sig"
	}
	
	Some aspects of the Javascript exported key are in conflict with JOSE. The
	`delete`s below are for reference of how out of alignment the Javascript
	representation is from JOSE.  If for some reason a JOSE representation is
	required, the deletes are suggested.
	
	`delete exported.key_ops;`
	
	According to RFC 7517 Section 4.3, "use" is mutually exclusive with
	key_ops.
	
	`delete exported["ext"];`
	
	`ext` is define by the Web Cryptography API and does not appear in the
	core JOSE RFC's.  It stands for "extractable".  Since the key is already
	"extracted" we don't care, and we're not going to burden downstream with
	it.  However, this may need to be added again later if the key is further
	manipulated by SubtleCrypto. 
	
	Coz does not use "crv", "kty", or "use" and instead relies solely on
	"alg". Since alg is not given, it's assumed from `crv` while `kty`is
	ignored.
	
	Why are we exporting to JWK?
	1. There's no access to the key fields without exporting. (The
	browser hides the information from Javascript.)
	2. The exporting formats are limited.  
	3. Can't export to "raw" because "raw" appears to only work on public
	keys.  This may be a private key.
	@param   {CryptoKey}   cryptoKey 
	@returns {Key}
	@throws  {error}
	*/
	CryptoKeyToCozKey: async function (cryptoKey) {
		let exported = await window.crypto.subtle.exportKey(
			"jwk",
			cryptoKey
		);

		var czk = {};
		czk.alg = await CryptoKey.algFromCrv(exported.crv);
		// Concatenate x and y, but concatenation is done at the byte level, so:
		// unencode, concatenated, and encoded.
		// Note: exported.x and exported.y are JWK field names, not Coz field names.
		let xui8 = Coz.B64ToUint8Array(exported.x);
		let yui8 = Coz.B64ToUint8Array(exported.y);
		var xyui8 = new Uint8Array([
			...xui8,
			...yui8,
		]);
		czk.pub = Coz.ArrayBufferTo64ut(xyui8.buffer);

		// Only private ECDSA keys have `d` (JWK field name).
		if (exported.hasOwnProperty('d')) {
			czk.prv = exported.d;
		}

		czk.tmb = await CZK.Thumbprint(czk);
		// console.log("exported: " + JSON.stringify(exported), "Coz Key: " + JSON.stringify(czk)); // Debugging
		return czk;
	},

	/**
	Uses a Javascript `CryptoKey` to sign a array buffer.  Returns array buffer
	bytes of the signature. Returns empty buffer on error.The signing algorithm's
	hashing algorithm is used for the digest of the payload.  Coz uses UTF-8.
	https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/importKey#JSON_Web_Key
	https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/ArrayBuffer
	@param   {CryptoKey}      cryptoKey
	@param   {ArrayBuffer}    payloadBuffer
	@returns {ArrayBuffer}
	@throws  {error}
	*/
	SignBuffer: async function (cryptoKey, arrayBuffer) {
		let alg = await CryptoKey.algFromCrv(cryptoKey.algorithm.namedCurve);
		let sig = await window.crypto.subtle.sign({
			name: Alg.GenAlgs.ECDSA,
			hash: {
				name: Alg.HashAlg(alg)
			},
		},
			cryptoKey,
			arrayBuffer
		);

		sig = sigToLowSArrayBuffer(alg, sig);
		return sig;
	},


	/**
	SignBufferB64 signs a buffer with a CryptoKey and returns the b64ut
	signature. The input is hashed before it's signed.
	Coz uses UTF-8.
	@param   {CryptoKey}   cryptoKey       Private CryptoKey
	@param   {ArrayBuffer} arrayBuffer     ArrayBuffer to sign.
	@returns {B64}
	*/
	SignBufferB64: async function (cryptoKey, arrayBuffer) {
		return await Coz.ArrayBufferTo64ut(await CryptoKey.SignBuffer(cryptoKey, arrayBuffer));
	},

	/**
	SignString signs a string and returns the b64ut signature.
	Coz uses UTF-8.
	@param   {CryptoKey} cryptoKey      Private key used for signing.
	@param   {string}    utf8           String to sign.
	@returns {B64}
	*/
	SignString: async function (cryptoKey, utf8) {
		return await CryptoKey.SignBufferB64(cryptoKey, await Coz.SToArrayBuffer(utf8));
	},

	/**
	VerifyArrayBuffer verifies an ArrayBuffer msg with an ArrayBuffer sig and
	Javascript CryptoKey.
	Returns whether or not message is verified by the given key and signature.
	@param   {Alg}         alg
	@param   {CryptoKey}   cryptoKey           Javascript CryptoKey.
	@param   {ArrayBuffer} sig                 Signature.
	@param   {ArrayBuffer} msg                 Message.
	@returns {boolean}
	*/
	VerifyArrayBuffer: async function (alg, cryptoKey, msg, sig) {
		// A sig must be exactly SigSize bytes so it has one encoding (Go Coz #45).
		if (sig.byteLength !== Alg.SigSize(alg)) {
			return false;
		}

		// Currently, CozJS is only ECDSA.  For ECDSA, only accept low-S
		// signatures.  
		if (!(await IsSigLowS(alg, sig))) {
			return false;
		}

		// Guarantee key is not private to appease Javascript 😔:
		await CryptoKey.ToPublic(cryptoKey);
		return await window.crypto.subtle.verify({
			name: Alg.GenAlgs.ECDSA,
			hash: {
				name: await CryptoKey.GetSignHashAlgoFromCryptoKey(cryptoKey)
			},
		},
			cryptoKey,
			sig,
			msg);
	},

	/**
	VerifyMsg uses a public key to verify a string msg with a b64ut sig.
	Returns whether or not the signature is valid.
	@param   {Alg}        alg
	@param   {CryptoKey}  cryptoKey         Javascript CryptoKey.
	@param   {Msg}        msg               String that was signed.
	@param   {Sig}        sig               B64 signature.
	@returns {boolean}
	*/
	VerifyMsg: async function (alg, cryptoKey, msg, sig) {
		return CryptoKey.VerifyArrayBuffer(alg, cryptoKey, await Coz.SToArrayBuffer(msg), await Coz.B64uToArrayBuffer(sig));
	},

	/**
	GetSignHashAlgoFromCryptoKey gets the signing hashing algorithm from the
	CryptoKey.
	Returns the name of the hashing algorithm. E.g. "SHA-256".

	Javascript's CryptoKey explicitly requires a signing hashing algorithm, but
	the CryptoKey itself may not explicitly contain that information. For
	example, a ES256 key will have the curve (P-256) and the general key type
	(ECDSA), but the hashing algo is not explicitly stated (SHA-256), nor is
	the algorithm explicitly stated (ES256).

	However, for some CryptoKeys, the hashing algorithm is explicitly stated.
	For example, "RsaHashedKeyGenParams" has the field "hash" which explicitly
	denotes what hashing algorithm was used.  As of 2021/05/26,
	"EcKeyGenParams" has no such field, so it must be assumed that certain
	hashing algorithms are paired with certain curves.

	The purpose of this function is to return the correct hashing digest for
	all CryptoKeys regardless of their form.
	@param   {CryptoKey} CryptoKey  CryptoKey Javascript object.
	@returns {Hsh}
	@throws  {error}                Fails if alg is not supported.
	*/
	GetSignHashAlgoFromCryptoKey: async function (cryptoKey) {
		return Alg.HashAlg(await CryptoKey.algFromCrv(cryptoKey.algorithm.namedCurve));
	},

	/**
	algFromCrv returns a SEAlg from the given curve.
	Fails if curve is not supported.
	@param   {Crv}     src    Curve type. E.g. "P-256".
	@returns {Alg}
	@throws  {error}
	*/
	algFromCrv: async function (crv) {
		switch (crv) {
			case Alg.Curves.P224:
				var alg = Alg.Algs.ES224;
				break;
			case Alg.Curves.P256:
				alg = Alg.Algs.ES256
				break;
			case Alg.Curves.P384:
				alg = Alg.Algs.ES384;
				break;
			case Alg.Curves.P521: // P-521 is not ES512/SHA-512.  The curve != the alg/hash. 
				alg = Alg.Algs.ES512;
				break;
			default:
				throw new CozError("UNKNOWN_ALG", "CryptoKey.CryptoKeyToCozKey: Unsupported key algorithm.");
		}
		return alg;
	}
}; // End CryptoKey



/** 
Checks if S is a "low-S".  See the Coz docs on "Low-S"
@param   {Alg}        alg
@param   {BigInt}     s
@returns {BigInt}
@throws  {error}
*/
function IsLowS(alg, s) {
	if (typeof s !== "bigint") {
		throw new Error("IsLowS: s is not of type bigint");
	}
	return Alg.CurveHalfOrder(alg) >= s; // s == floor(n/2) is low, as in Go.
}

/** 
Makes sure that s is a "low-S".  See the Coz docs on "Low-S" and the Go
package's "ToLowS" function.  
@param   {Alg}       alg
@param   {BigInt}    s
@returns {BigInt}
@throws  {error}
*/
function toLowS(alg, s) {
	if (typeof s !== "bigint") {
		throw new Error("toLowS: s is not of type bigint");
	}
	if (!IsLowS(alg, s)) {
		return Alg.CurveOrder(alg) - s;
	}
	return s
}

/** 
Makes sure that S in sig is a "low-S" and converts if needed.  See the Coz docs
on "low-S"
@param   {Alg}      alg
@param   {Sig}      sig
@returns {Sig}
@throws  {error}
*/
async function SigToLowS(alg, sig) {
	let ab = await Coz.B64uToArrayBuffer(sig);
	let lowSSigAB = await sigToLowSArrayBuffer(alg, ab);
	return Coz.ArrayBufferTo64ut(lowSSigAB);
}

/** SigIsLowS checks if S in sig is a "low-S".  See the Coz docs on "low-S"
@param   {Alg}      alg
@param   {Sig}      sig
@returns {boolean}
@throws  {error}
*/
async function IsSigLowS(alg, sig) {
	let bigIntS = await sigToS(alg, sig);
	return IsLowS(alg, bigIntS);
}

/**
Returns S from sig.  
@param   {Alg}            alg    Return only a public key.
@param   {ArrayBuffer}    sig    Sig ArrayBuffer from subtle crypto
@returns {BigInt}
@throws  {error}         Error, SyntaxError, DOMException, TypeError
*/
function sigToS(alg, sig) {
	let half = Alg.SigSize(alg) / 2;
	let s = sig.slice(half);
	return arrayBufferToBigInt(s);
}


/**
sigToLowSArrayBuffer
@param   {Alg}            alg    Return only a public key.
@param   {ArrayBuffer}    sig    Sig ArrayBuffer from subtle crypto
@returns {ArrayBuffer}
@throws  {error}         Error, SyntaxError, DOMException, TypeError
*/
async function sigToLowSArrayBuffer(alg, sig) {
	let half = Alg.SigSize(alg) / 2;
	let r = sig.slice(0, half);
	let s = sig.slice(half);
	let bigIntS = arrayBufferToBigInt(s);
	let bigIntNormS = toLowS(alg, bigIntS);
	let normS = bigIntToArrayBuffer(Alg.SigSize(alg) / 2, bigIntNormS);

	// Add two ArrayBuffers, but it's Javascript so it's hard.  😔 This is just
	// doing `sig = r + normS`;
	var tmp = new Uint8Array(r.byteLength + normS.byteLength);
	tmp.set(new Uint8Array(r), 0);
	tmp.set(new Uint8Array(normS), r.byteLength);
	sig = tmp.buffer;
	return sig
}

/** 
Converts a Big Endian ArrayBuffer to BigInt.  
@param   {ArrayBuffer}         buffer
@returns {BigInt}         
*/
function arrayBufferToBigInt(buffer) {
	let result = 0n;
	let a = new Uint8Array(buffer)
	for (let i = 0; i < a.length; i++) {
		result = (result << 8n) + BigInt(a[i]);
	}
	return result;
}

/** Converts a BigInt to a Big Endian ArrayBuffer.  
@param   {size}         int    // Number of bytes to pad the ArrayBuffer 
@param   {Bigint}       bigInt 
@returns {ArrayBuffer}  buffer
*/
function bigIntToArrayBuffer(size, bigInt) {
	const buffer = new ArrayBuffer(size);
	const view = new DataView(buffer);

	do {
		size--;
		view.setUint8(size, Number(bigInt & BigInt(0xff)));
		bigInt >>= 8n;
	} while (size > 0);
	return buffer;
}