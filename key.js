"use strict";

import { CozError } from './errors.js';
import * as Can from './canon.js'; // import as "Can".
import * as Enum from './alg.js';
import {
	isEmpty,
	B64ToUint8Array,
	ArrayBufferTo64ut,
} from './coz.js';
import { SigImpl, Digest } from './algimpl.js';

export {
	NewKey,
	Thumbprint,
	Valid,
	Consistent,
	CheckConsistent,
	Revoke,
	RevokeWithKey,
	IsRevoked,

	KeyCanon,
}

/**
@typedef {import('./typedef.js').Alg}   Alg
@typedef {import('./typedef.js').B64}   B64
@typedef {import('./typedef.js').Key}   Key
@typedef {import('./typedef.js').Coz}   Coz
@typedef {import('./typedef.js').Can}   Can
 */

// KeyCanon is the canonical form of a Coz key.
const KeyCanon = ["alg", "pub"];

/**
NewKey returns a new Coz key.
If no alg is given, the returned key will be an 'ES256' key.
@param   {Alg}     [alg=ES256] - Alg of the key to generate. (e.g. "ES256")
@param   {string}  [tag]       - Key identifier, readable label.
@returns {Key}
 */
async function NewKey(alg, tag) {
	if (isEmpty(alg)) {
		alg = Enum.Algs.ES256;
	}
	const impl = SigImpl(alg);
	let k;
	if (impl !== null) {
		const kp = impl.NewKey();
		k = { alg: alg, pub: ArrayBufferTo64ut(kp.pub), prv: ArrayBufferTo64ut(kp.prv) };
	} else {
		const keyPair = await CTK.CryptoKey.New(alg);
		k = await CTK.CryptoKey.CryptoKeyToCozKey(keyPair.privateKey);
	}
	k.now = Math.floor(Date.now() / 1000); // To get Unix from js, divide by 1000.
	k.tmb = await Thumbprint(k);
	if (!isEmpty(tag)) {
		k.tag = tag;
	} else {
		k.tag = "My Cyphr.me Key.";
	}

	return k;
};

import * as CTK from './cryptokey.js';

/**
Thumbprint calculates a thumbprint from the given Coz key.
@param  {Key}    cozKey  Coz key with `alg` and `pub` minimally populated.
@returns {B64}   Thumbprint
@throws  {CozError}  If pub is missing or invalid.
 */
async function Thumbprint(cozKey) {
	if (isEmpty(cozKey.pub)) {
		throw new CozError("KEY", "Thumbprint: Coz key pub must be set.");
	}
	if (!pubOnCurve(cozKey)) {
		throw new CozError("KEY", "Thumbprint: Coz key pub is not a point on the curve.");
	}
	return Can.CanonicalHash64(cozKey, Enum.HashAlg(cozKey.alg), KeyCanon);
}

/**
Valid returns true only for a valid private Coz key.
@param   {Key}      privateCozKey  Private Coz key.
@returns {boolean}
 */
async function Valid(privateCozKey) {
	if (isEmpty(privateCozKey.prv)) {
		console.error("Coz key missing `prv`");
		return false;
	}
	try {
		let Coz = await import('./coz.js');
		let msg = `7AtyaCHO2BAG06z0W1tOQlZFWbhxGgqej4k9-HWP3DE-zshRbrE-69DIfgY704_FDYez7h_rEI1WQVKhv5Hd5Q`;
		let sig = await testSign(msg, privateCozKey);
		return Coz.VerifyPay(msg, privateCozKey, sig);
	} catch (e) {
		//console.debug("Valid error: " + e);
		return false;
	}
}

/**
Consistent checks that the given fields of a Coz key agree with each other, as
far as can be known from them, so it may return true on cryptographically
invalid public keys. Consistent requires `alg`, since every check depends on
it, and at least one of `tmb`, `pub`, and `prv`. Consistent answers the question:
"Is the given Coz key plausible using the information provided?". Consistent is
useful for sanity checking public keys without signed messages, `tmb` only keys,
and private keys. Use function "Verify" instead for verifying public keys when
a signed message is available. Consistent is an advanced function; understand
it thoroughly before use.

Consistent:

1. Checks the length of `pub` and/or `tmb` against `alg`.
2. If `pub` and `tmb` are present, verifies `tmb`.
3. If `prv` is present, verifies `tmb` and `pub` if present, and verifies
the key by verifying a generated signature.
@param   {Key}     ck
@returns {boolean}
@throws  {error}   Unsupported alg.
 */
async function Consistent(ck) {
	try {
		await CheckConsistent(ck);
	} catch (e) {
		if (!(e instanceof CozError) || e.code === "UNKNOWN_ALG") {
			throw e;
		}
		console.error(e.message);
		return false;
	}
	return true;
};

/**
CheckConsistent does the checks of Consistent, but throws a CozError, KEY,
KEY_INCONSISTENT, or TMB_MISMATCH, instead of returning false. It is Go's
Key.Consistent, which returns the error. A JS-only extra.
@param   {Key}     ck
@returns {void}
@throws  {error}   CozError if inconsistent, or on an unsupported alg.
 */
async function CheckConsistent(ck) {
	if (typeof ck !== "object") {
		throw new CozError("KEY", "Consistent: CozKey must be passed in as an object.");
	}

	if (isEmpty(ck.alg)) {
		throw new CozError("KEY", "Consistent: Alg must be set");
	}

	let p = Enum.Params(ck.alg);

	let isTmbEmpty = isEmpty(ck.tmb);
	let isPubEmpty = isEmpty(ck.pub);
	let isPrvEmpty = isEmpty(ck.prv);

	if (isTmbEmpty && isPubEmpty && isPrvEmpty) {
		throw new CozError("KEY", "Consistent: At least one of [pub, tmb, prv] must be set");
	}

	// tmb only key
	if (isPubEmpty && isPrvEmpty) {
		if (isTmbEmpty || ck.tmb.length !== p.HashSizeB64) {
			throw new CozError("KEY", "Consistent: Incorrect `tmb` size: " + ck.tmb?.length);
		}
		return;
	}

	// A registered implementation can compute pub from prv, so compare it.
	const impl = isPrvEmpty ? null : SigImpl(ck.alg);
	if (impl !== null) {
		let pub;
		try {
			pub = ArrayBufferTo64ut(impl.Pub(B64ToUint8Array(ck.prv)));
		} catch (e) {
			throw new CozError("KEY_INCONSISTENT", "Consistent: invalid prv.");
		}
		if (!isPubEmpty && ck.pub !== pub) {
			throw new CozError("KEY_INCONSISTENT", "Consistent: pub does not match prv.");
		}
		ck = { ...ck, pub: pub };
		isPubEmpty = false;
	}

	// prv is not set
	if (!isPubEmpty && ck.pub.length !== p.PubSizeB64) {
		throw new CozError("KEY", "Consistent: Incorrect pub size: " + ck.pub.length);
	}
	// ECDSA pub must be a valid point.
	if (!isPubEmpty && !pubOnCurve(ck)) {
		throw new CozError("KEY", "Consistent: pub is not a point on the curve.");
	}

	// We currently do not support recalculating `pub`, as subtle does not provide
	// the necessary API for computing the points from the private component.
	// https://developer.mozilla.org/en-US/docs/Web/API/Crypto/subtle
	//
	// See RecalcX docs below
	//
	// If prv and (pub and/or tmb) is given, recompute from prv and compare:
	// let pub = RecalcX(ck);

	// If private key, validate by signing and verifying.
	// `pub` must also be populated, for cryptokey, since we do not have RecalcX().
	if (!isPrvEmpty && !isPubEmpty) {
		let Coz = await import('./coz.js');
		let result;
		if (impl !== null) {
			const sig = await testSign("Test Signing", ck);
			result = await Coz.VerifyPay("Test Signing", ck, sig);
		} else {
			try {
				let cryptoKey = await CTK.CryptoKey.FromCozKey(ck);
				let mldBuffer = await Coz.SToArrayBuffer("Test Signing")
				let sig = await CTK.CryptoKey.SignBuffer(cryptoKey, mldBuffer);
				let pubKey = await CTK.CryptoKey.FromCozKey(ck, true);
				result = await CTK.CryptoKey.VerifyArrayBuffer(ck.alg, pubKey, mldBuffer, sig);
			} catch (e) { // SubtleCrypto refuses to import a pub that is not prv's.
				result = false;
			}
		}

		if (!result) {
			throw new CozError("KEY_INCONSISTENT", "Consistent: private key invalid.");
		}
	}

	// Like Go, tmb is checked after prv, so a wrong pub is KEY_INCONSISTENT.
	// If tmb is set, recompute and compare.
	if (!isTmbEmpty && !isPubEmpty) {
		let t = await Thumbprint(ck);
		if (ck.tmb !== t) {
			throw new CozError("TMB_MISMATCH", "Consistent: Incorrect given `tmb`: " + ck.tmb);
		}
	}
};


// curveParams are the NIST curve field primes p and constants b for
// y² = x³ - 3x + b, from FIPS 186-4 D.1.2.
const curveParams = {
	ES224: {
		p: 0xffffffffffffffffffffffffffffffff000000000000000000000001n,
		b: 0xb4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4n,
	},
	ES256: {
		p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
		b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
	},
	ES384: {
		p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
		b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
	},
	ES512: {
		p: (1n << 521n) - 1n,
		b: 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n,
	},
};

/**
pubOnCurve reports whether a key's pub is valid for its alg, such as a point
on its curve.  Without it, invalid pubs get a tmb (Go Coz #50, #81).
@param   {Key}      cozKey
@returns {boolean}
@throws  {error}    Unsupported alg.
 */
function pubOnCurve(cozKey) {
	let c = curveParams[cozKey.alg];
	if (c === undefined) {
		let b;
		try {
			b = B64ToUint8Array(cozKey.pub);
		} catch (e) {
			return false;
		}
		// Like Go, check only the length of Ed25519 pubs, so they need no implementation.
		if (cozKey.alg === Enum.Algs.Ed25519 || cozKey.alg === Enum.Algs.Ed25519ph) {
			return b.length === Enum.PubSize(cozKey.alg);
		}
		return SigImpl(cozKey.alg).PubValid(b);
	}
	let b;
	try {
		b = B64ToUint8Array(cozKey.pub);
	} catch (e) {
		return false;
	}
	if (b.length !== Enum.PubSize(cozKey.alg)) {
		return false;
	}
	let x = bytesToBigInt(b.subarray(0, b.length / 2));
	let y = bytesToBigInt(b.subarray(b.length / 2));
	if (x >= c.p || y >= c.p) {
		return false;
	}
	return (y * y - (x * x * x - 3n * x + c.b)) % c.p === 0n;
}

/**
bytesToBigInt returns big-endian bytes b as a BigInt.
@param   {Uint8Array}  b
@returns {BigInt}
 */
function bytesToBigInt(b) {
	let n = 0n;
	for (let v of b) {
		n = (n << 8n) | BigInt(v);
	}
	return n;
}

// TODO Support RecalcX if crypto.subtle provides necessary API for computing
// https://stackoverflow.com/questions/72151096/how-to-derive-public-key-from-private-key-using-webcryptoapi/72153942#72153942
//
// scalar/jacobian/affinity from private component.
// Alternatively, use noble.
// function RecalcX(ck) {
//	let x;
//	switch (ck.alg) {
//		case "ES256":
//		case "ES384":
//		case "ES512":
//			break;
//		default:
//			x = null;
//	}

//	return x;
// }


/**
Revoke generates a self revoke message and sets the input key as revoked.
'rvk' will be set on given cozKey.  Like Go, Revoke includes `pub` in
`pay` when `pub` is at most 132 bytes.  Unlike Go, Revoke takes an
optional message, a JS-only extra.
@param   {Key}       cozKey  Private Coz key.
@param   {string}    [msg]   Optional, human readable non programmatic reason for revoking the key.
@returns {Coz}               Signed revoke Coz.
@throws  {CozError}          Fails if cryptoKeyPrivate is nil or invalid.
 */
async function Revoke(cozKey, msg) {
	if (isEmpty(cozKey)) {
		throw new CozError("KEY", "CozKey.Revoke: Private key not set.  Cannot sign message");
	}

	let Coz = await import('./coz.js');

	var coz = {};
	// Built in Go's field order: alg, now, tmb, rvk, then msg and pub.
	coz.pay = { alg: cozKey.alg };
	coz.pay.rvk = Math.round((Date.now() / 1000)); // Javascript's Date converted to Unix time.
	const rvk = coz.pay.rvk;
	delete coz.pay.rvk;
	coz.pay.now = rvk;
	coz.pay.tmb = await Thumbprint(cozKey);
	coz.pay.rvk = rvk; // Reinserted after tmb, where Go puts it.
	if (!isEmpty(msg)) { // Optional revoke message. 
		coz.pay.msg = msg;
	}
	// Classical keys carry pub in pay so the revoke is self-contained; larger
	// post-quantum keys go in the coz's key instead (see RevokeWithKey).
	if (B64ToUint8Array(cozKey.pub).length <= revokePubMax) {
		coz.pay.pub = cozKey.pub;
	}

	// Enforce revoke message max size to prevent DoS.
	if (Coz.RVK_MAX_SIZE > 0) {
		let paySize = JSON.stringify(coz.pay).length;
		if (paySize > Coz.RVK_MAX_SIZE) {
			throw new CozError("REVOKE_SIZE", `Revoke: revoke message size ${paySize} exceeds RVK_MAX_SIZE ${Coz.RVK_MAX_SIZE}`);
		}
	}

	// Sign does not allow revoked keys to sign messages.  Temporarily remove
	// key.rvk and then set back afterward, otherwise set key with new revoke.
	let prevRvk = cozKey.rvk;
	delete cozKey.rvk;
	// alg, tmb, and now are set above; now is rvk, so the two are equal.
	// Sign would set now again, and it could differ from rvk by a second.
	coz = await Coz.SignCozRaw(coz, cozKey);
	if (prevRvk !== undefined) {
		cozKey.rvk = prevRvk;
	} else {
		cozKey.rvk = coz.pay.rvk;
	}

	return coz
};

// revokePubMax is the largest pub that Revoke puts in pay: ES512's 132 bytes,
// the largest classical pub.
const revokePubMax = 132;

/**
RevokeWithKey returns a signed revoke coz with the public key in `key`, for
keys whose `pub` is too large for a revoke `pay`.  Like Revoke, it takes an
optional message, a JS-only extra unlike Go, and sets `rvk` on the key.
@param   {Key}       cozKey  Private Coz key.
@param   {string}    [msg]   Optional, human readable non programmatic reason for revoking the key.
@returns {Coz}               Signed revoke Coz with `key` set to alg, pub, and tmb.
@throws  {CozError}
 */
async function RevokeWithKey(cozKey, msg) {
	const coz = await Revoke(cozKey, msg);
	// Go's order: pay, key, sig.
	return { pay: coz.pay, key: { alg: cozKey.alg, pub: cozKey.pub, tmb: cozKey.tmb }, sig: coz.sig }; // Never prv.
}

/**
IsRevoked returns true if the given Key is marked as revoked.
@param   {Key}     cozKey
@returns {boolean}
*/
function IsRevoked(cozKey) {
	if (!isEmpty(cozKey.rvk) && cozKey.rvk > 0) {
		return true;
	}
	return false;
}


/**
testSign signs any message with a private Coz key and returns b64ut sig, as
SignPayRaw does, but without checking the key or the message.  Valid and
Consistent use it to test-sign, as Go's low-level Key.Sign signs even with a
revoked key.
@param   {string}    msg      Message to sign.
@param   {Key}       cozKey
@returns {Sig}
 */
async function testSign(msg, cozKey) {
	const Coz = await import('./coz.js');
	const cad = await Digest(Enum.HashAlg(cozKey.alg), await Coz.SToArrayBuffer(msg));
	const impl = SigImpl(cozKey.alg);
	if (impl !== null) {
		return ArrayBufferTo64ut(impl.Sign(B64ToUint8Array(cozKey.prv), new Uint8Array(cad)));
	}
	return CTK.CryptoKey.SignBufferB64(await CTK.CryptoKey.FromCozKey(cozKey), cad);
}
