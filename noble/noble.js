"use strict";

// noble.js implements the Coz algs SubtleCrypto lacks with Paul Miller's noble
// libraries.  Each alg signs and verifies cad as the message, like Go Coz.

import { CozError } from '../errors.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import { ed448, ed448ph } from '@noble/curves/ed448.js';
import { sha224, sha512 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256 } from '@noble/hashes/sha3.js';

export {
	NobleSigs,
	NobleHashes,
}

/**
@typedef {import('../algimpl.js').SigAlgImpl} SigAlgImpl
*/

////////////////
//  ES256k
////////////////

/**
pub04 returns the uncompressed SEC 1 encoding of the Coz pub X || Y.
@param   {Uint8Array}  pub
@returns {Uint8Array}
*/
function pub04(pub) {
	if (pub.length !== 64) {
		throw new CozError("KEY", "incorrect pub length");
	}
	const b = new Uint8Array(65);
	b[0] = 4;
	b.set(pub, 1);
	return b;
}

/** @type {SigAlgImpl} */
const es256k = {
	/** NewKey generates a secp256k1 prv and pub. */
	NewKey: function () {
		const prv = secp256k1.utils.randomSecretKey();
		return { prv: prv, pub: es256k.Pub(prv) };
	},
	/** Pub returns pub X || Y for prv, which must be in [1, N-1]. */
	Pub: function (prv) {
		if (prv.length !== 32) {
			throw new CozError("KEY", "incorrect prv length");
		}
		return secp256k1.getPublicKey(prv, false).slice(1);
	},
	/** PubValid reports whether pub is a point on the curve with coordinates less than P. */
	PubValid: function (pub) {
		try {
			secp256k1.Point.fromBytes(pub04(pub));
			return true;
		} catch (e) {
			return false;
		}
	},
	/** Sign signs SHA-256(msg) deterministically (RFC 6979) with a low-S R || S. */
	Sign: function (prv, msg) {
		if (prv.length !== 32) {
			throw new CozError("KEY", "incorrect prv length");
		}
		return secp256k1.sign(msg, prv, { prehash: true, lowS: true, extraEntropy: false, format: 'compact' });
	},
	/** Verify verifies R || S over SHA-256(msg), rejecting high-S as Go does. */
	Verify: function (pub, msg, sig) {
		if (sig.length !== 64) {
			return false;
		}
		try {
			return secp256k1.verify(sig, msg, pub04(pub), { prehash: true, lowS: true, format: 'compact' });
		} catch (e) {
			return false;
		}
	},
};

////////////////
//  Ed25519
////////////////

/** @type {SigAlgImpl} */
const ed25519Impl = {
	/** NewKey generates an Ed25519 seed (prv) and pub. */
	NewKey: function () {
		const prv = ed25519.utils.randomSecretKey();
		return { prv: prv, pub: ed25519.getPublicKey(prv) };
	},
	/** Pub returns pub for the seed prv. */
	Pub: function (prv) {
		return ed25519.getPublicKey(prv);
	},
	/** PubValid reports whether pub has the right length, since Go checks only that. */
	PubValid: function (pub) {
		return pub.length === 32;
	},
	/** Sign signs msg with the seed prv. */
	Sign: function (prv, msg) {
		return ed25519.sign(msg, prv);
	},
	/** Verify verifies with ZIP-215 rules, as Go's ed25519consensus does. */
	Verify: function (pub, msg, sig) {
		try {
			return ed25519.verify(sig, msg, pub, { zip215: true });
		} catch (e) {
			return false;
		}
	},
};

// ed25519Dom2Ph is dom2(1, "") from RFC 8032 for Ed25519ph with an empty context.
const ed25519Dom2Ph = new Uint8Array([...new TextEncoder().encode("SigEd25519 no Ed25519 collisions"), 1, 0]);

/**
leToBigInt returns little endian bytes b as a BigInt.
@param   {Uint8Array}  b
@returns {BigInt}
*/
function leToBigInt(b) {
	let n = 0n;
	for (let i = b.length - 1; i >= 0; i--) {
		n = (n << 8n) | BigInt(b[i]);
	}
	return n;
}

/**
equalBytes reports whether a and b are equal.
@param   {Uint8Array}  a
@param   {Uint8Array}  b
@returns {boolean}
*/
function equalBytes(a, b) {
	if (a.length !== b.length) {
		return false;
	}
	let d = 0;
	for (let i = 0; i < a.length; i++) {
		d |= a[i] ^ b[i];
	}
	return d === 0;
}

/** @type {SigAlgImpl} */
const ed25519phImpl = {
	/** NewKey generates an Ed25519 seed (prv) and pub. */
	NewKey: ed25519Impl.NewKey,
	/** Pub returns pub for the seed prv. */
	Pub: ed25519Impl.Pub,
	/** PubValid reports whether pub has the right length, since Go checks only that. */
	PubValid: ed25519Impl.PubValid,
	/** Sign signs SHA-512(msg) as Ed25519ph with the seed prv. */
	Sign: function (prv, msg) {
		return ed25519ph.sign(msg, prv);
	},
	/**
	Verify verifies like Go's crypto/ed25519 VerifyWithOptions, which Go Coz
	uses for Ed25519ph: S < L and [S]B - [k]A must encode to R's exact bytes.
	noble's verify is cofactored, which accepts signatures Go rejects.
	*/
	Verify: function (pub, msg, sig) {
		if (pub.length !== 32 || sig.length !== 64) {
			return false;
		}
		const Point = ed25519.Point;
		const L = Point.Fn.ORDER;
		const s = leToBigInt(sig.subarray(32));
		if (s >= L) {
			return false;
		}
		let A;
		try {
			A = Point.fromBytes(pub, true); // Go accepts non-canonical encodings of A.
		} catch (e) {
			return false;
		}
		const h = sha512.create();
		h.update(ed25519Dom2Ph);
		h.update(sig.subarray(0, 32));
		h.update(pub);
		h.update(sha512(msg)); // PH(M)
		const k = leToBigInt(h.digest()) % L;
		const R = Point.BASE.multiplyUnsafe(s).add(A.negate().multiplyUnsafe(k));
		return equalBytes(R.toBytes(), sig.subarray(0, 32));
	},
};

////////////////
//  Ed448
////////////////

/**
ed448Canonical reports whether b is a canonical encoding of an Ed448 point,
which Go requires of both pub and R.
@param   {Uint8Array}  b
@returns {boolean}
*/
function ed448Canonical(b) {
	try {
		ed448.Point.fromBytes(b, false);
		return true;
	} catch (e) {
		return false;
	}
}

/**
newEd448 returns the Ed448 or Ed448ph implementation using noble's eddsa.
@param   {object}      eddsa   noble's ed448 or ed448ph.
@returns {SigAlgImpl}
*/
function newEd448(eddsa) {
	return {
		/** NewKey generates an Ed448 seed (prv) and pub. */
		NewKey: function () {
			const prv = eddsa.utils.randomSecretKey();
			return { prv: prv, pub: eddsa.getPublicKey(prv) };
		},
		/** Pub returns pub for the seed prv. */
		Pub: function (prv) {
			return eddsa.getPublicKey(prv);
		},
		/** PubValid reports whether pub is a canonically encoded point. */
		PubValid: function (pub) {
			return pub.length === 57 && ed448Canonical(pub);
		},
		/** Sign signs msg with the seed prv and an empty context. */
		Sign: function (prv, msg) {
			return eddsa.sign(msg, prv);
		},
		/**
		Verify verifies like Go Coz: cofactored, S < L, canonical A and R, and
		low-order A allowed.  noble's strict mode rejects low-order A, so
		canonical encodings are checked here and zip215 mode does the rest.
		*/
		Verify: function (pub, msg, sig) {
			if (pub.length !== 57 || sig.length !== 114) {
				return false;
			}
			if (!ed448Canonical(pub) || !ed448Canonical(sig.subarray(0, 57))) {
				return false;
			}
			try {
				return eddsa.verify(sig, msg, pub, { zip215: true });
			} catch (e) {
				return false;
			}
		},
	};
}

/**
NobleSigs holds the noble implementations of Coz signing algs.
@type {Object<string, SigAlgImpl>}
*/
const NobleSigs = {
	ES256k: es256k,
	Ed25519: ed25519Impl,
	Ed25519ph: ed25519phImpl,
	Ed448: newEd448(ed448),
	Ed448ph: newEd448(ed448ph),
};

/**
NobleHashes holds the noble implementations of the Coz hashes SubtleCrypto
lacks, which are all of Go Coz's other hashes.  SHAKE128 is 32 bytes and
SHAKE256 is 64 bytes, the static sizes Go Coz uses.
@type {Object<string, function(Uint8Array): Uint8Array>}
*/
const NobleHashes = {
	"SHA-224": sha224,
	"SHA3-224": sha3_224,
	"SHA3-256": sha3_256,
	"SHA3-384": sha3_384,
	"SHA3-512": sha3_512,
	"SHAKE128": (b) => shake128(b, { dkLen: 32 }),
	"SHAKE256": (b) => shake256(b, { dkLen: 64 }),
};
