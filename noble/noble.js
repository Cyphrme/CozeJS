"use strict";

// noble.js implements the Coz algs SubtleCrypto lacks with Paul Miller's noble
// libraries.  Each alg signs and verifies cad as the message, like Go Coz.

import { CozError } from '../errors.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import { ed448, ed448ph } from '@noble/curves/ed448.js';
import { bls12_381, bls12_381_Fr } from '@noble/curves/bls12-381.js';
import { bytesToNumberBE } from '@noble/curves/utils.js';
import { sha224 } from '@noble/hashes/sha2.js';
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
	/** Verify verifies with ZIP-215 rules, as Go Coz does for Ed25519ph. */
	Verify: function (pub, msg, sig) {
		try {
			// noble's ed25519ph.verify is cofactored (ZIP-215) by default.
			return ed25519ph.verify(sig, msg, pub);
		} catch (e) {
			return false;
		}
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

////////////////
//  BLS12-381
////////////////

// bls is min-signature BLS12-381, pub in G2 and sig in G1, whose default DST is
// the basic ciphersuite's BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_, as Go's.
const bls = bls12_381.shortSignatures;

/**
blsPrv checks that prv is a 32 byte scalar in [1, r-1], since noble reduces
larger scalars mod r and Go rejects them.
@param   {Uint8Array}  prv
@returns {Uint8Array}
@throws  {CozError}
*/
function blsPrv(prv) {
	if (prv.length !== 32) {
		throw new CozError("KEY", "incorrect prv length");
	}
	const d = bytesToNumberBE(prv);
	if (d === 0n || d >= bls12_381_Fr.ORDER) {
		throw new CozError("KEY", "prv is not in [1, r-1]");
	}
	return prv;
}

/**
blsPub decodes the compressed G2 pub.  noble rejects points off the curve or
outside the order r subgroup, and Go also rejects the point at infinity.
@param   {Uint8Array}  pub
@returns {object}      noble G2 point.
@throws  {error}
*/
function blsPub(pub) {
	if (pub.length !== 96) {
		throw new CozError("KEY", "incorrect pub length");
	}
	const p = bls12_381.G2.Point.fromBytes(pub);
	if (p.is0()) {
		throw new CozError("KEY", "pub is the point at infinity");
	}
	return p;
}

/** @type {SigAlgImpl} */
const blsImpl = {
	/** NewKey generates a BLS12-381 prv and pub. */
	NewKey: function () {
		const prv = bls.keygen().secretKey;
		return { prv: prv, pub: blsImpl.Pub(prv) };
	},
	/** Pub returns the compressed G2 pub for prv. */
	Pub: function (prv) {
		return bls.getPublicKey(blsPrv(prv)).toBytes();
	},
	/** PubValid reports whether pub is a valid G2 point other than infinity. */
	PubValid: function (pub) {
		try {
			blsPub(pub);
			return true;
		} catch (e) {
			return false;
		}
	},
	/** Sign signs msg, which BLS hashes to G1 itself, deterministically. */
	Sign: function (prv, msg) {
		return bls.sign(bls.hash(msg), blsPrv(prv)).toBytes();
	},
	/**
	Verify verifies the compressed G1 sig.  Like Go, it rejects a sig that is
	infinity or outside the order r subgroup, which would make sigs malleable.
	*/
	Verify: function (pub, msg, sig) {
		if (sig.length !== 48) {
			return false;
		}
		try {
			const s = bls.Signature.fromBytes(sig); // Checks the subgroup.
			return !s.is0() && bls.verify(s, bls.hash(msg), blsPub(pub));
		} catch (e) {
			return false;
		}
	},
};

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
	"BLS12-381": blsImpl,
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
