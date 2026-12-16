"use strict";

// noble_pq.js implements MLDSA65-Ed25519, the post-quantum composite, with Paul
// Miller's noble libraries.  Only the noble_pq bundle includes it, so the noble
// bundle stays free of @noble/post-quantum.

import { CozError } from '../errors.js';
import { NobleSigs } from '../noble/noble.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export {
	NoblePqSigs,
}

/**
@typedef {import('../algimpl.js').SigAlgImpl} SigAlgImpl
*/

////////////////
//  MLDSA65-Ed25519
////////////////

// MLDSA65-Ed25519 is the RFC 10073 composite id-MLDSA65-Ed25519-SHA512 with
// `cad` as the message and an empty context.  pub, prv and sig are the
// ML-DSA-65 part followed by the Ed25519 part, at fixed offsets.
const mldsaPubSize = 1952;
const mldsaPrvSize = 32; // Seed.
const mldsaSigSize = 3309;

// mldsaPrefix and mldsaLabel bind both halves to this composite, so neither
// half verifies as a plain signature of cad or in another composite.
const mldsaPrefix = utf8ToBytes("CompositeAlgorithmSignatures2025");
const mldsaLabel = utf8ToBytes("COMPSIG-MLDSA65-Ed25519-SHA512");

/**
mldsaMessage returns the RFC 10073 message representative M' for cad:
Prefix || Label || len(ctx) || ctx || SHA-512(cad), with an empty ctx.
@param   {Uint8Array}  cad
@returns {Uint8Array}
*/
function mldsaMessage(cad) {
	return concatBytes(mldsaPrefix, mldsaLabel, Uint8Array.of(0), sha512(cad)); // 0 is len(ctx).
}

/**
mldsaSeeds returns the ML-DSA-65 and Ed25519 seeds in prv.
@param   {Uint8Array}    prv
@returns {Uint8Array[]}
@throws  {CozError}
*/
function mldsaSeeds(prv) {
	if (prv.length !== 64) {
		throw new CozError("KEY", "incorrect prv length");
	}
	return [prv.subarray(0, mldsaPrvSize), prv.subarray(mldsaPrvSize)];
}

/** @type {SigAlgImpl} */
const mldsaImpl = {
	/** NewKey generates independent ML-DSA-65 and Ed25519 seeds (prv) and pub. */
	NewKey: function () {
		const prv = concatBytes(randomBytes(mldsaPrvSize), ed25519.utils.randomSecretKey());
		return { prv: prv, pub: mldsaImpl.Pub(prv) };
	},
	/** Pub returns the ML-DSA-65 pub followed by the Ed25519 pub for prv. */
	Pub: function (prv) {
		const [pq, ed] = mldsaSeeds(prv);
		return concatBytes(ml_dsa65.keygen(pq).publicKey, ed25519.getPublicKey(ed));
	},
	/** PubValid reports whether pub has the right length, since Go checks only that. */
	PubValid: function (pub) {
		return pub.length === 1984;
	},
	/**
	Sign signs M' with both halves of prv.  The ML-DSA-65 half is hedged, FIPS
	204's default, so signing the same cad twice gives different sigs.
	*/
	Sign: function (prv, msg) {
		const [pq, ed] = mldsaSeeds(prv);
		const m = mldsaMessage(msg);
		const sk = ml_dsa65.keygen(pq).secretKey; // noble signs with the expanded key.
		return concatBytes(ml_dsa65.sign(m, sk, { context: mldsaLabel }), ed25519.sign(m, ed));
	},
	/** Verify verifies both halves of sig over M' and requires both to pass. */
	Verify: function (pub, msg, sig) {
		if (pub.length !== 1984 || sig.length !== 3373) {
			return false;
		}
		const m = mldsaMessage(msg);
		// Ed25519 first since it is cheaper, so a bad sig is rejected sooner.
		if (!NobleSigs.Ed25519.Verify(pub.subarray(mldsaPubSize), m, sig.subarray(mldsaSigSize))) {
			return false;
		}
		try {
			return ml_dsa65.verify(sig.subarray(0, mldsaSigSize), m, pub.subarray(0, mldsaPubSize), { context: mldsaLabel });
		} catch (e) {
			return false;
		}
	},
};

/**
NoblePqSigs holds the noble implementations of Coz's post-quantum signing algs.
@type {Object<string, SigAlgImpl>}
*/
const NoblePqSigs = {
	"MLDSA65-Ed25519": mldsaImpl,
};
