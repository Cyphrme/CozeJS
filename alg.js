"use strict";

import { CozError } from './errors.js';

// For more documentation and notes, see the main Coz README.

export {
	Algs,
	FamAlgs,
	GenAlgs,
	Curves,
	Uses,

	Params,
	Curve,
	Family,
	Genus,
	HashAlg,
	HashSize,
	SigSize,
	PubSize,
	PrvSize,
	Use,
	CurveOrder,
	CurveHalfOrder,
}

/**
@typedef {import('./typedef.js').Params}  Params
@typedef {import('./typedef.js').Alg}     Alg
@typedef {import('./typedef.js').Hsh}     Hsh
@typedef {import('./typedef.js').Gen}     Gen
@typedef {import('./typedef.js').Fam}     Fam
@typedef {import('./typedef.js').Crv}     Crv
@typedef {import('./typedef.js').Use}     Use
*/

/**
Algs holds all of the supported Coz algorithms.
*/
const Algs = {
	UnknownAlg: "UnknownAlg",
	ES224: "ES224",
	ES256: "ES256",
	ES384: "ES384",
	ES512: "ES512",
	ES256k: "ES256k",
	Ed25519: "Ed25519",
	Ed25519ph: "Ed25519ph",
	Ed448: "Ed448",
	Ed448ph: "Ed448ph",
	BLS12381: "BLS12-381",
	MLDSA65Ed25519: "MLDSA65-Ed25519",
	SHA224: "SHA-224",
	SHA256: "SHA-256",
	SHA384: "SHA-384",
	SHA512: "SHA-512",
	SHA3224: "SHA3-224",
	SHA3256: "SHA3-256",
	SHA3384: "SHA3-384",
	SHA3512: "SHA3-512",
	SHAKE128: "SHAKE128",
	SHAKE256: "SHAKE256",
};

/**
FamAlgs holds all of the supported Coz Family algorithms.
*/
const FamAlgs = {
	EC: "EC",
	SHA: "SHA",
	RSA: "RSA",
	Composite: "Composite",
};

/**
GenAlgs holds all of the supported Coz Genus algorithms.
*/
const GenAlgs = {
	ECDSA: "ECDSA",
	EdDSA: "EdDSA",
	BLS: "BLS",
	CompositeMLDSA: "CompositeMLDSA",
	SHA2: "SHA2",
	SHA3: "SHA3",
};

/**
Curves holds all of the supported Coz curve algorithms.
*/
const Curves = {
	P224: "P-224",
	P256: "P-256",
	P384: "P-384",
	P521: "P-521",
	Secp256k1: "secp256k1",
	Curve25519: "Curve25519",
	Curve448: "Curve448",
	BLS12381: "BLS12-381",
};

/**
Uses holds all of the supported Coz uses.
*/
const Uses = {
	Sig: "sig",
	Enc: "enc",
	Hsh: "hsh",
};

/**
Param reports all relevant values for a given `alg`.
Returns Params object with populated values for relevant fields.
All functions defined in this file will throw an error when given an
unsupported algorithm.
@param   {Alg}      alg
@returns {Params}
@throws  {error}
*/
function Params(alg) {
	/** @type {Params} */
	let p = {};
	p.Name = alg;
	p.Genus = Genus(alg);
	p.Family = Family(alg);
	p.Use = Use(alg);
	p.Hash = HashAlg(alg);
	p.HashSize = HashSize(alg);
	p.HashSizeB64 = Math.ceil(4 * p.HashSize / 3);

	// SigAlg parameters
	try {
		p.PubSize = PubSize(alg);
		p.PubSizeB64 = Math.ceil(4 * p.PubSize / 3);
		p.PrvSize = PrvSize(alg);
		p.PrvSizeB64 = Math.ceil(4 * p.PrvSize / 3);
		p.Curve = Curve(alg);
		p.SigSize = SigSize(alg);
		p.SigSizeB64 = Math.ceil(4 * p.SigSize / 3);
	} catch (e) {
		// ignore error
	}

	return p;
}

/**
Genus returns the genus for an alg (ECDSA, EdDSA, BLS, CompositeMLDSA, SHA-2,
SHA-3).
See notes on the Go implementation of Coz for more on genus.
@param   {Alg}   alg
@returns {Gen}
@throws  {error}
*/
function Genus(alg) {
	switch (alg) {
		case Algs.ES224:
		case Algs.ES256:
		case Algs.ES384:
		case Algs.ES512:
		case Algs.ES256k:
			return GenAlgs.ECDSA;
		case Algs.Ed25519:
		case Algs.Ed25519ph:
		case Algs.Ed448:
		case Algs.Ed448ph:
			return GenAlgs.EdDSA;
		case Algs.BLS12381:
			return GenAlgs.BLS;
		case Algs.MLDSA65Ed25519:
			return GenAlgs.CompositeMLDSA;
		case Algs.SHA224:
		case Algs.SHA256:
		case Algs.SHA384:
		case Algs.SHA512:
			return GenAlgs.SHA2;
		case Algs.SHA3224:
		case Algs.SHA3256:
		case Algs.SHA3384:
		case Algs.SHA3512:
		case Algs.SHAKE128:
		case Algs.SHAKE256:
			return GenAlgs.SHA3;
		default:
			throw new CozError("UNKNOWN_ALG", "alg.Genus: unsupported algorithm: " + alg);
	}
}

/**
Family returns the family for an alg (EC, Composite, and SHA).
See notes on the Go implementation of Coz for more on family.
@param   {Alg}     alg
@returns {Fam}
@throws  {error}
*/
function Family(alg) {
	switch (alg) {
		case Algs.ES224:
		case Algs.ES256:
		case Algs.ES384:
		case Algs.ES512:
		case Algs.ES256k:
		case Algs.Ed25519:
		case Algs.Ed25519ph:
		case Algs.Ed448:
		case Algs.Ed448ph:
		case Algs.BLS12381:
			return FamAlgs.EC;
		case Algs.MLDSA65Ed25519:
			return FamAlgs.Composite;
		case Algs.SHA224:
		case Algs.SHA256:
		case Algs.SHA384:
		case Algs.SHA512:
		case Algs.SHA3224:
		case Algs.SHA3256:
		case Algs.SHA3384:
		case Algs.SHA3512:
		case Algs.SHAKE128:
		case Algs.SHAKE256:
			return FamAlgs.SHA
		default:
			throw new CozError("UNKNOWN_ALG", "alg.Family:  unsupported algorithm: " + alg);
	}
}

/**
Hash returns the hashing algorithm for the given algorithm.  A hash alg can
return itself.
See notes on the Go implementation of Coz for more.
@param   {Alg}   alg 
@returns {Hsh}
@throws  {error}  Unsupported algorithm.  
*/
function HashAlg(alg) {
	switch (alg) {
		case Algs.ES224:
		case Algs.SHA224:
			return Algs.SHA224;
		case Algs.SHA256:
		case Algs.ES256:
		case Algs.ES256k:
		case Algs.BLS12381:
			return Algs.SHA256;
		case Algs.SHA384:
		case Algs.ES384:
			return Algs.SHA384;
		case Algs.SHA512:
		case Algs.ES512: // P-521 is not ES512/SHA-512.  The curve != the alg/hash.
		case Algs.Ed25519:
		case Algs.Ed25519ph:
		case Algs.MLDSA65Ed25519:
			return Algs.SHA512;
		case Algs.SHAKE128:
			return Algs.SHAKE128
		case Algs.SHAKE256:
		case Algs.Ed448:
		case Algs.Ed448ph:
			return Algs.SHAKE256
		case Algs.SHA3224:
			return Algs.SHA3224
		case Algs.SHA3256:
			return Algs.SHA3256
		case Algs.SHA3384:
			return Algs.SHA3384
		case Algs.SHA3512:
			return Algs.SHA3512
		default:
			throw new CozError("UNKNOWN_ALG", "alg.HashAlg:  unsupported algorithm: " + alg);
	}
}

/**
HashSize returns the hashing algorithm size for the given algorithm in bytes
E.g. 32.

SHAKE128 has 128 bits of pre-collision resistance and a capacity of 256,
although it has arbitrary output size. SHAKE256 has 256 bits of pre-collision
resistance and a capacity of 512, although it has arbitrary output size.

See notes on the Go implementation of Coz for more.
@param   {Alg}     alg
@returns {number}
@throws  {error}
*/
function HashSize(alg) {
	switch (HashAlg(alg)) {
		case Algs.SHA224:
		case Algs.SHA3224:
			return 28;
		case Algs.SHA256:
		case Algs.SHA3256:
		case Algs.SHAKE128:
			return 32;
		case Algs.SHA384:
		case Algs.SHA3384:
			return 48;
		case Algs.SHA512:
		case Algs.SHA3512:
		case Algs.SHAKE256:
			return 64;
		default:
			throw new CozError("UNKNOWN_ALG", "alg.HashSize: unsupported algorithm: " + alg);
	}
}

/**
SigSize returns the signature size for the given algorithm in bytes.

Curve P-521 uses 521 bits.  This is then padded up the the nearest byte (528)
for R and S. 132 = (528*2)/8

See notes on the Go implementation of Coz for more.
@param   {Alg}      alg
@returns {number}
@throws  {error}
*/
function SigSize(alg) {
	switch (alg) {
		case Algs.BLS12381:
			return 48 // Compressed G1 point.
		case Algs.ES224:
			return 56
		case Algs.ES256:
		case Algs.ES256k:
		case Algs.Ed25519:
		case Algs.Ed25519ph:
			return 64
		case Algs.ES384:
			return 96
		case Algs.Ed448:
		case Algs.Ed448ph:
			return 114
		case Algs.ES512:
			return 132
		case Algs.MLDSA65Ed25519:
			return 3373 // ML-DSA-65 sig (3309) || Ed25519 sig (64).
		default:
			throw new CozError("UNKNOWN_ALG", "alg.SigSize: unsupported algorithm: " + alg);
	}
}

/**
PubSize returns the public key component size for the given signature algorithm
in bytes. E.g. 64.

ES512 uses Curve P-521 that's 521 bits is padded up the the nearest byte
(528) for R and S. (528*2)/8 = 132.

See notes on the Go implementation of Coz for more.
@param   {Alg}     alg
@returns {number}
@throws  {error}
*/
function PubSize(alg) {
	switch (alg) {
		case Algs.Ed25519:
		case Algs.Ed25519ph:
			return 32
		case Algs.ES224:
			return 56
		case Algs.Ed448:
		case Algs.Ed448ph:
			return 57
		case Algs.ES256:
		case Algs.ES256k:
			return 64
		case Algs.ES384:
			return 96
		case Algs.BLS12381:
			return 96 // Compressed G2 point.
		case Algs.ES512:
			return 132 // X and Y are 66 bytes (Rounded up for P521)
		case Algs.MLDSA65Ed25519:
			return 1984 // ML-DSA-65 pub (1952) || Ed25519 pub (32).
		default:
			throw new CozError("UNKNOWN_ALG", "alg.PubSize: unsupported algorithm: " + alg);
	}
}

/**
PrvSize returns the private key component size for the given signature
algorithm in bytes. E.g. 32.

ES512 uses Curve P-521 that's 521 bits is padded up the the nearest byte
(528). (528)/8 = 66.

See notes on the Go implementation of Coz for more.
@param   {Alg}     alg
@returns {number}
@throws  {error}
*/
function PrvSize(alg) {
	switch (alg) {
		case Algs.ES224:
			return 28
		case Algs.ES256:
		case Algs.ES256k:
		case Algs.Ed25519:
		case Algs.Ed25519ph:
		case Algs.BLS12381:
			return 32
		case Algs.ES384:
			return 48
		case Algs.Ed448:
		case Algs.Ed448ph:
			return 57
		case Algs.MLDSA65Ed25519:
			return 64 // ML-DSA-65 seed (32) || Ed25519 seed (32).
		case Algs.ES512:
			return 66
		default:
			throw new CozError("UNKNOWN_ALG", "alg.PrvSize: unsupported algorithm: " + alg);
	}
}

/**
Curve returns the curve algorithm for the given signature algorithm.
E.g. "P-256".

See notes on the Go implementation of Coz for more.
@param   {Alg}    alg 
@returns {Crv}
@throws  {error}
*/
function Curve(alg) {
	switch (alg) {
		default:
			throw new CozError("UNKNOWN_ALG", "alg.Curve: unsupported algorithm: " + alg);
		case Algs.ES224:
			return Curves.P224;
		case Algs.ES256:
			return Curves.P256;
		case Algs.ES384:
			return Curves.P384;
		case Algs.ES512: // P-521 is not ES512/SHA-512.  The curve != the alg/hash.
			return Curves.P521;
		case Algs.ES256k:
			return Curves.Secp256k1;
		case Algs.Ed25519:
		case Algs.Ed25519ph:
			return Curves.Curve25519;
		case Algs.Ed448:
		case Algs.Ed448ph:
			return Curves.Curve448;
		case Algs.BLS12381:
			return Curves.BLS12381;
		case Algs.MLDSA65Ed25519:
			return ""; // It has no curve.
	}
}

/**
Use returns the use for the given algorithm.  Only "sig", "enc", and "dig"
are currently valid.
Encryption ("enc") is currently not supported in Coz.

See notes on the Go implementation of Coz for more.
@param   {Alg}     alg 
@returns {Use}
@throws  {error}
*/
function Use(alg) {
	switch (Genus(alg)) {
		default:
			throw new CozError("UNKNOWN_ALG", "alg.Use: unsupported algorithm: " + alg);
		case GenAlgs.EdDSA:
		case GenAlgs.ECDSA:
		case GenAlgs.BLS:
		case GenAlgs.CompositeMLDSA:
			return Uses.Sig;
		case GenAlgs.SHA2:
		case GenAlgs.SHA3:
			return Uses.Hsh;
	}
}

const order = {
	"ES224": BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D"),
	"ES256": BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
	"ES384": BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"),
	"ES512": BigInt("0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409"),
	"ES256k": BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
}

const halfOrder = {
	"ES224": order["ES224"] >> BigInt(1),
	"ES256": order["ES256"] >> BigInt(1),
	"ES384": order["ES384"] >> BigInt(1),
	"ES512": order["ES512"] >> BigInt(1),
	"ES256k": order["ES256k"] >> BigInt(1),
}

/**
Curve Order returns the Curve's order.  
@param   {Alg}     Alg 
@returns {BigInt}
@throws  {error}
*/
function CurveOrder(alg) {
	switch (alg) {
		default:
			throw new CozError("UNKNOWN_ALG", "CurveOrder: unsupported curve: " + alg);
		case "ES224": case "ES256": case "ES384": case "ES512": case "ES256k":
			return order[alg];
	}
}

/** 
Curve Order returns the Curve's order halved.  
@param   {Alg}     Alg 
@returns {BigInt}
@throws  {error}
*/
function CurveHalfOrder(alg) {
	switch (alg) {
		default:
			throw new CozError("UNKNOWN_ALG", "CurveHalfOrder: unsupported curve: " + alg);
		case "ES224": case "ES256": case "ES384": case "ES512": case "ES256k":
			return halfOrder[alg];
	}
}
