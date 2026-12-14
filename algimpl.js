"use strict";

import { CozError } from './errors.js';

// algimpl.js lets an optional bundle add algorithms that SubtleCrypto lacks.
// Core imports no implementation itself, so without one those algs throw.

export {
	RegisterAlgImpl,
	SigImpl,
	Digest,
}

/**
@typedef {import('./typedef.js').Alg}     Alg
@typedef {import('./typedef.js').Hsh}     Hsh
*/

/**
SigAlgImpl implements one signing alg on raw bytes.  `msg` is `cad`.
@typedef  {object}   SigAlgImpl
@property {function(): {prv: Uint8Array, pub: Uint8Array}}      NewKey
@property {function(Uint8Array): Uint8Array}                    Pub       Returns pub for prv. Throws on invalid prv.
@property {function(Uint8Array): boolean}                       PubValid
@property {function(Uint8Array, Uint8Array): Uint8Array}        Sign      Sign(prv, msg).
@property {function(Uint8Array, Uint8Array, Uint8Array): boolean} Verify  Verify(pub, msg, sig).
*/

// webCryptoAlgs are the signing algs SubtleCrypto implements.
const webCryptoAlgs = ["ES256", "ES384", "ES512"];
// webCryptoHashes are the hashes SubtleCrypto implements.
const webCryptoHashes = ["SHA-256", "SHA-384", "SHA-512"];

/** @type {Map<Alg, SigAlgImpl>} */
const sigImpls = new Map();
/** @type {Map<Hsh, function(Uint8Array): Uint8Array>} */
const hashImpls = new Map();

/**
RegisterAlgImpl registers signing alg and hash implementations, which take
precedence over SubtleCrypto.
@param   {Object<Alg, SigAlgImpl>}                       sigs
@param   {Object<Hsh, function(Uint8Array): Uint8Array>} [hashes]
@returns {void}
*/
function RegisterAlgImpl(sigs, hashes) {
	for (const [alg, impl] of Object.entries(sigs ?? {})) {
		sigImpls.set(alg, impl);
	}
	for (const [hsh, fn] of Object.entries(hashes ?? {})) {
		hashImpls.set(hsh, fn);
	}
}

/**
SigImpl returns the registered implementation for alg, or null if SubtleCrypto
implements alg.
@param   {Alg}               alg
@returns {SigAlgImpl|null}
@throws  {error}             Unsupported alg.
*/
function SigImpl(alg) {
	const impl = sigImpls.get(alg);
	if (impl !== undefined) {
		return impl;
	}
	if (webCryptoAlgs.includes(alg)) {
		return null;
	}
	throw new CozError("UNKNOWN_ALG", "unsupported alg: " + alg + " (load an optional bundle such as coz_noble.min.js)");
}

/**
Digest returns the digest of data with hash as an ArrayBuffer.
@param   {Hsh}                      hash
@param   {ArrayBuffer|Uint8Array}   data
@returns {ArrayBuffer}
@throws  {error}                    Unsupported hash.
*/
async function Digest(hash, data) {
	const fn = hashImpls.get(hash);
	if (fn !== undefined) {
		const d = fn(new Uint8Array(data));
		return d.buffer.slice(d.byteOffset, d.byteOffset + d.byteLength);
	}
	if (webCryptoHashes.includes(hash)) {
		return crypto.subtle.digest(hash, data);
	}
	throw new CozError("UNKNOWN_ALG", "unsupported hash: " + hash + " (load an optional bundle such as coz_noble.min.js)");
}
