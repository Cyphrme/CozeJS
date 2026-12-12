// Checks CozJs against the Go-generated vectors in test/vectors/vectors.json.
// See test/vectors/gen for how they are made.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

const { vectors } = JSON.parse(readFileSync(new URL('./vectors/vectors.json', import.meta.url), 'utf8'));

// WebCrypto digests only SHA-256/384/512, so vectors for algs hashing with
// anything else (SHA-224, SHAKE256) or unknown to alg.js are skipped for now.
const digestAlgs = ['ES256', 'ES384', 'ES512', 'Ed25519', 'Ed25519ph'];

/**
skipReason returns why vector v can't be checked yet, or false.
@param   {object}          v  Vector.
@returns {string|false}
*/
function skipReason(v) {
	if (!digestAlgs.includes(v.alg)) {
		return `${v.alg} is not supported by CozJs yet`;
	}
	if (Object.keys(v.coz.pay).length === 0) {
		return 'Meta does not support the empty coz yet';
	}
	return false;
}

for (const v of vectors) {
	test(`digests ${v.name}`, { skip: skipReason(v) }, async () => {
		assert.equal(await Coz.Thumbprint(v.key), v.tmb, 'tmb');
		const meta = await Coz.Meta(v.coz, v.alg);
		assert.deepEqual(meta.can, v.can, 'can');
		assert.equal(meta.cad, v.cad, 'cad');
		assert.equal(meta.czd, v.czd, 'czd');
	});
}
