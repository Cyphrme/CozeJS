// Checks that core, without the optional noble bundle, rejects the noble algs
// and hashes.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

const { vectors } = JSON.parse(readFileSync(new URL('./vectors/vectors.json', import.meta.url), 'utf8'));
const nobleAlgs = ['ES256k', 'Ed25519', 'Ed25519ph', 'Ed448', 'Ed448ph'];
const unsupported = /unsupported (alg|hash)/;

for (const v of vectors.filter(v => nobleAlgs.includes(v.alg))) {
	test(`${v.alg} is unsupported without the noble bundle`, async () => {
		await assert.rejects(Coz.NewKey(v.alg), unsupported, 'NewKey');
		await assert.rejects(Coz.SignPayRaw(JSON.stringify(v.coz.pay), v.key), unsupported, 'SignPayRaw');
		await assert.rejects(Coz.Verify(JSON.stringify(v.coz), v.key), unsupported, 'Verify');
		await assert.rejects(Coz.Correct(v.key), unsupported, 'Correct');
	});
}

// Core computes only the hashes SubtleCrypto does, and throws for the other Go hashes.
const hashes = JSON.parse(readFileSync(new URL('./vectors/hashes.json', import.meta.url), 'utf8'));
for (const e of hashes.hashes) {
	const subtle = ['SHA-256', 'SHA-384', 'SHA-512'].includes(e.alg);
	test(`${e.alg} is ${subtle ? 'supported' : 'unsupported'} without the noble bundle`, async () => {
		const data = new TextEncoder().encode(hashes.pay);
		if (subtle) {
			assert.equal(Coz.ArrayBufferTo64ut(await Coz.Digest(e.alg, data)), e.cad);
		} else {
			await assert.rejects(Coz.Digest(e.alg, data), unsupported, 'Digest');
			await assert.rejects(Coz.CanonicalHash64({ cad: e.cad }, e.alg), unsupported, 'CanonicalHash64');
		}
	});
}
