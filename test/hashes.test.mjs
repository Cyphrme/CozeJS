// Checks the noble bundle's hashes against digests from Go Coz (hashes.json).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as Coz from '../noble/join_noble.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

const h = JSON.parse(readFileSync(new URL('./vectors/hashes.json', import.meta.url), 'utf8'));
// hex returns the bytes of a hex string.
const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));

test('has every Go hash alg and no others', () => {
	const jsHashes = Object.values(Coz.Algs).filter((a) => a !== Coz.Algs.UnknownAlg && Coz.Family(a) === Coz.FamAlgs.SHA);
	assert.deepEqual(jsHashes.sort(), h.hashes.map((e) => e.alg).sort());
});

for (const e of h.hashes) {
	test(`digests of ${e.alg} match Go`, async () => {
		assert.equal(Coz.HashSize(e.alg), e.size, 'size');
		for (const [i, m] of h.msgs.entries()) {
			const d = await Coz.Digest(e.alg, hex(m));
			assert.equal(d.byteLength, e.size, 'digest size');
			assert.equal(Coz.ArrayBufferTo64ut(d), e.digests[i], `msg ${i}`);
		}
	});

	test(`cad and czd of ${e.alg} match Go`, async () => {
		const cad = Coz.ArrayBufferTo64ut(await Coz.Digest(e.alg, new TextEncoder().encode(h.pay)));
		assert.equal(cad, e.cad, 'cad');
		assert.equal(await Coz.CanonicalHash64({ cad: cad, sig: h.sig }, e.alg), e.czd, 'czd');
	});
}
