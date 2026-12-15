// Checks the optional noble algs against the Go-generated vectors and the
// shared vectors.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as Coz from '../noble/join_noble.js';
import { RunShared } from './shared.mjs';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

const { vectors } = JSON.parse(readFileSync(new URL('./golden.json', import.meta.url), 'utf8'));
const nobleAlgs = ['ES256k', 'Ed25519', 'Ed25519ph', 'Ed448', 'Ed448ph'];
const nobleVectors = vectors.filter(v => nobleAlgs.includes(v.alg));

// The shared vectors in test/vectors.json.
RunShared(Coz);

test('has a vector for every noble alg', () => {
	assert.deepEqual(nobleVectors.map(v => v.alg).sort(), [...nobleAlgs].sort());
});

for (const v of nobleVectors) {
	test(`Go vector ${v.name}`, async () => {
		const raw = JSON.stringify(v.coz);
		assert.equal(await Coz.Verify(raw, v.key), true, 'Verify');
		assert.equal(await Coz.Thumbprint(v.key), v.tmb, 'tmb');
		assert.equal(await Coz.Consistent(v.key), true, 'Consistent');
		const meta = await Coz.Meta(raw, v.alg);
		assert.deepEqual(meta.can, v.can, 'can');
		assert.equal(meta.cad, v.cad, 'cad');
		assert.equal(meta.czd, v.czd, 'czd');
		// All five algs sign deterministically, so the sig matches Go's bytes.
		assert.equal(await Coz.SignPayRaw(JSON.stringify(v.coz.pay), v.key), v.coz.sig, 'sig');
	});
}

for (const alg of nobleAlgs) {
	test(`sign and verify roundtrip ${alg}`, async () => {
		const key = await Coz.NewKey(alg);
		assert.equal(key.alg, alg);
		assert.equal(await Coz.Consistent(key), true, 'Consistent');
		assert.equal(await Coz.Valid(key), true, 'Valid');
		const coz = await Coz.Sign({ pay: { msg: 'roundtrip' } }, key);
		const pub = { alg: key.alg, pub: key.pub, tmb: key.tmb };
		assert.equal(await Coz.Verify(JSON.stringify(coz), pub), true, 'Verify');
		coz.pay.msg = 'tampered';
		assert.equal(await Coz.Verify(JSON.stringify(coz), pub), false, 'tampered Verify');
	});
}

test('ES256k rejects high-S and SigToLowS normalizes it', async () => {
	const v = nobleVectors.find(v => v.alg === 'ES256k');
	const sig = Coz.B64ToUint8Array(v.coz.sig);
	let s = 0n;
	for (const b of sig.subarray(32)) s = (s << 8n) | BigInt(b);
	let hs = Coz.CurveOrder('ES256k') - s;
	const high = new Uint8Array(sig);
	for (let i = 63; i >= 32; i--) { high[i] = Number(hs & 0xffn); hs >>= 8n; }
	const highSig = Coz.ArrayBufferTo64ut(high);
	const coz = { pay: v.coz.pay, sig: highSig };
	assert.equal(await Coz.Verify(JSON.stringify(coz), v.key), false);
	assert.equal(await Coz.SigToLowS('ES256k', highSig), v.coz.sig);
});

test('Consistent rejects a pub that does not match prv', async () => {
	for (const alg of nobleAlgs) {
		const v = nobleVectors.find(v => v.alg === alg);
		const other = await Coz.NewKey(alg);
		assert.equal(await Coz.Consistent({ alg: alg, prv: v.key.prv, pub: other.pub }), false, alg);
	}
});

// Tests that Ed25519ph follows the same cofactored ZIP-215 rules as Ed25519,
// like Go Coz.  A and R are the identity or the order-2 point, so the
// cofactored equation holds.  Only "low-order" fails the cofactorless check.
test('Ed25519ph ZIP-215 rules', async () => {
	const hex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
	const id = hex('01' + '00'.repeat(31));
	const idNC = hex('ee' + 'ff'.repeat(30) + '7f'); // non-canonical identity
	const order2 = hex('ec' + 'ff'.repeat(30) + '7f');
	const zero = new Uint8Array(32);
	const L = hex('edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010');
	const b64 = Coz.ArrayBufferTo64ut;
	const rows = [
		['low-order', id, order2, zero, true],
		['S=0', id, id, zero, true],
		['non-canonical A', idNC, id, zero, true],
		['non-canonical R', id, idNC, zero, true],
		['S=L', id, id, L, false],
	];
	for (const [name, A, R, S, want] of rows) {
		const sig = b64(new Uint8Array([...R, ...S]));
		assert.equal(await Coz.VerifyPay('coze', { alg: 'Ed25519ph', pub: b64(A) }, sig), want, name);
	}
});
