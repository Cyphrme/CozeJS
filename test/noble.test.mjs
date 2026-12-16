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

// BLS12-381 has no Go vector in golden.json yet, so it is only round tripped
// here and checked against known answers below.
for (const alg of [...nobleAlgs, 'BLS12-381']) {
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

// Tests BLS12-381 against Go Coz's TestBLSKnown.  prv 1 has the G2 generator as
// its pub.  Like Go, prv 0 and prv r are rejected.
test('BLS12-381 known answers', () => {
	const hex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
	const toHex = b => Buffer.from(b).toString('hex');
	const cad = hex('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
	const impl = Coz.SigImpl('BLS12-381');
	const rows = [
		['prv 1', '00'.repeat(31) + '01',
			'93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8',
			'b0881769cc5439bdf31f1f837e3b9ada3ca64899e339ed2418efb879d55a709a178b190ea768ee553048a3a74792904e'],
		['prv 2', '56e2b88bd5d23f39f80a707926989a6399454513d7a1c67e700cd2f094b1902e',
			'aba965a52a8741e2b7c97ea05cc9de997497fa717a572db3cb220fe67b5b296690bef96d5fb0e1c2a58d5cac4240079206aa93b2d66e9744ed5edec80719f80bed73d4f26f9b63fee98d80df65b675ea82c5091a627189f4a599918ec5562356',
			'a6d48733ba670f535d90576bf744d66a8e1a27ee43f0b1da90ecbc4fc063422b07a0468076499af65621066b59e8ed69'],
		['prv 0', '00'.repeat(32)],
		['prv r', '73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001'],
	];
	for (const [name, prv, pub, sig] of rows) {
		if (pub === undefined) {
			assert.throws(() => impl.Pub(hex(prv)), { code: 'KEY' }, name);
			continue;
		}
		assert.equal(toHex(impl.Pub(hex(prv))), pub, name + ' pub');
		assert.equal(toHex(impl.Sign(hex(prv), cad)), sig, name + ' sig');
		assert.equal(impl.Verify(hex(pub), cad, hex(sig)), true, name + ' Verify');
	}
});
