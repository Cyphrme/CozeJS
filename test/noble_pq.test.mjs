// Checks the optional noble PQ bundle, which adds MLDSA65-Ed25519 to the noble
// algs, against the shared vectors and the RFC 10073 test vector.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as Coz from '../noble_pq/join_noble_pq.js';
import { RunShared } from './shared.mjs';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

// The shared vectors in test/vectors.json.
RunShared(Coz);

// MLDSA65-Ed25519 signs hedged, so it is round tripped rather than compared
// with a fixed sig.
test('sign and verify roundtrip MLDSA65-Ed25519', async () => {
	const key = await Coz.NewKey('MLDSA65-Ed25519');
	assert.equal(key.alg, 'MLDSA65-Ed25519');
	assert.equal(await Coz.Consistent(key), true, 'Consistent');
	assert.equal(await Coz.Valid(key), true, 'Valid');
	const coz = await Coz.Sign({ pay: { msg: 'roundtrip' } }, key);
	const pub = { alg: key.alg, pub: key.pub, tmb: key.tmb };
	assert.equal(await Coz.Verify(JSON.stringify(coz), pub), true, 'Verify');
	coz.pay.msg = 'tampered';
	assert.equal(await Coz.Verify(JSON.stringify(coz), pub), false, 'tampered Verify');
});

// Tests MLDSA65-Ed25519 against the RFC 10073 test vector, like Go Coz.  pub is
// pinned by its SHA-256.  Ed25519 is deterministic, so the Ed25519 half of the
// RFC sig checks M'.  ML-DSA-65 signing is hedged, so two sigs differ.
test('MLDSA65-Ed25519 known answers', () => {
	const hex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
	const toHex = b => Buffer.from(b).toString('hex');
	const impl = Coz.SigImpl('MLDSA65-Ed25519');
	const prv = hex('23a578205289555e65ddf567601cb4715fb593a7796a8f71d668c3bca876d93760e9741f5fb8a68b3c490b93e4aa0e5d82206ef3b8e2242e1bcf4729f2e146aa');
	const m = new TextEncoder().encode('The quick brown fox jumps over the lazy dog.');
	const pub = impl.Pub(prv);
	assert.equal(createHash('sha256').update(pub).digest('hex'), '10775911b6c3c2dbf3c98485be51c5cc2c1b9ca5d2047a7faedab1d6cd573c27', 'pub');
	const a = impl.Sign(prv, m);
	const b = impl.Sign(prv, m);
	assert.equal(toHex(a.subarray(3309)), '4be430a76bb7184a93be676ec1f2a2a7aaac46dc75087c90f4cad5ed5dce888de46fb37df48a861072de770367ce90a16eefc48cb5b580d7a19b46d21af94a05', 'Ed25519 half');
	assert.notDeepEqual(a, b, 'hedged');
	assert.equal(impl.Verify(pub, m, a) && impl.Verify(pub, m, b), true, 'Verify');
	assert.throws(() => impl.Pub(prv.subarray(0, 63)), { code: 'KEY' }, 'short prv');
});
