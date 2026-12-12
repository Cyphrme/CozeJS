// Tests ECDSA sig size and the low-S boundary against Go Coz.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

// GoldenKey from Go Coz, and its sig over the raw pay bytes (VerifyArrayBuffer
// verifies raw messages).
const key = {
	alg: 'ES256',
	pub: '2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g',
	tmb: 'U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg',
};
const pay = '{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}';
const sig = Coz.B64uToArrayBuffer('OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg');

/**
verifyBuf verifies pay with sig bytes b using key.
@param   {Uint8Array}  b
@returns {boolean}
*/
async function verifyBuf(b) {
	const ck = await Coz.CryptoKey.FromCozKey(key, true);
	return Coz.CryptoKey.VerifyArrayBuffer('ES256', ck, await Coz.SToArrayBuffer(pay), b.buffer);
}

test('verifies a correctly sized sig', async () => {
	assert.equal(await verifyBuf(new Uint8Array(sig)), true);
});

test('rejects short and long sigs', async () => {
	const b = new Uint8Array(sig);
	assert.equal(await verifyBuf(b.slice(0, 63)), false, '63 bytes');
	const long = new Uint8Array(65);
	long.set(b);
	assert.equal(await verifyBuf(long), false, '65 bytes');
});

/**
sigWithS returns an ES256 sig with r = 1 and the given s.
@param   {BigInt}       s
@returns {ArrayBuffer}
*/
function sigWithS(s) {
	const b = new Uint8Array(64);
	b[31] = 1;
	const hex = s.toString(16).padStart(64, '0');
	for (let i = 0; i < 32; i++) {
		b[32 + i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
	}
	return b.buffer;
}

test('low-S boundary is inclusive of floor(n/2)', async () => {
	const half = Coz.CurveHalfOrder('ES256');
	assert.equal(await Coz.IsSigLowS('ES256', sigWithS(half)), true, 'half');
	assert.equal(await Coz.IsSigLowS('ES256', sigWithS(half + 1n)), false, 'half+1');
});
