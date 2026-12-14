// Tests that Thumbprint and Consistent reject ECDSA pubs that aren't curve points.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

// Real keys, Go-generated (ES224 included even though WebCrypto lacks it).
const keys = {
	ES224: { alg: 'ES224', pub: 'EUToOkRoLxbqhUd1lGUAFeTyZJ6-tmw_EL1fQgj2ihxVQaYJPNxK7R0ADmyhdLLBe5WQKYDLbis' },
	ES256: { alg: 'ES256', pub: '2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g' },
	ES384: { alg: 'ES384', pub: 'gF038nUZTKPhco_R-4dJwiQ-tl7cO3T7crlfa5yarTG6gcY74VOh6xCGHDQKJsbnvw-cewsgcS-9cYHCbWSFPCNhkkJGW7H3XJP2QndAvFF3I42gzKmQ0GCLsYiMoWXX' },
	ES512: { alg: 'ES512', pub: 'AWEgT9C7aLvSEfTJoxbtZib2ThLz1jQ_0m1dEhy9S_KPsb4NGk-fcpcoUZ4oQvDF2Lv7fdYhJ-fVYxeblbf04i7hAHeytraS2jCQRUhsPJ8FXVk8ilnvhlziaDWNB1qgWf_6H_T_fMdzaPJfeManNVO2GdE8fNd9f9W7livQrkddTlbn' },
};

/**
zeroPub returns an all-zero pub of the right size for alg, which is not on
the curve.
@param   {Alg}     alg
@returns {B64}
*/
function zeroPub(alg) {
	return Coz.ArrayBufferTo64ut(new Uint8Array(Coz.PubSize(alg)).buffer);
}

for (const [alg, key] of Object.entries(keys)) {
	test(`accepts on-curve ${alg} pub`, async () => {
		if (alg !== 'ES224') { // WebCrypto has no SHA-224 for tmb.
			await assert.doesNotReject(Coz.Thumbprint(key));
		}
		assert.equal(await Coz.Consistent(key), true);
	});

	test(`rejects all-zero ${alg} pub`, async () => {
		const bad = { alg, pub: zeroPub(alg) };
		await assert.rejects(Coz.Thumbprint(bad), /not a point/);
		assert.equal(await Coz.Consistent(bad), false);
	});

	test(`rejects ${alg} pub with a flipped y bit`, async () => {
		const b = Coz.B64ToUint8Array(key.pub);
		b[b.length - 1] ^= 1;
		const bad = { alg, pub: Coz.ArrayBufferTo64ut(b.buffer) };
		await assert.rejects(Coz.Thumbprint(bad), /not a point/);
	});
}
