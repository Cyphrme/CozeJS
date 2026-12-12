// Tests now and rvk validation against Go Coz's Timestamp.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

// GoldenKey from Go Coz.  Verify checks timestamps before the signature, so
// no valid sig is needed for rejection.
const key = {
	alg: 'ES256',
	pub: '2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g',
	tmb: 'U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg',
};
const sig = 'A'.repeat(86);

const valid = [0, 1, 1623132000, Coz.MaxSafeTimestamp];
const invalid = [-1, -0, 1.5, Coz.MaxSafeTimestamp + 1, null, '1623132000', true, NaN, Infinity];
// Raw JSON tokens Verify rejects, including spellings of integers that Go rejects.
const invalidRaw = ['-1', '-0', '1.5', '1.0', '1e2', '9007199254740992', 'null', '"1623132000"', 'true'];

test('validateTimestamp accepts 0 through MaxSafeTimestamp', () => {
	for (const t of valid) {
		assert.doesNotThrow(() => Coz.validateTimestamp(t), String(t));
	}
});

test('validateTimestamp rejects invalid values', () => {
	for (const t of invalid) {
		assert.throws(() => Coz.validateTimestamp(t), undefined, String(t));
	}
});

for (const field of ['now', 'rvk']) {
	test(`Verify rejects invalid ${field}`, async () => {
		for (const t of invalidRaw) {
			const coz = `{"pay":{"alg":"ES256","${field}":${t}},"sig":"${sig}"}`;
			await assert.rejects(Coz.Verify(coz, key), /validateTimestamp/, `${field} ${t}`);
		}
	});

	test(`Verify accepts valid ${field}`, async () => {
		for (const t of valid) {
			const coz = `{"pay":{"alg":"ES256","${field}":${t}},"sig":"${sig}"}`;
			assert.equal(await Coz.Verify(coz, key), false, `${field} ${t}`); // Bad sig, but no throw.
		}
	});
}
