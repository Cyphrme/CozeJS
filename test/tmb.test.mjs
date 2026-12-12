// Tests that Verify recomputes tmb from pub instead of trusting key.tmb.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

// GoldenKey from Go Coz, the victim.
const victim = {
	alg: 'ES256',
	pub: '2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g',
	tmb: 'U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg',
};

test('rejects attacker pub claiming the victim tmb', async () => {
	const attacker = await Coz.NewKey('ES256');
	const coz = await Coz.SignCozRaw({ pay: { msg: 'spoof', alg: 'ES256', tmb: victim.tmb } }, { ...attacker, tmb: victim.tmb });
	const spoofKey = { alg: 'ES256', pub: attacker.pub, tmb: victim.tmb };
	await assert.rejects(Coz.Verify(JSON.stringify(coz), spoofKey), /tmb/);
});

test('rejects pay tmb that does not match a pub-only key', async () => {
	const attacker = await Coz.NewKey('ES256');
	const coz = await Coz.SignCozRaw({ pay: { msg: 'spoof', alg: 'ES256', tmb: victim.tmb } }, { ...attacker, tmb: victim.tmb });
	await assert.rejects(Coz.Verify(JSON.stringify(coz), { alg: 'ES256', pub: attacker.pub }), /tmb/);
});

test('verifies with a pub-only key', async () => {
	const k = await Coz.NewKey('ES256');
	const coz = await Coz.SignCozRaw({ pay: { msg: 'ok', alg: 'ES256', tmb: k.tmb } }, k);
	assert.equal(await Coz.Verify(JSON.stringify(coz), { alg: 'ES256', pub: k.pub }), true);
});
