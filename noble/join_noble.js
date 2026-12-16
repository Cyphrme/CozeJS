// Coz Noble
// join_noble.js joins Coz core with the optional noble algs (ES256k, Ed25519,
// Ed25519ph, Ed448, Ed448ph, BLS12-381) into one file, a drop in for
// coz.min.js.
// ```
// esbuild join_noble.js --bundle --format=esm --minify --sourcemap --outfile=coz_noble.min.js
// ```
import { RegisterAlgImpl } from '../algimpl.js';
import { NobleSigs, NobleHashes } from './noble.js';

RegisterAlgImpl(NobleSigs, NobleHashes);

export * from '../join.js';
export * from './noble.js';
