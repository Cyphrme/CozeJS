// Coz Noble PQ
// join_noble_pq.js joins Coz core, the optional noble algs (ES256k, Ed25519,
// Ed25519ph, Ed448, Ed448ph, BLS12-381), and MLDSA65-Ed25519 into one file, a
// drop in for coz.min.js.
// ```
// esbuild join_noble_pq.js --bundle --format=esm --minify --sourcemap --outfile=coz_noble_pq.min.js
// ```
import { RegisterAlgImpl } from '../algimpl.js';
import { NobleSigs, NobleHashes } from '../noble/noble.js';
import { NoblePqSigs } from './noble_pq.js';

RegisterAlgImpl({ ...NobleSigs, ...NoblePqSigs }, NobleHashes);

export * from '../join.js';
export * from '../noble/noble.js';
export * from './noble_pq.js';
