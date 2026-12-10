'use strict';

// Outer admission ceiling for a rebuild SSH connection, including slot wait.
const CONNECT_TIMEOUT_MS = 30000;

// Only the named native MAIN proof ELF. The preamble (not an NDJSON frame)
// also carries the pinned MAIN and optionally DIRECT sources, within 1 MiB.
const MAX_MAIN_PROOF_BYTES = 32 * 1024 * 1024;
const MAX_MAIN_PREAMBLE_BYTES = MAX_MAIN_PROOF_BYTES + 1024 * 1024;
const SCOPED_PATH_RPC_TIMEOUT_MS = 30000;

module.exports = { CONNECT_TIMEOUT_MS, MAX_MAIN_PROOF_BYTES, MAX_MAIN_PREAMBLE_BYTES, SCOPED_PATH_RPC_TIMEOUT_MS };