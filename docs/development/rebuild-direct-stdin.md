# DIRECT receiver transport (map Apply integration)

The ordinary request remains the host's existing UTF-8 JSON to EOF. The wire builder is `require('./rebuildRelayDirect').directRequest('-k 4s 125s', JSON.stringify(request), { mapApply: true })`, returning `{ command, stdin }`. E should pass those values to the existing same-connection `execPinned(command, { stdin, timeout, maxOutputBytes }, verifyBeforeStdin)` after machine-ID attestation. Use the existing owner/authority verifier and reply decoder; never reconnect or retry using a different framing. The helper does not define any account/map action or grant write authority. `bundledMainReceiverCommand` and its held MAIN preamble are unchanged.

The stock compressor/manifest format remains unchanged. Existing calls keep the original quoted-argv command whenever the exact shell argument, including NUL, fits 128 KiB. Map/Apply opts into binary stdin above 120 KiB of encoded DIRECT bytes; when the old full argument cannot fit, existing calls use stdin too. There is no argv-cap bypass. Binary stdin is `exact DIRECT XZ bytes || original JSON`, sent over one SSH exec with no PTY, upload or temporary remote file. Only the static loader goes in argv; it reads exactly the length set by the authenticated caller, verifies SHA-256 before decompression, validates one bounded XZ stream plus the reconstructed source length/digest before module execution, then hands the untouched fd to the original JSON reader. Pack/source caps are 512 KiB/4 MiB; the JSON cap remains 25 MiB and shell timeouts are unchanged. Prefix failure returns silent exit 75, not a business-level no-write receipt or retry permission.

## Repack the actual sibling delivery

Apply the host writer and transport deltas to the same offline staged tree. Use `git apply --check` before `git apply`; if extracting under another Git repository, set `GIT_CEILING_DIRECTORIES` to the staged tree's parent so Git cannot discover the containing checkout and skip files. Use the current packer against that staged tree:

```sh
python3 -B scripts/pack-rebuild-relay-direct.py --root "$staged" --measure
python3 -B scripts/pack-rebuild-relay-direct.py --root "$staged"
python3 -B scripts/pack-rebuild-relay-direct.py --root "$staged" --check
python3 -B scripts/test-rebuild-relay-direct-sshd.py --root "$staged" --work-dir "$evidence"
```

The staged tree needs the fixture and local dependencies (`node_modules`; no installs required). The SSH replay requires Linux user/network namespaces, working `newuidmap`/`newgidmap` and subordinate IDs, bubblewrap, iproute2, OpenSSH server including its privilege-separation helpers, `ssh-keygen`, Python 3 and Node.js. It generates throwaway keys, uses a private `/run/sshd` and private loopback-only listener, and makes no external connection. Both positive runs execute the actual read-only DIRECT `prove-applied-main` action; no map writer is invoked. Run the joined map/native tests separately on the same exact repack. Older transport fakes which directly `JSON.parse(options.stdin)` or round-trip it through JSON must handle the verified binary prefix when the new closure makes legacy argv overflow; do not use an earlier pack merely to keep those fixtures green.

## Sizing evidence

The stock loader and compressor round-trip exact HEAD source. For a representative narrow projection only, the real B preview boot observer and nft renderer additions were spliced into the stock DIRECT closure; this does not contain the sibling host writer, read/remove C or intent/generation scaffolding.

| Closure | Source | Packed | Radix-encoded | Old argv incl. NUL (`-k 4s 125s`) | Binary-path argv incl. NUL |
|---|---:|---:|---:|---:|---:|
| Stock | 551,418 | 111,680 | 129,409 | 130,996 | 1,812 |
| Map/Apply sizing projection | 555,560 | 112,504 | 130,382 | 131,969 | 1,812 |
