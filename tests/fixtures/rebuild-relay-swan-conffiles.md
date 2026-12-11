# Debian 13 strongSwan conffile fixture

`rebuild-relay-swan-conffiles.json.gz` contains unmodified conffile bytes from authenticated Debian trixie-security amd64 archives for `6.0.1-6+deb13u7`, `6.0.1-6+deb13u8` and `6.0.1-6+deb13u9`. Its metadata records the `InRelease` URL and SHA-256, the signed uncompressed `Packages` SHA-256, and each archive's signed path, size and SHA-256. Each conffile carries its mode, UID, GID, MD5 and SHA-256. Identical payloads share one entry by SHA-256. The u8 and u9 `charon.conf` bytes are identical.

The fixture builder reads the `provenance.json` from the Debian signature/index/archive verification and extraction step. Point it at that receipt while its referenced extracted files are available, then compare the compressed result byte for byte.

```sh
python3 tests/fixtures/build-rebuild-relay-swan.py /path/to/swan-debian/provenance.json tests/fixtures/rebuild-relay-swan-conffiles.json.gz
```

Run from the repository root on Debian with Python and `/usr/bin/dpkg-query`.

```sh
/usr/bin/python3 -I -B src/services/tests/rebuildRelayDirectSwanUpgradeHost.py
```

An optional first argument selects a separate checkout's `src/services/rebuildRelayDirectHost.py`. The full tree exercises the 44 plugin conffiles and all supported optional settings sets using their real bytes. The fixture composes this closure on disk and models installed package status. The product runs its normal command wrapper and the real `dpkg-query` reads that private status database. The DIRECT stdin handlers, temporary files and file locks are real. Service, listener, PPP and kernel policy observations and effects are modeled. The two acceptance cases cover u8 on the base receipt and u9 on the full receipt. Refusals independently vary package status metadata or on-disk inputs.
