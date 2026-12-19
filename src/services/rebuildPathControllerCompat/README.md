# Path controller compatibility assets

`legacy/` contains the exact runtime and unit shipped by the unversioned 1.6.60 TEST predecessor at `66f5be9a776c2bf15804f3bf46b1f3244fbf2bc8`. The 1.6.60 release uses the same bytes with a versioned owner manifest. The 1.6.59 release had no controller.

The versioned 1.6.63 predecessor at `ee5981de25fd107dee90c208805b39e57938c0df` ships the same runtime and unit bytes. Its versioned owner manifest identifies release `1.6.63`. Its runtime supports separate IPv4 and IPv6 paths and predates same-family relay reserves.

`v1.6.67/` is also byte-identical to the runtime and unit at each of the `v1.6.68` through `v1.6.76` tags. These releases support single-probe relay reserves, not grouped HTTPS probes.

Keep each supported predecessor's exact runtime and unit from its released tree in this directory and register its panel SemVer and both SHA-256 digests in `releases.json`. Reuse an entry when multiple releases ship identical bytes. When changing either artifact, bump the panel version and keep the prior release entry intact. Entries are packaged with the panel and supplied in the SSH receiver itself. The installed manifest selects the expected pair and the receiver checks the exact managed files before accepting it. During Apply or rollback, stdin selects a registered release and never supplies runtime or unit bytes.

The receiver can restore historical pairs that share the config and status schema supported by its current runtime helpers. Changes to those schemas require explicit migration and rollback support. The SSH command size check applies to the complete packaged receiver and its compatibility assets.

A failed host transition restores the original manifest bytes. An explicit rollback publishes the prior manifest format, release and config digest with a new generation to invalidate stale plans.