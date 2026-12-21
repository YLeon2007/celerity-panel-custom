# Path controller compatibility assets

`legacy/` contains the exact runtime and unit shipped by the unversioned 1.6.60 TEST predecessor at `66f5be9a776c2bf15804f3bf46b1f3244fbf2bc8`. The `v1.6.60` through `v1.6.63` tags use the same bytes with versioned owner manifests. Their runtime predates same-family relay reserves. The 1.6.59 release had no controller.

`v1.6.64/` matches tags `v1.6.64` and `v1.6.65`. `v1.6.67/` matches tags `v1.6.66` through `v1.6.76`. Both pairs support single-probe relay reserves.

`v1.6.77/` matches `v1.6.77` through `v1.6.86` and supports grouped HTTPS probes. The `groupedProbes` flag preserves this config capability for inspection and rollback after the panel version changes.

Keep each supported predecessor's exact runtime and unit from its released tree in this directory and register its panel SemVer and both SHA-256 digests in `releases.json`. Reuse an entry when multiple releases ship identical bytes. When changing either artifact, bump the panel version and keep the prior release entry intact. Entries are packaged with the panel and supplied in the SSH receiver itself. The installed manifest selects the expected pair and the receiver checks the exact managed files before accepting it. During Apply or rollback, stdin selects a registered release and never supplies runtime or unit bytes.

Run `npm run test:path-controller-compat` (also the first check in `npm test`) in a full Git checkout with all release tags. It selects the highest reachable stable `vX.Y.Z` tag strictly older than `package.json` and checks its registration and the digests of its tagged runtime and unit. A missing predecessor or missing registration fails the check. The controller and host test suites can run separately from an exported source archive.

The receiver can restore historical pairs that share the config and status schema supported by its current runtime helpers. Changes to those schemas require explicit migration and rollback support. The SSH command size check applies to the complete packaged receiver and its compatibility assets.

A failed host transition restores the original manifest bytes. An explicit rollback publishes the prior manifest format, release and config digest with a new generation to invalidate stale plans.