# DIRECT host PPP and networking implementation notes

The DIRECT receiver travels within a bounded SSH argument. These comments are kept outside the shipped Python payload; the implementation and its line numbers are unchanged. Sections below identify the surrounding function and retain the implementation notes.

### `cleanup_nft` (line 1101)

Demand byte equality with the known renderer; a table name/comment alone
is insufficient. Do not run even nft --check during a read-only action.

### `cleanup_edits` (line 1153)

A late positive runtime conflict takes precedence over file diagnostics.

### `cleanup_edits` (line 1171)

A known body is not proof that a persistent include may be removed.

### `cleanup_edits` (line 1187)

No validator for a foreign persistent include graph.

### `pending_native` (line 1263)

Independent live DIRECT sample must agree with the strict stock view.

### `ppp_boot_file` (line 1286)

A same-name override may intentionally suppress a vendor module request.
Do not circumvent it by publishing our own file with a different name.

### `ppp_boot_file` (line 1318)

Never adopt or remove unreceipted files from an older attempt.

### `ppp_policy` (line 1362)

Read-only resolution, including soft dependencies; no install hooks run.
For observers resolve even blacklisted dependencies so we can reject
them explicitly; only the dry-run is unfiltered. Real loads use -b.

### `missing_network_observers` (line 1404)

Even read-only netlink requests can autoload protocol/subsystem modules.
Insist on available providers before ss, nft or ip xfrm, without loading
them as a side effect of preparing a PPP/install plan.

### `check_package_observer_policy` (line 1426)

Package preparation can precede the normal Install baseline. Reject a
known observer blacklist before publishing even the package intent.
PPP itself may not be ready until the runtime packages are installed.

### `ppp_host_scope` (line 1440)

A full VM owns its kernel; a shared-kernel container does not. Require
the detector's documented negative result, not an arbitrary failed probe.

### `ppp_host_scope` (line 1444)

Linux reserves PROC_USER_INIT_INO for the initial user namespace. A
child namespace with a full UID map must not pass this check.

### `observe_ppp_preparation` (line 1460)

Fresh Install requests every provider at next boot, including the
modules already loaded or built in on this boot. Check their policy
and boot-file conflicts even if they need no live load.

### `observe_ppp_preparation` (line 1470)

Only the known legacy leaf can be removed. Prepare rechecks the
boot-file policy against the exact confirmed projection.

### `apply_ppp_preparation` (line 1501)

Use ordinary kmod policy, never --ignore-install/force/insmod.

### `apply_ppp_preparation` (line 1505)

Give the kernel/devtmpfs/udev time to expose the node; never mknod.

### `module_boot_owner` (line 1531)

Legacy PPP-only receipts never claimed ownership of persistence.

### `module_boot_owner` (line 1542)

Older receipts checked and persisted only the absent observers. All
other subset combinations are drift, not alternate file ownership.

### `release_module_boot` (line 1564)

The caller holds the DIRECT flock; do not adopt byte-identical replacements.

### `verify_socks_handoff` (line 1598)

Newer cores allocate UDP per association. Use the observed layout, not
panel version metadata. One deadline covers connect, writes and every
partial read. Never send a UDP datagram or connect to the returned BND.

### `xray_dropin` (line 1660)

Check even an empty manager list: a pending or foreign file is not absence.

### `xray_dropin` (line 1666)

An exact systemctl command record, not a prefix or the first of several.

### `xray_dropin` (line 1682)

Only the existing XTLS file permits inert comments and CRLF.

### `same_xray_dropin` (line 1692)

This operation never owns, writes or changes the MAIN drop-in selection.

### `transit_inbounds` (line 1716)

The applied graph under the panel's Apply lock supplies these descriptors.
HandlerService lists the email index, not generated anonymous accounts.

### `xray_users` (line 1770)

ss prints the IPv4 wildcard as 0.0.0.0 or * on a dual-stack socket.

### `xray_users` (line 1775)

A labeled native reverse account is listed: verify it just like
a subscriber without giving up the transit socket/receipt checks.
Subscriber inventory still requires the full HandlerService list,
not a count. Refuse dynamic or unrecognised account shapes.

### `xray_users` (line 1781)

Protobuf JSON can omit an empty repeated field. A nonempty expected
inventory still has to match the complete runtime inventory below.

### `network_projection` (line 1842)

The narrow first-install profile supports only the stock all-source rules
plus this exact addition. No flushes, masking existing marks, or adoption.

### `network_projection` (line 1856)

iproute2's ip/iprule.c prints IPv4 source addresses and prefix lengths
separately in JSON. Match the canonical candidate exactly in either
encoding; do not accept a hybrid or infer a missing prefix length.

### `vpn_empty` (line 1881)

`nokeys` is essential even though the result is discarded on a nonempty
host. Text mode returns empty stdout for an empty dump, not JSON `[]`.

### `native_vpn` (line 1902)

Refuse generated SysV wrappers and unreviewed local native units.

### `xl_defaults_admitted` (line 1919)

An absent file cannot supply defaults. Keep the existing minimal layout.

### `xl_defaults_admitted` (line 1928)

An inert local file is not the same as a package conffile edited to be inert.

### `xl_defaults_admitted` (line 1930)

The dpkg MD5 is only a conffile record check. The authenticated package's
full SHA256 pins every byte (including both assignments and comments).
observe() has already checked native_vpn, including the helper unit's
on-disk digest and metadata. Only that exact unit can ignore these SysV defaults.

### `enroll_boot` (line 1978)

Verify and unlink relative to the same trusted directory FD.
As with the file writes, other administrative writers must be excluded.

### `ike_include_matches` (line 1987)

A wildcard must never enroll or reload an unmanaged connection.

### `swan_inputs` (line 1995)

The reviewed bytes close both stock globs. Do not validate just individual
setting names: alternate includes, section references and other settings
could still bypass the managed routing configuration.

## Explicit MAIN reattestation

If Rebuild reports MAIN profile drift after an out-of-panel file restore, first confirm that no Apply/cutover is pending. `profile-pin` by itself does not identify which protected file changed. Do not remove a retained lock to run this operation.

A signed-in, onboarded operator can explicitly POST `{"confirm":true}` to `/panel/rebuild/relays/:id/l2tp/reattest-main` with the panel CSRF token. The server supplies the digest from the last settled topology, not from the caller and not from the node under examination. The relay must have the exact published MAIN bytes and pass its unchanged VPN/network/BRIDGE observations. Success changes only the DIRECT MAIN manifest pin; no configuration, topology or service is modified. Issue a separate Preview before a fresh Apply. An unknown response is not permission to replay or unlock.

## Restore a missing pinned IPv4 policy rule

Use the root operator's existing authenticated relay maintenance session. Stage
the reviewed `src/services/rebuildRelayDirectHost.py` from this release at
`/root/celerity-maintenance/rebuildRelayDirectHost.py` in a root-owned private
directory. Take the usual maintenance exclusion for other routing, package and
topology writers, including any pending Apply or cutover. Use the relay's
accepted machine ID and installed DIRECT backup ID and the enrolled panel node
ID. In the following command substitute the 32-hex machine ID, 32-hex backup ID
and 24-hex node ID.

```sh
sudo /usr/bin/python3 -I -B -S /root/celerity-maintenance/rebuildRelayDirectHost.py <<'JSON'
{"action":"repair-missing-rule","machineId":"MACHINE_ID","backupId":"BACKUP_ID","nodeId":"NODE_ID"}
JSON
```

The DIRECT host flock serializes this operation with the existing DIRECT
writers. The host reads all rule selectors from the settled manifest, checks the
pinned file and loaded NET generations and proves the complete protected runtime.
The eligible preimage has the exact enrolled nft policy and local route and an
empty priority 10077. Recovery installs the backup-tagged networkd drop-in, adds one IPv4 rule, verifies the full postimage and
reattests the runtime. Reattestation refreshes only the standard runtime epoch
fields when needed.

- Exit 0 with `{"ok":true,"backupId":"…","repaired":true}` confirms recovery.
  Run ordinary Preview before any later Apply.
- Exit 70 with `DIRECT_RULE_REPAIR_REFUSED` confirms no repair write was
  attempted. An already present rule also returns this status.
- Exit 75, an interrupted session or a missing acknowledgement requires
  read-only reconciliation of the drop-in, rule, route, nft and receipt before deciding
  on another maintenance action.

Install, Apply preparation and explicit recovery set `ManageForeignRoutingPolicyRules=no`
and `ManageForeignRoutes=no` in `/etc/systemd/networkd.conf.d/90-celerity-rebuild-l2tp.conf`.
These settings affect all foreign rules and routes on the relay when networkd next starts.
The historical NET unit and its manifest pin retain their original bytes.

## Ordinary scoped authority observation

The pinned SSH client reads the settled DIRECT receipt and independently samples
the relay files, systemd units, VPN listeners and kernel routing policy. The digest
excludes the receipt fields that a held MAIN step advances. Each sample still checks
the current MAIN file against its receipt pin. Receipt bytes and file generation
must advance together, so an identical replacement is rejected on the same client.

The observer samples twice without taking the system-directory flock. Writer
exclusion comes from the scoped reservation and the held MAIN receiver. A
partially published MAIN or an unavailable physical observation fails the check.
The local fixture exercises observation while an exclusive flock is held. Live
readback after reservation and settlement on the TEST estate remains unverified.
