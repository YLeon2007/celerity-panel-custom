# C³ CELERITY v1.6.48 — Per-account L2TP exits

- Assign an individual Internet exit to an L2TP account, or keep **Inherit** to use the relay's existing default. Choose a bridge directly linked to the account's relay, with or without the relay's configured geo routing. If there are no geo rules, both choices behave the same.
- Switching between prepared exits keeps the L2TP/IPsec session up and does not restart Xray. New connections use the new exit. **Switch now** requests closure of matching TCP connections for that account only, after the new route is verified. Adding the first or removing the last exit profile takes a regular profile Apply and can restart Xray.
- Per-account exits through an intermediate relay are not supported. An active scoped branch in the connected component blocks account-exit Apply. For a relay with a legacy L2TP network layout (`409`), run a regular Apply for the relay first; reinstalling L2TP is not required.
- An account with an assigned exit cannot be deleted. Apply **Inherit** before deleting it.
- DIRECT now sends its packaged helper over SSH stdin rather than placing it in one long command argument. The receiver validates the payload length and SHA-256 before executing it.
