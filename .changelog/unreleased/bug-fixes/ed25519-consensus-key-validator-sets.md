- CometBFT only accepts Ed25519 validator keys. A validator whose consensus
  key is not Ed25519 is now kept out of the consensus and below-capacity
  validator sets on every path (bonds, redelegations, unjailing, reactivation
  and promotions), such a key is never sent to CometBFT, and creating a
  validator with such a key is rejected. A one-off migration,
  `remove_validators_without_ed25519_consensus_key`, is provided for the
  upgrade that ships this change.
