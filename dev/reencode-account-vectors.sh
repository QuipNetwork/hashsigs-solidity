#!/usr/bin/env bash
# Re-derive the calldata and ERC-1271 envelope fields of every committed
# account-wrapper fixture from the proofs already in it, without re-signing.
# Use after an account ABI change (selector or argument encoding) that
# leaves the proofs themselves valid; SHRINCSAccountVectorFixtures' drift
# tests fail until this has been run. New proofs still come from
# dev/export-account-vectors.sh (256s keccak) or the hashsigs-rs generator
# (128s).
#
# Each profile owns one fixture file (see fixturePath() in
# test/SHRINCSAccountVectorFixtures.t.sol), so the test runs once per
# profile. Pass profile names to limit the run.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FORGE="${FORGE:-forge}"

if [ "$#" -gt 0 ]; then
	PROFILES=("$@")
else
	PROFILES=(default test-128s-q18 test-128s-q20 256s-sha2)
fi

cd "$ROOT_DIR"
for profile in "${PROFILES[@]}"; do
	echo "== $profile"
	# Rewrite first, then run the whole suite so the drift and replay
	# tests confirm the rewritten file before the next profile starts.
	FOUNDRY_PROFILE="$profile" SHRINCS_REENCODE_ACCOUNT_VECTORS=true \
		"$FORGE" test \
		--match-path test/SHRINCSAccountVectorFixtures.t.sol \
		--match-test testReencodeFixture
	FOUNDRY_PROFILE="$profile" "$FORGE" test \
		--match-path test/SHRINCSAccountVectorFixtures.t.sol
done
