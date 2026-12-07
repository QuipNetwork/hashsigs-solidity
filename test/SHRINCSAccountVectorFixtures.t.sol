// Copyright (C) 2026 quip.network
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import {Test} from "../lib/forge-std/src/Test.sol";
import {SHRINCS} from "../contracts/SHRINCS.sol";
import {StatelessLayout} from "../contracts/StatelessLayout.sol";
import {HashSuite} from "shrincs-hash/HashSuite.sol";
import {SHRINCSParams} from "shrincs-profile/SHRINCSParams.sol";
import {
    SHRINCSAccountVerifierExample
} from "../contracts/examples/SHRINCSAccountVerifierExample.sol";
import {
    SHRINCSAccountSigningFacade
} from "./helpers/SHRINCSAccountSigningFacade.sol";
import {
    SHRINCSAccountVectorExport
} from "./helpers/SHRINCSAccountVectorExport.sol";

// Stand-in for the account's three stateless entry points, used where no
// real account can rebuild a fixture's context (see (3) below). It declares
// the account's exact external signatures, so a committed calldata blob is
// dispatched by its own selector and its argument bytes reach the SHRINCS
// library untouched, exactly as they would through the account; only the
// context comes from what the test recorded instead of from account state.
contract SHRINCSAccountFixtureLibraryHarness {
    bytes32 internal commitment;
    SHRINCS.ActionContext internal actionContext;
    SHRINCS.RotationContext internal rotationContext;

    function setActionContext(
        bytes32 commitment_,
        SHRINCS.ActionContext calldata context
    ) external {
        commitment = commitment_;
        actionContext = context;
    }

    function setRotationContext(
        bytes32 commitment_,
        SHRINCS.RotationContext calldata context
    ) external {
        commitment = commitment_;
        rotationContext = context;
    }

    function verifyStatelessAction(
        SHRINCS.PublicKey calldata publicKey,
        bytes32 actionType,
        bytes32 payloadHash,
        bytes calldata signature
    ) external view returns (bool) {
        SHRINCS.ActionContext memory context = actionContext;
        require(actionType == context.actionType, "action type mismatch");
        require(payloadHash == context.payloadHash, "payload hash mismatch");
        return
            SHRINCS.verifyStateless(
                commitment, publicKey, context, signature
            );
    }

    // Mirrors the stateless branch of the account's isValidSignature: drop
    // the mode byte, re-tag the rest with SHRINCS.statelessActionEnvelope,
    // and verify the re-tagged fields in place. `envelope` is the only
    // dynamic argument, so its bytes sit at the very end of calldata, as
    // they do in a direct isValidSignature(hash, envelope) call.
    function isValidStatelessEnvelope(bytes calldata envelope)
        external
        view
        returns (bool)
    {
        (
            SHRINCS.PublicKey calldata publicKey,
            bytes32 actionType,
            bytes32 payloadHash,
            bytes calldata signature
        ) = SHRINCS.statelessActionEnvelope(envelope[1:]);
        SHRINCS.ActionContext memory context = actionContext;
        require(actionType == context.actionType, "action type mismatch");
        require(payloadHash == context.payloadHash, "payload hash mismatch");
        return
            SHRINCS.verifyStateless(
                commitment, publicKey, context, signature
            );
    }

    function rotateToFreshKey(
        SHRINCS.PublicKey calldata currentPublicKey,
        bytes calldata recoverySignature,
        SHRINCS.StatefulRotationTarget calldata nextKey
    ) external view returns (bytes32) {
        return SHRINCS.rotateStatefulViaStateless(
            commitment,
            currentPublicKey,
            rotationContext,
            recoverySignature,
            nextKey
        );
    }

    function rotateFullKey(
        SHRINCS.PublicKey calldata currentPublicKey,
        bytes calldata recoverySignature,
        SHRINCS.RotationTarget calldata nextKey
    ) external view returns (bytes32) {
        return SHRINCS.statelessRotate(
            commitment,
            currentPublicKey,
            rotationContext,
            recoverySignature,
            nextKey
        );
    }
}

// SHRINCSAccountVectorFixtures: guards the COMMITTED account-wrapper
// fixtures (test/test_vectors/shrincs_account_wrapper_vectors*.json), one
// file per profile, selected together with the active profile's constants.
//
// Three things are checked against the bytes as committed, with no
// re-encoding between the file and the contract under test:
//
//  1. Drift. Every committed calldata blob and ERC-1271 envelope must equal
//     what the current account ABI encodes for the proof in the same
//     bundle's *_vector_abi, and the copies embedded inside *_vector_abi
//     must match too. An account ABI change that is not followed by a
//     fixture regeneration fails here. (The compact-signature migration
//     changed three selectors and the stateless proof encoding while the
//     committed calldata kept the old form; nothing executed the committed
//     bytes, so nothing noticed.)
//
//  2. Account replay (256s profiles). The 256s fixtures were signed for a
//     real SHRINCSAccountVerifierExample: their domain separator is the
//     account's own
//     keccak256(abi.encode(DOMAIN_TAG, 31337, FIXTURE_ACCOUNT)).
//     The account is placed at that address in the state the bundle was
//     signed against and the committed calldata/envelope is executed,
//     asserting the result and the account state afterwards.
//
//  3. Library replay (128s profiles). The Rust-generated 128s fixtures use
//     synthetic per-bundle domain separators (hashes of fixed labels in
//     hashsigs-rs's generator) that no (chain id, address) pair produces,
//     so no account instance can rebuild their context and (2) is
//     impossible. The committed calldata's arguments are instead fed to the
//     SHRINCS library under the bundle's recorded context.
//
//  4. Envelope proof boundary. SHRINCS.statelessActionEnvelope does not
//     check that the proof it re-tags lies inside the envelope, so a proof
//     whose tail is cut off (claimed length unchanged) is read back as
//     zeros. The tests pin both sides: cutting zero bytes still verifies
//     (masked-hash profiles), cutting a nonzero byte never does.
//
// Regeneration. When the account ABI changes but the proofs do not, the
// calldata/envelope fields are re-derived from the committed proofs without
// re-signing (needed at 128s, where in-Solidity signing is infeasible):
// dev/reencode-account-vectors.sh runs
// testReencodeFixture under each profile with
// SHRINCS_REENCODE_ACCOUNT_VECTORS=true. It rewrites only derived fields;
// every proof, key, context, and message byte is carried over unchanged.
// New proofs come from dev/export-account-vectors.sh (256s, either hash
// suite) or the hashsigs-rs generator (128s).
contract SHRINCSAccountVectorFixturesTest is Test {
    bytes4 internal constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    // The account the 256s fixtures were signed for: the first contract
    // SHRINCSAccountVectorExportTest deploys after its setUp (forge's
    // default test-contract address at nonce 2), on forge's default chain
    // id 31337.
    address internal constant FIXTURE_ACCOUNT =
        0x2e234DAe75C793f67A35089C9d99245E1C58470b;
    bytes32 internal constant DOMAIN_TAG = keccak256("shrincs-account-v1");
    // Any address other than the account owner (this test contract).
    address internal constant THIRD_PARTY = address(0xBEEF);

    string internal constant STATEFUL = ".testExportStatefulActionBundle";
    string internal constant STATELESS = ".testExportStatelessActionBundle";
    // line-length: allow — JSON path is one unbreakable token
    string internal constant STATEFUL_ROTATION =
        ".testExportStatefulOnlyRotationBundle";
    string internal constant FULL_ROTATION = ".testExportFullRotationBundle";

    SHRINCSAccountFixtureLibraryHarness internal harness;
    string internal vectors;

    function setUp() public {
        harness = new SHRINCSAccountFixtureLibraryHarness();
        vectors = vm.readFile(fixturePath());
    }

    function is256s() internal pure returns (bool) {
        return SHRINCSParams.HASH_LEN == 32;
    }

    function fixturePath() internal pure returns (string memory) {
        if (is256s()) {
            if (HashSuite.HASH_SUITE_ID == 2) {
                // line-length: allow — vector path is one unbreakable token
                return "test/test_vectors/shrincs_account_wrapper_vectors_256s_sha2.json";
            }
            return "test/test_vectors/shrincs_account_wrapper_vectors.json";
        }
        if (SHRINCSParams.STATELESS_SIGNATURE_LIMIT == 262_144) {
            // line-length: allow — vector path is one unbreakable token
            return "test/test_vectors/shrincs_account_wrapper_vectors_128s_q18_keccak.json";
        }
        // line-length: allow — vector path is one unbreakable token
        return "test/test_vectors/shrincs_account_wrapper_vectors_128s_q20_keccak.json";
    }

    // ---------------------------------------------------------------
    // Fixture access
    // ---------------------------------------------------------------

    function committed(string memory bundle, string memory key)
        internal
        view
        returns (bytes memory)
    {
        return vm.parseJsonBytes(vectors, string.concat(bundle, ".", key));
    }

    function statefulVector()
        internal
        view
        returns (SHRINCSAccountVectorExport.StatefulActionVector memory)
    {
        return abi.decode(
            committed(STATEFUL, "stateful_vector_abi"),
            (SHRINCSAccountVectorExport.StatefulActionVector)
        );
    }

    function statelessVector()
        internal
        view
        returns (SHRINCSAccountVectorExport.StatelessActionVector memory)
    {
        return abi.decode(
            committed(STATELESS, "stateless_vector_abi"),
            (SHRINCSAccountVectorExport.StatelessActionVector)
        );
    }

    function statefulRotationVector()
        internal
        view
        returns (SHRINCSAccountVectorExport
                    .StatefulOnlyRotationVector memory)
    {
        return abi.decode(
            committed(STATEFUL_ROTATION, "stateful_rotation_vector_abi"),
            (SHRINCSAccountVectorExport.StatefulOnlyRotationVector)
        );
    }

    function fullRotationVector()
        internal
        view
        returns (SHRINCSAccountVectorExport.FullRotationVector memory)
    {
        return abi.decode(
            committed(FULL_ROTATION, "full_rotation_vector_abi"),
            (SHRINCSAccountVectorExport.FullRotationVector)
        );
    }

    // ---------------------------------------------------------------
    // Derived fields: the current account ABI's encoding of each bundle
    // ---------------------------------------------------------------

    function rederive(
        SHRINCSAccountVectorExport.StatefulActionVector memory vector_
    )
        internal
        pure
        returns (SHRINCSAccountVectorExport.StatefulActionVector memory)
    {
        // line-length: allow — fmt canonical assignment exceeds cap
        vector_.verifyCalldata =
            SHRINCSAccountVectorExport.statefulVerifyCalldata(
                vector_.publicKey,
                vector_.actionType,
                vector_.payloadHash,
                vector_.signature
            );
        vector_.erc1271Envelope =
            SHRINCSAccountSigningFacade.encodeStateful1271Envelope(
                vector_.publicKey,
                vector_.actionType,
                vector_.payloadHash,
                vector_.signature
            );
        return vector_;
    }

    function rederive(
        SHRINCSAccountVectorExport.StatelessActionVector memory vector_
    )
        internal
        pure
        returns (SHRINCSAccountVectorExport.StatelessActionVector memory)
    {
        vector_.verifyCalldata =
            SHRINCSAccountVectorExport.statelessVerifyCalldata(
                vector_.publicKey,
                vector_.actionType,
                vector_.payloadHash,
                vector_.signature
            );
        vector_.erc1271Envelope =
            SHRINCSAccountSigningFacade.encodeStateless1271Envelope(
                vector_.publicKey,
                vector_.actionType,
                vector_.payloadHash,
                vector_.signature
            );
        return vector_;
    }

    function rederive(
        SHRINCSAccountVectorExport.StatefulOnlyRotationVector memory vector_
    )
        internal
        pure
        returns (SHRINCSAccountVectorExport
                    .StatefulOnlyRotationVector memory)
    {
        // line-length: allow — fmt canonical assignment exceeds cap
        vector_.rotateCalldata =
            SHRINCSAccountVectorExport.rotateToFreshKeyCalldata(
                vector_.currentPublicKey,
                vector_.recoverySignature,
                vector_.nextKey
            );
        return vector_;
    }

    function rederive(
        SHRINCSAccountVectorExport.FullRotationVector memory vector_
    )
        internal
        pure
        returns (SHRINCSAccountVectorExport.FullRotationVector memory)
    {
        vector_.rotateCalldata =
            SHRINCSAccountVectorExport.rotateFullKeyCalldata(
                vector_.currentPublicKey,
                vector_.recoverySignature,
                vector_.nextKey
            );
        return vector_;
    }

    // ---------------------------------------------------------------
    // 1. Drift: committed bytes equal the current ABI's encoding
    // ---------------------------------------------------------------

    // Compares by hash: these blobs run to hundreds of kilobytes and
    // assertEq(bytes, bytes) would print both in full on a mismatch.
    function assertSameBytes(
        bytes memory actual,
        bytes memory expected,
        string memory err
    ) internal pure {
        assertEq(keccak256(actual), keccak256(expected), err);
    }

    function testStatefulActionFixtureIsCurrent() public view {
        bytes memory blob = committed(STATEFUL, "stateful_vector_abi");
        SHRINCSAccountVectorExport.StatefulActionVector memory vector_ =
            rederive(statefulVector());
        assertSameBytes(
            blob,
            abi.encode(vector_),
            "stateful_vector_abi embeds stale calldata or envelope"
        );
        assertSameBytes(
            committed(STATEFUL, "stateful_verify_calldata"),
            vector_.verifyCalldata,
            "stateful_verify_calldata is stale"
        );
        assertSameBytes(
            committed(STATEFUL, "stateful_1271_envelope"),
            vector_.erc1271Envelope,
            "stateful_1271_envelope is stale"
        );
    }

    function testStatelessActionFixtureIsCurrent() public view {
        bytes memory blob = committed(STATELESS, "stateless_vector_abi");
        SHRINCSAccountVectorExport.StatelessActionVector memory vector_ =
            rederive(statelessVector());
        assertSameBytes(
            blob,
            abi.encode(vector_),
            "stateless_vector_abi embeds stale calldata or envelope"
        );
        assertSameBytes(
            committed(STATELESS, "stateless_verify_calldata"),
            vector_.verifyCalldata,
            "stateless_verify_calldata is stale"
        );
        assertSameBytes(
            committed(STATELESS, "stateless_1271_envelope"),
            vector_.erc1271Envelope,
            "stateless_1271_envelope is stale"
        );
    }

    function testStatefulOnlyRotationFixtureIsCurrent() public view {
        bytes memory blob =
            committed(STATEFUL_ROTATION, "stateful_rotation_vector_abi");
        SHRINCSAccountVectorExport.StatefulOnlyRotationVector memory
            vector_ = rederive(statefulRotationVector());
        assertSameBytes(
            blob,
            abi.encode(vector_),
            "stateful_rotation_vector_abi embeds stale calldata"
        );
        assertSameBytes(
            committed(STATEFUL_ROTATION, "stateful_rotation_calldata"),
            vector_.rotateCalldata,
            "stateful_rotation_calldata is stale"
        );
    }

    function testFullRotationFixtureIsCurrent() public view {
        bytes memory blob =
            committed(FULL_ROTATION, "full_rotation_vector_abi");
        SHRINCSAccountVectorExport.FullRotationVector memory vector_ =
            rederive(fullRotationVector());
        assertSameBytes(
            blob,
            abi.encode(vector_),
            "full_rotation_vector_abi embeds stale calldata"
        );
        assertSameBytes(
            committed(FULL_ROTATION, "full_rotation_calldata"),
            vector_.rotateCalldata,
            "full_rotation_calldata is stale"
        );
    }

    // ---------------------------------------------------------------
    // 2. Account replay (256s): committed bytes against a real account
    // ---------------------------------------------------------------

    // Place a fresh account at the address the 256s fixtures were signed
    // for, with this test as owner, and confirm it reproduces the bundle's
    // domain separator. A mismatch means the fixture was signed for a
    // different chain id or account address and cannot be replayed.
    function deployFixtureAccount(
        bytes32 commitment,
        bytes32 expectedDomainSeparator
    ) internal returns (SHRINCSAccountVerifierExample account) {
        assertEq(
            keccak256(
                abi.encode(DOMAIN_TAG, block.chainid, FIXTURE_ACCOUNT)
            ),
            expectedDomainSeparator,
            "fixture domain separator is not FIXTURE_ACCOUNT's"
        );
        deployCodeTo(
            // line-length: allow — artifact id is one unbreakable token
            "SHRINCSAccountVerifierExample.sol:SHRINCSAccountVerifierExample",
            abi.encode(commitment),
            FIXTURE_ACCOUNT
        );
        account = SHRINCSAccountVerifierExample(FIXTURE_ACCOUNT);
        assertEq(account.owner(), address(this), "test must own the account");
    }

    function testStatefulActionFixtureReplaysOnAccount() public {
        vm.skip(!is256s());
        SHRINCSAccountVectorExport.StatefulActionVector memory vector_ =
            statefulVector();
        SHRINCSAccountVerifierExample account = deployFixtureAccount(
            vector_.currentSHRINCSPublicKey, vector_.context.domainSeparator
        );

        assertEq(
            account.isValidSignature(
                abi.decode(vector_.message, (bytes32)),
                committed(STATEFUL, "stateful_1271_envelope")
            ),
            ERC1271_MAGIC_VALUE,
            "committed stateful envelope must return the magic value"
        );

        (bool ok, bytes memory ret) = address(account)
            .call(committed(STATEFUL, "stateful_verify_calldata"));
        assertTrue(ok, "committed stateful calldata must not revert");
        assertTrue(
            abi.decode(ret, (bool)),
            "committed stateful calldata must verify"
        );
        assertEq(account.nonce(), 1, "stateful action consumes the nonce");
        assertEq(
            account.nextStatefulLeafIndex(),
            2,
            "stateful action consumes leaf 1"
        );
        assertEq(
            account.statelessSignaturesUsed(),
            0,
            "stateful action leaves the stateless budget untouched"
        );
    }

    function testStatelessActionFixtureReplaysOnAccount() public {
        vm.skip(!is256s());
        SHRINCSAccountVectorExport.StatelessActionVector memory vector_ =
            statelessVector();
        SHRINCSAccountVerifierExample account = deployFixtureAccount(
            vector_.currentSHRINCSPublicKey, vector_.context.domainSeparator
        );

        assertEq(
            account.isValidSignature(
                abi.decode(vector_.message, (bytes32)),
                committed(STATELESS, "stateless_1271_envelope")
            ),
            ERC1271_MAGIC_VALUE,
            "committed stateless envelope must return the magic value"
        );

        (bool ok, bytes memory ret) = address(account)
            .call(committed(STATELESS, "stateless_verify_calldata"));
        assertTrue(ok, "committed stateless calldata must not revert");
        assertTrue(
            abi.decode(ret, (bool)),
            "committed stateless calldata must verify"
        );
        assertEq(account.nonce(), 1, "stateless action consumes the nonce");
        assertEq(
            account.statelessSignaturesUsed(),
            1,
            "stateless action spends one stateless use"
        );
        assertEq(account.keyVersion(), 0, "an action keeps the key epoch");
        assertEq(
            account.currentSHRINCSPublicKey(),
            vector_.currentSHRINCSPublicKey,
            "an action keeps the installed key"
        );
    }

    function testStatefulOnlyRotationFixtureReplaysOnAccount() public {
        vm.skip(!is256s());
        SHRINCSAccountVectorExport.StatefulOnlyRotationVector memory
            vector_ = statefulRotationVector();
        SHRINCSAccountVerifierExample account = deployFixtureAccount(
            vector_.currentSHRINCSPublicKey, vector_.context.domainSeparator
        );
        account.setStatefulPolicyRecoveryRotation();
        account.enterRecoveryMode();

        (bool ok, bytes memory ret) = address(account)
            .call(committed(STATEFUL_ROTATION, "stateful_rotation_calldata"));
        assertTrue(ok, "committed rotateToFreshKey calldata must not revert");
        assertTrue(
            abi.decode(ret, (bool)),
            "committed rotateToFreshKey calldata must rotate"
        );
        assertEq(
            account.currentSHRINCSPublicKey(),
            bytes32(vector_.nextKey.publicKeyCommitment),
            "rotation installs the fixture's next commitment"
        );
        assertRotatedState(account);
        assertEq(
            account.statelessSignaturesUsed(),
            1,
            "stateful-only rotation carries the stateless use forward"
        );
    }

    function testFullRotationFixtureReplaysOnAccount() public {
        vm.skip(!is256s());
        SHRINCSAccountVectorExport.FullRotationVector memory vector_ =
            fullRotationVector();
        SHRINCSAccountVerifierExample account = deployFixtureAccount(
            vector_.currentSHRINCSPublicKey, vector_.context.domainSeparator
        );
        account.setStatefulPolicyRecoveryRotation();
        account.enterRecoveryMode();

        (bool ok, bytes memory ret) = address(account)
            .call(committed(FULL_ROTATION, "full_rotation_calldata"));
        assertTrue(ok, "committed rotateFullKey calldata must not revert");
        assertTrue(
            abi.decode(ret, (bool)),
            "committed rotateFullKey calldata must rotate"
        );
        assertEq(
            account.currentSHRINCSPublicKey(),
            bytes32(vector_.nextKey.publicKeyCommitment),
            "rotation installs the fixture's next commitment"
        );
        assertRotatedState(account);
        // The fixture rotates to a key with different stateless material,
        // so the stateless budget restarts under the new key.
        assertTrue(
            keccak256(vector_.currentPublicKey.pkSeed)
                != keccak256(vector_.nextKey.pkSeed),
            "fixture must rotate the stateless key material"
        );
        assertEq(
            account.statelessSignaturesUsed(),
            0,
            "full rotation to new stateless material resets the budget"
        );
    }

    // Consumption is owner-only. The committed authorizations are valid,
    // so a third party that got hold of one could otherwise submit it
    // first: the account would spend the nonce (and the stateful leaf or a
    // stateless use) with no action performed, and the signer's pending
    // authorization would be dead. The call must revert, leave every
    // counter untouched, and leave the authorization usable by the owner.

    function testStatefulActionFixtureCannotBeConsumedByThirdParty() public {
        vm.skip(!is256s());
        SHRINCSAccountVectorExport.StatefulActionVector memory vector_ =
            statefulVector();
        SHRINCSAccountVerifierExample account = deployFixtureAccount(
            vector_.currentSHRINCSPublicKey, vector_.context.domainSeparator
        );
        bytes memory data = committed(STATEFUL, "stateful_verify_calldata");

        vm.prank(THIRD_PARTY);
        (bool ok, bytes memory ret) = address(account).call(data);
        assertFalse(ok, "a third party must not consume the authorization");
        assertEq(
            ret,
            abi.encodeWithSignature("Error(string)", "only owner"),
            "the call must fail the owner check"
        );
        assertEq(account.nonce(), 0, "nonce must be untouched");
        assertEq(
            account.nextStatefulLeafIndex(), 1, "leaf must be untouched"
        );

        (ok, ret) = address(account).call(data);
        assertTrue(
            ok && abi.decode(ret, (bool)),
            "the owner can still use the authorization"
        );
        assertEq(account.nonce(), 1, "owner use consumes the nonce");
    }

    function testStatelessActionFixtureCannotBeConsumedByThirdParty()
        public
    {
        vm.skip(!is256s());
        SHRINCSAccountVectorExport.StatelessActionVector memory vector_ =
            statelessVector();
        SHRINCSAccountVerifierExample account = deployFixtureAccount(
            vector_.currentSHRINCSPublicKey, vector_.context.domainSeparator
        );
        bytes memory data = committed(STATELESS, "stateless_verify_calldata");

        vm.prank(THIRD_PARTY);
        (bool ok, bytes memory ret) = address(account).call(data);
        assertFalse(ok, "a third party must not consume the authorization");
        assertEq(
            ret,
            abi.encodeWithSignature("Error(string)", "only owner"),
            "the call must fail the owner check"
        );
        assertEq(account.nonce(), 0, "nonce must be untouched");
        assertEq(
            account.statelessSignaturesUsed(),
            0,
            "stateless budget must be untouched"
        );

        (ok, ret) = address(account).call(data);
        assertTrue(
            ok && abi.decode(ret, (bool)),
            "the owner can still use the authorization"
        );
        assertEq(account.nonce(), 1, "owner use consumes the nonce");
        assertEq(
            account.statelessSignaturesUsed(),
            1,
            "owner use spends one stateless use"
        );
    }

    function assertRotatedState(SHRINCSAccountVerifierExample account)
        internal
        view
    {
        assertEq(account.nonce(), 1, "rotation consumes the nonce");
        assertEq(account.keyVersion(), 1, "rotation opens a new key epoch");
        assertFalse(account.recoveryMode(), "rotation leaves recovery mode");
        assertEq(
            uint8(account.statefulPolicy()),
            uint8(
                SHRINCSAccountVerifierExample.StatefulPolicy.MonotonicIndex
            ),
            "rotation restores monotonic leaf tracking"
        );
        assertEq(
            account.nextStatefulLeafIndex(),
            1,
            "rotation restarts stateful signing at leaf 1"
        );
    }

    // ---------------------------------------------------------------
    // 3. Library replay (128s): committed calldata under the recorded
    //    context
    // ---------------------------------------------------------------

    function testStatelessActionFixtureVerifiesThroughLibrary() public {
        vm.skip(is256s());
        SHRINCSAccountVectorExport.StatelessActionVector memory vector_ =
            statelessVector();
        harness.setActionContext(
            vector_.currentSHRINCSPublicKey, vector_.context
        );
        (bool ok, bytes memory ret) = address(harness)
            .call(committed(STATELESS, "stateless_verify_calldata"));
        assertTrue(ok, "committed stateless calldata must not revert");
        assertTrue(
            abi.decode(ret, (bool)),
            "committed stateless calldata must verify"
        );
    }

    function testStatefulOnlyRotationFixtureRotatesThroughLibrary() public {
        vm.skip(is256s());
        SHRINCSAccountVectorExport.StatefulOnlyRotationVector memory
            vector_ = statefulRotationVector();
        harness.setRotationContext(
            vector_.currentSHRINCSPublicKey, vector_.context
        );
        (bool ok, bytes memory ret) = address(harness)
            .call(committed(STATEFUL_ROTATION, "stateful_rotation_calldata"));
        assertTrue(ok, "committed rotateToFreshKey calldata must not revert");
        assertEq(
            abi.decode(ret, (bytes32)),
            bytes32(vector_.nextKey.publicKeyCommitment),
            "committed rotateToFreshKey calldata must yield the next key"
        );
    }

    function testFullRotationFixtureRotatesThroughLibrary() public {
        vm.skip(is256s());
        SHRINCSAccountVectorExport.FullRotationVector memory vector_ =
            fullRotationVector();
        harness.setRotationContext(
            vector_.currentSHRINCSPublicKey, vector_.context
        );
        (bool ok, bytes memory ret) = address(harness)
            .call(committed(FULL_ROTATION, "full_rotation_calldata"));
        assertTrue(ok, "committed rotateFullKey calldata must not revert");
        assertEq(
            abi.decode(ret, (bytes32)),
            bytes32(vector_.nextKey.publicKeyCommitment),
            "committed rotateFullKey calldata must yield the next key"
        );
    }

    // ---------------------------------------------------------------
    // 4. Envelope proof boundary: a cut-off proof tail reads back as zeros
    // ---------------------------------------------------------------

    // SHRINCS.statelessActionEnvelope takes the proof's offset and length
    // from the envelope without checking them against the envelope or
    // calldata, and SPHINCSPlusC.verify checks only that the CLAIMED length
    // is PQ_LEN. EVM calldata reads past the end return zeros, so cutting
    // bytes off the end of the proof while leaving its length word alone
    // changes nothing the verifier reads, provided the bytes cut were zero.
    // The proof ends with the last hypertree auth-path node, a 32-byte word.
    // Masked-hash (128s) profiles zero that word's low 16 bytes, so up to
    // 16 trailing bytes can be dropped and the proof still verifies: the
    // same encoding malleability the stateful envelope has (see
    // testTailTruncationAcceptedUnderMaskedProfile in SHRINCSVerifier.t.sol),
    // never a forgery, since the verifier reads a valid proof's exact
    // values. Under 256s the node is a full 32-byte hash and any cut
    // corrupts it.

    // The committed stateless envelope with the last `count` bytes of its
    // proof removed, together with the ABI zero-padding after the proof.
    // The proof's length word still claims PQ_LEN.
    function envelopeWithProofTailCut(uint256 count)
        internal
        view
        returns (bytes memory envelope)
    {
        envelope = committed(STATELESS, "stateless_1271_envelope");
        uint256 padding = (32 - (StatelessLayout.PQ_LEN % 32)) % 32;
        uint256 cut = padding + count;
        // Memory-safe: only shrinks the length word of a fresh copy.
        assembly ("memory-safe") {
            mstore(envelope, sub(mload(envelope), cut))
        }
    }

    // Number of zero bytes the committed proof ends with.
    function proofTrailingZeroBytes() internal view returns (uint256 count) {
        bytes memory envelope = envelopeWithProofTailCut(0);
        while (
            count < StatelessLayout.PQ_LEN
                && envelope[envelope.length - 1 - count] == 0
        ) ++count;
    }

    // Outcome of the ERC-1271 stateless path for `envelope`: true when it
    // verifies, false when it returns invalid or reverts. Checked through
    // the library stand-in in every profile and, where a real account can
    // rebuild the fixture's context, through isValidSignature as well.
    function statelessEnvelopeVerifies(bytes memory envelope)
        internal
        returns (bool ok)
    {
        SHRINCSAccountVectorExport.StatelessActionVector memory
            vector_ = statelessVector();
        harness.setActionContext(
            vector_.currentSHRINCSPublicKey, vector_.context
        );
        try harness.isValidStatelessEnvelope(envelope) returns (bool ok_) {
            ok = ok_;
        } catch {
            ok = false;
        }

        if (!is256s()) return ok;
        SHRINCSAccountVerifierExample account = deployFixtureAccount(
            vector_.currentSHRINCSPublicKey, vector_.context.domainSeparator
        );
        bool accountOk;
        try account.isValidSignature(
            abi.decode(vector_.message, (bytes32)), envelope
        ) returns (
            bytes4 result
        ) {
            accountOk = result == ERC1271_MAGIC_VALUE;
        } catch {
            accountOk = false;
        }
        assertEq(accountOk, ok, "account and library outcomes must agree");
    }

    function testStatelessEnvelopeCompleteProofVerifies() public {
        assertTrue(
            statelessEnvelopeVerifies(
                committed(STATELESS, "stateless_1271_envelope")
            ),
            "the committed envelope must verify"
        );
        assertTrue(
            statelessEnvelopeVerifies(envelopeWithProofTailCut(0)),
            "dropping only the ABI padding after the proof must verify"
        );
    }

    function testStatelessEnvelopeZeroTailCutOutcomeMatchesProfile() public {
        // HASH_LEN != 32 is the discriminator: masked profiles zero the low
        // 16 bytes of the final node, so cutting them changes nothing.
        bool masked = SHRINCSParams.HASH_LEN != 32;
        if (masked) {
            assertGe(
                proofTrailingZeroBytes(),
                16,
                "a masked profile's proof must end in 16 zero bytes"
            );
        }
        assertEq(
            statelessEnvelopeVerifies(envelopeWithProofTailCut(1)),
            masked,
            "1-byte proof tail cut outcome must match the profile"
        );
        assertEq(
            statelessEnvelopeVerifies(envelopeWithProofTailCut(16)),
            masked,
            "16-byte proof tail cut outcome must match the profile"
        );
    }

    function testStatelessEnvelopeNonzeroTailCutRejected() public {
        // One byte more than the proof's zero suffix: the shortest cut that
        // removes a nonzero byte, which then reads back as zero.
        uint256 zeros = proofTrailingZeroBytes();
        assertFalse(
            statelessEnvelopeVerifies(envelopeWithProofTailCut(zeros + 1)),
            "cutting a nonzero proof byte must not verify"
        );
        assertFalse(
            statelessEnvelopeVerifies(envelopeWithProofTailCut(zeros + 32)),
            "cutting past the final node must not verify"
        );
    }

    // ---------------------------------------------------------------
    // Regeneration (opt-in): rewrite the derived fields in place
    // ---------------------------------------------------------------

    // Rewrites this profile's fixture with calldata/envelope fields
    // re-derived from the committed proofs. Bundles, keys within a bundle,
    // and every non-derived byte keep their committed order and value, so
    // the diff is exactly the stale fields. Run through
    // dev/reencode-account-vectors.sh.
    function testReencodeFixture() public {
        vm.skip(!vm.envOr("SHRINCS_REENCODE_ACCOUNT_VECTORS", false));

        SHRINCSAccountVectorExport.StatefulActionVector memory stateful =
            rederive(statefulVector());
        SHRINCSAccountVectorExport.StatelessActionVector memory stateless =
            rederive(statelessVector());
        SHRINCSAccountVectorExport.StatefulOnlyRotationVector memory
            statefulRotation = rederive(statefulRotationVector());
        SHRINCSAccountVectorExport.FullRotationVector memory fullRotation =
            rederive(fullRotationVector());

        string memory out = "{\n";
        string[] memory bundles = vm.parseJsonKeys(vectors, "$");
        for (uint256 i = 0; i < bundles.length; ++i) {
            string memory bundle = string.concat(".", bundles[i]);
            string[] memory keys = vm.parseJsonKeys(vectors, bundle);
            out = string.concat(out, '  "', bundles[i], '": {\n');
            for (uint256 j = 0; j < keys.length; ++j) {
                bytes memory value = committed(bundle, keys[j]);
                bytes32 key = keccak256(bytes(keys[j]));
                if (key == keccak256("stateful_vector_abi")) {
                    value = abi.encode(stateful);
                } else if (key == keccak256("stateful_verify_calldata")) {
                    value = stateful.verifyCalldata;
                } else if (key == keccak256("stateful_1271_envelope")) {
                    value = stateful.erc1271Envelope;
                } else if (key == keccak256("stateless_vector_abi")) {
                    value = abi.encode(stateless);
                } else if (key == keccak256("stateless_verify_calldata")) {
                    value = stateless.verifyCalldata;
                } else if (key == keccak256("stateless_1271_envelope")) {
                    value = stateless.erc1271Envelope;
                } else if (key == keccak256("stateful_rotation_vector_abi"))
                {
                    value = abi.encode(statefulRotation);
                } else if (key == keccak256("stateful_rotation_calldata")) {
                    value = statefulRotation.rotateCalldata;
                } else if (key == keccak256("full_rotation_vector_abi")) {
                    value = abi.encode(fullRotation);
                } else if (key == keccak256("full_rotation_calldata")) {
                    value = fullRotation.rotateCalldata;
                } else {
                    revert(string.concat("unknown fixture key: ", keys[j]));
                }
                out = string.concat(
                    out,
                    '    "',
                    keys[j],
                    '": "',
                    vm.toString(value),
                    j + 1 < keys.length ? '",\n' : '"\n'
                );
            }
            out = string.concat(
                out, i + 1 < bundles.length ? "  },\n" : "  }\n"
            );
        }
        vm.writeFile(fixturePath(), string.concat(out, "}\n"));
    }
}
