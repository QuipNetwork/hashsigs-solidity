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

import {SHRINCS} from "../contracts/SHRINCS.sol";
import {StatelessLayout} from "../contracts/StatelessLayout.sol";
import {SHRINCSParams} from "shrincs-profile/SHRINCSParams.sol";
import {SHRINCSCompactFixtures} from "./helpers/SHRINCSCompactFixtures.sol";

/// @notice Checks the compact stateless golden vectors the SDK encoder is
/// tested against: test/test_vectors/stateless-compact-256s.json. Each
/// vector carries the installed commitment, the ERC-7913 hash, the derived
/// statelessRawMessageHash, the ABI envelope, the compact payload, and the
/// result the deployed SHRINCS verifier returns. By default the test reads
/// the committed file and requires every field to match the values and
/// verdicts computed in this run; it never writes the file. With
/// SHRINCS_EXPORT_COMPACT_VECTORS=true it rewrites the file from the
/// computed values instead. 256s keccak profile only.
contract SHRINCSCompactVectorExportTest is SHRINCSCompactFixtures {
    string internal constant OUTPUT_PATH =
        "test/test_vectors/stateless-compact-256s.json";
    string internal constant SOURCE_PATH =
        "test/test_vectors/shrincs_sphincs_256s_keccak.json";

    function setUp() public {
        deployVerifiers();
    }

    function testExportStatelessCompactVectors() public {
        if (SHRINCSParams.PROFILE_ID != PROFILE_256S_KECCAK) return;
        bool exportVectors =
            vm.envOr("SHRINCS_EXPORT_COMPACT_VECTORS", false);
        bytes32 installed = loadCase("valid").commitment;
        string[7] memory names = caseNames();
        if (!exportVectors) {
            checkCommittedVectors(names, installed);
            return;
        }

        string memory list = "vectors";
        string memory json;
        for (uint256 i = 0; i < names.length; ++i) {
            json = vm.serializeString(
                list, names[i], exportCase(loadCase(names[i]), installed)
            );
        }

        string memory root = "root";
        vm.serializeString(root, "profile", SHRINCSParams.PROFILE_NAME);
        vm.serializeUint(
            root, "compactEncodingVersion", StatelessLayout.ENCODING_VERSION
        );
        vm.serializeUint(root, "pkLength", StatelessLayout.PK_LEN);
        vm.serializeUint(root, "pqLength", StatelessLayout.PQ_LEN);
        vm.serializeUint(root, "payloadLength", StatelessLayout.PAYLOAD_LEN);
        vm.serializeString(root, "source", SOURCE_PATH);
        string memory out = vm.serializeString(root, "vectors", json);
        vm.writeJson(out, OUTPUT_PATH);
    }

    /// @dev Read-only drift check: every top-level field and every field
    /// of the seven committed vectors must equal the value computed in
    /// this run, including the live verifyStateless verdict.
    function checkCommittedVectors(string[7] memory names, bytes32 installed)
        internal
        view
    {
        string memory committed = vm.readFile(OUTPUT_PATH);
        assertEq(
            vm.parseJsonString(committed, ".profile"),
            SHRINCSParams.PROFILE_NAME,
            "profile"
        );
        assertEq(
            vm.parseJsonUint(committed, ".compactEncodingVersion"),
            StatelessLayout.ENCODING_VERSION,
            "compactEncodingVersion"
        );
        assertEq(
            vm.parseJsonUint(committed, ".pkLength"),
            StatelessLayout.PK_LEN,
            "pkLength"
        );
        assertEq(
            vm.parseJsonUint(committed, ".pqLength"),
            StatelessLayout.PQ_LEN,
            "pqLength"
        );
        assertEq(
            vm.parseJsonUint(committed, ".payloadLength"),
            StatelessLayout.PAYLOAD_LEN,
            "payloadLength"
        );
        assertEq(
            vm.parseJsonString(committed, ".source"), SOURCE_PATH, "source"
        );
        for (uint256 i = 0; i < names.length; ++i) {
            checkCase(committed, loadCase(names[i]), installed);
        }
    }

    function checkCase(
        string memory committed,
        CompactCase memory vectorCase,
        bytes32 installed
    ) internal view {
        bytes4 compactResult = computeVerdict(vectorCase, installed);
        string memory prefix = string.concat(".vectors.", vectorCase.name);
        string memory label = string.concat(vectorCase.name, ": ");
        assertEq(
            vm.parseJsonBytes32(
                committed, string.concat(prefix, ".commitment")
            ),
            installed,
            string.concat(label, "commitment")
        );
        assertEq(
            vm.parseJsonBytes32(
                committed, string.concat(prefix, ".declaredCommitment")
            ),
            vectorCase.commitment,
            string.concat(label, "declaredCommitment")
        );
        assertEq(
            vm.parseJsonBytes32(committed, string.concat(prefix, ".hash")),
            vectorCase.callerHash,
            string.concat(label, "hash")
        );
        assertEq(
            vm.parseJsonBytes32(
                committed, string.concat(prefix, ".statelessRawMessageHash")
            ),
            SHRINCS.statelessRawMessageHash(
                installed, vectorCase.callerHash
            ),
            string.concat(label, "statelessRawMessageHash")
        );
        assertEq(
            keccak256(
                vm.parseJsonBytes(
                    committed, string.concat(prefix, ".abiEnvelope")
                )
            ),
            keccak256(vectorCase.abiEnvelope),
            string.concat(label, "abiEnvelope")
        );
        assertEq(
            keccak256(
                vm.parseJsonBytes(
                    committed, string.concat(prefix, ".compactPayload")
                )
            ),
            keccak256(vectorCase.compactPayload),
            string.concat(label, "compactPayload")
        );
        assertEq(
            vm.parseJsonBool(committed, string.concat(prefix, ".valid")),
            compactResult == VERIFY_SELECTOR,
            string.concat(label, "valid")
        );
        assertEq(
            vm.parseJsonBytes32(
                committed, string.concat(prefix, ".expectedResult")
            ),
            bytes32(compactResult),
            string.concat(label, "expectedResult")
        );
    }

    function exportCase(CompactCase memory vectorCase, bytes32 installed)
        internal
        returns (string memory)
    {
        bytes4 compactResult = computeVerdict(vectorCase, installed);
        string memory obj = vectorCase.name;
        vm.serializeBytes32(obj, "commitment", installed);
        vm.serializeBytes32(obj, "declaredCommitment", vectorCase.commitment);
        vm.serializeBytes32(obj, "hash", vectorCase.callerHash);
        vm.serializeBytes32(
            obj,
            "statelessRawMessageHash",
            SHRINCS.statelessRawMessageHash(installed, vectorCase.callerHash)
        );
        vm.serializeBytes(obj, "abiEnvelope", vectorCase.abiEnvelope);
        vm.serializeBytes(obj, "compactPayload", vectorCase.compactPayload);
        vm.serializeBool(obj, "valid", compactResult == VERIFY_SELECTOR);
        return
            vm.serializeBytes32(
                obj, "expectedResult", bytes32(compactResult)
            );
    }

    /// @dev Applies the wrongMessage hash perturbation in place, runs the
    /// deployed verifier, and asserts the verdict the case must produce.
    function computeVerdict(CompactCase memory vectorCase, bytes32 installed)
        internal
        view
        returns (bytes4 compactResult)
    {
        bytes memory key = abi.encodePacked(installed);
        // The Rust wrongMessage case perturbs the signed message, not the
        // bundle; mirror that at this layer by perturbing the hash.
        if (keccak256(bytes(vectorCase.name)) == keccak256("wrongMessage")) {
            vectorCase.callerHash ^= bytes32(uint256(1) << 248);
        }
        compactResult = verifier.verifyStateless(
            key, vectorCase.callerHash, vectorCase.compactPayload
        );
        // With wrongMessage's hash perturbed above, only the Rust "valid"
        // case, under its own commitment, verifies.
        bool expected = keccak256(bytes(vectorCase.name))
                == keccak256("valid") && installed == vectorCase.commitment;
        assertEq(
            compactResult,
            expected ? VERIFY_SELECTOR : INVALID_SIGNATURE,
            vectorCase.name
        );
    }
}
