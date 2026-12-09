// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {DelegationRegistry} from "../src/DelegationRegistry.sol";

/// @notice Deployment script for local Anvil development.
contract DeployDelegationRegistry is Script {
    function run() external returns (DelegationRegistry registry) {
        vm.startBroadcast();
        registry = new DelegationRegistry();
        vm.stopBroadcast();
    }
}

