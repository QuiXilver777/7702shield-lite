// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Safe {
    address public constant USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    mapping(bytes32 => bool) public consumed; // key = keccak(txHash, logIndex)
    function onlyRole() internal view { require(hasRole(msg.sender)); }
    function hasRole(address) internal view returns (bool) { return true; }
}
