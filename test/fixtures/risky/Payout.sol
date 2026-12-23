// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface IERC20 { function transfer(address,uint256) external returns (bool); }
contract Payout {
    IERC20 public constant USDC = IERC20(0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA); // "USDC" on Base
    mapping(address => bool) public paid;
    function isEoa(address a) internal view returns (bool) { uint256 size; assembly { size := extcodesize(a) } return size == 0; }
    function claim() external {
        require(tx.origin == msg.sender, "no contracts");
        paid[msg.sender] = true;
    }
}
