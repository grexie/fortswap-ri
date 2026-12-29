// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-165 Standard Interface Detection (0x80ada41b)
interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}
