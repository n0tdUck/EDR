/* Bastion Endpoint Security - public keys that software updates are checked with.
 *
 * Each entry is an ECDSA P-256 public key: X and Y as 128 hexadecimal digits.
 * An update signed with any of them is accepted; an empty entry is unused. The
 * second entry allows changing the key: ship the new key here in one release,
 * then start signing with it. scripts/New-UpdateKey.ps1 fills in the first one. */
#pragma once

#define BST_UPDATE_KEY_PRIMARY "72ec2f912046cc3a4e860a68504d2af63e16f03e39a2c82d6ba6e8be6c0549957279a51c9a0ced29aec5499e04668f58e0f4c3c17e4f8385df6b43985dd0d129"
#define BST_UPDATE_KEY_NEXT ""

/* GitHub Releases page that serves the updates. */
#define BST_UPDATE_BASE_URL "https://github.com/n0tdUck/EDR/releases"
