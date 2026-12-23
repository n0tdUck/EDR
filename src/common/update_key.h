/* Bastion Endpoint Security - public keys that software updates are checked with.
 *
 * Each entry is an ECDSA P-256 public key: X and Y as 128 hexadecimal digits.
 * An update signed with any of them is accepted; an empty entry is unused. The
 * second entry allows changing the key: ship the new key here in one release,
 * then start signing with it. scripts/New-UpdateKey.ps1 fills in the first one. */
#pragma once

#define BST_UPDATE_KEY_PRIMARY ""
#define BST_UPDATE_KEY_NEXT ""

/* GitHub Releases page that serves the updates. */
#define BST_UPDATE_BASE_URL "https://github.com/n0tdUck/EDR/releases"
