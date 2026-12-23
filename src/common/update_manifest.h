// Bastion Endpoint Security - signed description of a software update.
//
// update.json holds the manifest (base64) and an ECDSA P-256 / SHA-256
// signature over exactly those bytes, so both always belong together.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace bastion::update {

using Version = std::array<uint32_t, 4>;

// Strict "a.b.c.d": digits only, no leading zeros, each part at most 65535.
bool ParseVersion(const std::string& s, Version& out);

struct Manifest {
    std::string version;    // "1.1.0.42"
    std::string file;       // always PackageName(version)
    std::string sha256;     // lower-case hex
    uint64_t size = 0;
    bool testSignedDriver = false;
};

inline constexpr uint64_t kMaxPackageBytes = 512ull << 20;
inline constexpr size_t kMaxManifestBytes = 64u << 10;

std::string PackageName(const std::string& version);

// Public keys built into this product (update_key.h), without unused entries.
std::vector<std::string> BuiltInKeys();

// Verifies the signature with any of the keys, then validates every field.
bool ParseSignedManifest(const std::string& envelope, const std::vector<std::string>& keys, Manifest& out,
                         std::string* error);

// Hash of a file through an open handle, so the content checked is the content
// used. Fails if the size differs from expectedSize.
bool HashFile(void* fileHandle, uint64_t expectedSize, std::string& sha256Hex);

}  // namespace bastion::update
