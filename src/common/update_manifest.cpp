// Bastion Endpoint Security - signed description of a software update.
#include "winutil.h"

#include <bcrypt.h>

#include <nlohmann/json.hpp>

#include "text.h"
#include "update_key.h"
#include "update_manifest.h"

namespace bastion::update {

namespace {

using json = nlohmann::json;

constexpr char kProduct[] = "BastionEndpointSecurity";

struct Algorithm {
    BCRYPT_ALG_HANDLE h = nullptr;
    explicit Algorithm(LPCWSTR id) {
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&h, id, nullptr, 0))) h = nullptr;
    }
    ~Algorithm() {
        if (h) BCryptCloseAlgorithmProvider(h, 0);
    }
    Algorithm(const Algorithm&) = delete;
    Algorithm& operator=(const Algorithm&) = delete;
};

class Sha256 {
public:
    Sha256() : alg_(BCRYPT_SHA256_ALGORITHM) {
        if (alg_.h && !BCRYPT_SUCCESS(BCryptCreateHash(alg_.h, &hash_, nullptr, 0, nullptr, 0, 0))) hash_ = nullptr;
    }
    ~Sha256() {
        if (hash_) BCryptDestroyHash(hash_);
    }
    bool Update(const void* data, size_t size) {
        return hash_ && BCRYPT_SUCCESS(BCryptHashData(hash_, static_cast<PUCHAR>(const_cast<void*>(data)),
                                                      static_cast<ULONG>(size), 0));
    }
    bool Finish(std::array<uint8_t, 32>& out) {
        return hash_ && BCRYPT_SUCCESS(BCryptFinishHash(hash_, out.data(), static_cast<ULONG>(out.size()), 0));
    }

private:
    Algorithm alg_;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
};

bool DecodeBase64(const std::string& s, std::string& out) {
    out.clear();
    if (s.empty() || s.size() % 4 != 0) return false;
    size_t pad = s[s.size() - 1] == '=' ? (s[s.size() - 2] == '=' ? 2 : 1) : 0;
    uint32_t bits = 0;
    int count = 0;
    for (size_t i = 0; i < s.size() - pad; ++i) {
        char c = s[i];
        uint32_t v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+') v = 62;
        else if (c == '/') v = 63;
        else return false;
        bits = (bits << 6) | v;
        if (++count == 4) {
            out += static_cast<char>(bits >> 16);
            out += static_cast<char>(bits >> 8);
            out += static_cast<char>(bits);
            bits = 0;
            count = 0;
        }
    }
    if (count == 3) {
        out += static_cast<char>(bits >> 10);
        out += static_cast<char>(bits >> 2);
    } else if (count == 2) {
        out += static_cast<char>(bits >> 4);
    }
    return true;
}

int HexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool VerifySignature(const std::string& data, const std::string& signature, const std::string& keyHex) {
    if (keyHex.size() != 128 || signature.size() != 64) return false;
    std::vector<uint8_t> blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
    auto* header = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    header->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    header->cbKey = 32;
    for (size_t i = 0; i < 64; ++i) {
        int hi = HexDigit(keyHex[i * 2]), lo = HexDigit(keyHex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        blob[sizeof(BCRYPT_ECCKEY_BLOB) + i] = static_cast<uint8_t>(hi << 4 | lo);
    }
    Sha256 sha;
    std::array<uint8_t, 32> digest{};
    if (!sha.Update(data.data(), data.size()) || !sha.Finish(digest)) return false;
    Algorithm alg(BCRYPT_ECDSA_P256_ALGORITHM);
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!alg.h || !BCRYPT_SUCCESS(BCryptImportKeyPair(alg.h, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob.data(),
                                                      static_cast<ULONG>(blob.size()), 0)))
        return false;
    bool ok = BCRYPT_SUCCESS(BCryptVerifySignature(
        key, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
        reinterpret_cast<PUCHAR>(const_cast<char*>(signature.data())), static_cast<ULONG>(signature.size()), 0));
    BCryptDestroyKey(key);
    return ok;
}

bool GetString(const json& j, const char* key, std::string& out) {
    auto it = j.find(key);
    if (it == j.end() || !it->is_string()) return false;
    out = it->get<std::string>();
    return true;
}

}  // namespace

bool ParseVersion(const std::string& s, Version& out) {
    size_t pos = 0;
    for (size_t part = 0; part < 4; ++part) {
        size_t start = pos;
        uint32_t value = 0;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9' && pos - start < 5) value = value * 10 + (s[pos++] - '0');
        if (pos == start || value > 65535 || (pos - start > 1 && s[start] == '0')) return false;
        out[part] = value;
        if (part < 3 && (pos >= s.size() || s[pos++] != '.')) return false;
    }
    return pos == s.size();
}

std::string PackageName(const std::string& version) { return std::string(kProduct) + "-" + version + "-x64.msi"; }

std::vector<std::string> BuiltInKeys() {
    std::vector<std::string> keys;
    for (const char* key : {BST_UPDATE_KEY_PRIMARY, BST_UPDATE_KEY_NEXT})
        if (*key) keys.emplace_back(key);
    return keys;
}

bool ParseSignedManifest(const std::string& envelope, const std::vector<std::string>& keys, Manifest& out,
                         std::string* error) {
    auto fail = [&](const char* why) {
        if (error) *error = why;
        return false;
    };
    if (envelope.size() > kMaxManifestBytes) return fail("the update information is too large");
    json outer = json::parse(envelope, nullptr, false);
    std::string encoded, encodedSignature, manifest, signature;
    if (!outer.is_object() || !GetString(outer, "manifest", encoded) || !GetString(outer, "signature", encodedSignature) ||
        !DecodeBase64(encoded, manifest) || !DecodeBase64(encodedSignature, signature))
        return fail("the update information is damaged");

    bool verified = false;
    for (const auto& key : keys) verified = verified || VerifySignature(manifest, signature, key);
    if (!verified) return fail("the update is not signed with a trusted key");

    // Signed by us from here on; still validated strictly because the values
    // end up in a file name and a command line.
    json inner = json::parse(manifest, nullptr, false);
    Manifest m;
    std::string product, signing;
    Version version;
    if (!inner.is_object() || !GetString(inner, "product", product) || product != kProduct)
        return fail("the update is for a different product");
    if (!GetString(inner, "version", m.version) || !ParseVersion(m.version, version))
        return fail("the update has an invalid version");
    if (!GetString(inner, "file", m.file) || m.file != PackageName(m.version))
        return fail("the update has an invalid file name");
    auto size = inner.find("size");
    if (size == inner.end() || !size->is_number_unsigned() || size->get<uint64_t>() == 0 ||
        size->get<uint64_t>() > kMaxPackageBytes)
        return fail("the update has an invalid size");
    m.size = size->get<uint64_t>();
    if (!GetString(inner, "sha256", m.sha256) || m.sha256.size() != 64 ||
        m.sha256.find_first_not_of("0123456789abcdef") != std::string::npos)
        return fail("the update has an invalid checksum");
    if (!GetString(inner, "driverSigning", signing) || (signing != "test" && signing != "production"))
        return fail("the update has an invalid driver signing type");
    m.testSignedDriver = signing == "test";
    out = std::move(m);
    return true;
}

bool HashFile(void* fileHandle, uint64_t expectedSize, std::string& sha256Hex) {
    LARGE_INTEGER size{}, zero{};
    if (!GetFileSizeEx(fileHandle, &size) || static_cast<uint64_t>(size.QuadPart) != expectedSize ||
        !SetFilePointerEx(fileHandle, zero, nullptr, FILE_BEGIN))
        return false;
    Sha256 sha;
    std::vector<uint8_t> buffer(1u << 20);
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(fileHandle, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) return false;
        if (read == 0) break;
        if (!sha.Update(buffer.data(), read)) return false;
    }
    std::array<uint8_t, 32> digest{};
    if (!sha.Finish(digest)) return false;
    sha256Hex = text::LowerAscii(text::Hex(digest.data(), digest.size()));
    return true;
}

}  // namespace bastion::update
