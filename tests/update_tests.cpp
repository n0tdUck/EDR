// Tests of the signed update manifest (src/common/update_manifest.cpp).
//   update_tests                                   built-in tests with a fresh key
//   update_tests verify <public-key-hex> <update.json> <msi>   used by update_signing.ps1
#include "../src/common/winutil.h"

#include <bcrypt.h>

#include <nlohmann/json.hpp>

#include <cstdio>
#include <functional>

#include "../src/common/text.h"
#include "../src/common/update_manifest.h"

using namespace bastion;
using json = nlohmann::json;

namespace {

int g_failures = 0;

void Check(const char* name, bool ok) {
    printf("%s  %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++g_failures;
}

std::string B64(const std::string& s) { return text::Base64Encode(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }

struct Key {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    std::string publicHex;
    Key() {
        BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0);
        BCryptGenerateKeyPair(alg, &key, 256, 0);
        BCryptFinalizeKeyPair(key, 0);
        std::vector<uint8_t> blob(256);
        ULONG size = 0;
        BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), static_cast<ULONG>(blob.size()), &size, 0);
        publicHex = text::Hex(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), size - sizeof(BCRYPT_ECCKEY_BLOB));
    }
    ~Key() {
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    std::string Sign(const std::string& data) const {
        BCRYPT_ALG_HANDLE sha = nullptr;
        BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        uint8_t digest[32];
        BCRYPT_HASH_HANDLE hash = nullptr;
        BCryptCreateHash(sha, &hash, nullptr, 0, nullptr, 0, 0);
        BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()), 0);
        BCryptFinishHash(hash, digest, sizeof(digest), 0);
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(sha, 0);
        std::string signature(64, '\0');
        ULONG size = 0;
        BCryptSignHash(key, nullptr, digest, sizeof(digest), reinterpret_cast<PUCHAR>(signature.data()), 64, &size, 0);
        return signature;
    }
};

std::string Envelope(const Key& key, const std::string& manifest) {
    return json{{"manifest", B64(manifest)}, {"signature", B64(key.Sign(manifest))}}.dump();
}

json Valid() {
    return {{"product", "BastionEndpointSecurity"},
            {"version", "1.1.0.42"},
            {"file", "BastionEndpointSecurity-1.1.0.42-x64.msi"},
            {"size", 1000u},
            {"sha256", std::string(64, 'a')},
            {"driverSigning", "test"}};
}

bool HashOf(const std::wstring& path, uint64_t size, std::string& sha256) {
    win::Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr));
    return file && update::HashFile(file.Get(), size, sha256);
}

int Verify(const std::string& key, const std::wstring& manifestPath, const std::wstring& msi) {
    std::string envelope, error, sha256;
    update::Manifest m;
    if (!win::ReadFileBytes(manifestPath, envelope) || !update::ParseSignedManifest(envelope, {key}, m, &error)) {
        printf("rejected: %s\n", error.c_str());
        return 1;
    }
    if (!HashOf(msi, m.size, sha256) || sha256 != m.sha256) {
        printf("rejected: checksum\n");
        return 1;
    }
    printf("accepted: %s\n", m.version.c_str());
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 5 && std::wstring(argv[1]) == L"verify") return Verify(text::Narrow(argv[2]), argv[3], argv[4]);

    Key key, other;
    const std::vector<std::string> keys = {key.publicHex};
    update::Manifest m;
    std::string error;
    auto accepts = [&](const std::string& envelope, const std::vector<std::string>& with) {
        error.clear();
        return update::ParseSignedManifest(envelope, with, m, &error);
    };

    Check("valid manifest accepted", accepts(Envelope(key, Valid().dump()), keys));
    Check("fields are read", m.version == "1.1.0.42" && m.size == 1000 && m.testSignedDriver &&
                                 m.file == "BastionEndpointSecurity-1.1.0.42-x64.msi");
    Check("second key accepted", accepts(Envelope(key, Valid().dump()), {other.publicHex, key.publicHex}));
    Check("other key rejected", !accepts(Envelope(other, Valid().dump()), keys));
    Check("no keys: rejected", !accepts(Envelope(key, Valid().dump()), {}));
    Check("malformed key rejected", !accepts(Envelope(key, Valid().dump()), {"", std::string(128, 'z'), "abcd"}));

    json changed = json::parse(Envelope(key, Valid().dump()));
    json newer = Valid();
    newer["version"] = "9.0.0.1";
    changed["manifest"] = B64(newer.dump());
    Check("changed manifest rejected", !accepts(changed.dump(), keys));
    changed = json::parse(Envelope(key, Valid().dump()));
    changed["signature"] = B64(std::string(64, '\0'));
    Check("zero signature rejected", !accepts(changed.dump(), keys));
    changed.erase("signature");
    Check("missing signature rejected", !accepts(changed.dump(), keys));
    for (const char* bad : {"", "[]", "{}", "not json", "{\"manifest\":1,\"signature\":2}", "{\"manifest\":\"%%%%\",\"signature\":\"AAAA\"}"})
        Check("damaged file rejected", !accepts(bad, keys));
    Check("oversized file rejected", !accepts(std::string(update::kMaxManifestBytes + 1, ' '), keys));

    // Correctly signed, but with values that must never be used.
    const std::pair<const char*, json> kBadFields[] = {
        {"product", "OtherProduct"}, {"product", 1},
        {"version", "1.1.0"}, {"version", "1.1.0.42 "}, {"version", "1.1.0.70000"}, {"version", "01.1.0.42"},
        {"file", "..\\evil.msi"}, {"file", "BastionEndpointSecurity-1.1.0.43-x64.msi"}, {"file", "a\" /x b.msi"},
        {"size", 0u}, {"size", -5}, {"size", "1000"}, {"size", update::kMaxPackageBytes + 1},
        {"sha256", std::string(64, 'A')}, {"sha256", "abc"},
        {"driverSigning", "none"}, {"driverSigning", nullptr},
    };
    for (const auto& [field, value] : kBadFields) {
        json j = Valid();
        j[field] = value;
        bool rejected = !accepts(Envelope(key, j.dump()), keys) && error.find("not signed") == std::string::npos;
        Check((std::string("signed but invalid ") + field + " rejected: " + value.dump()).c_str(), rejected);
    }

    update::Version a{}, b{};
    Check("version order", update::ParseVersion("1.1.0.9", a) && update::ParseVersion("1.1.0.10", b) && a < b &&
                               update::ParseVersion("1.2.0.1", a) && b < a);
    for (const char* bad : {"", "1", "1.2.3", "1.2.3.", "1.2.3.4.5", "1..3.4", "a.b.c.d", "-1.2.3.4", "1.2.3.123456"})
        Check((std::string("version rejected: '") + bad + "'").c_str(), !update::ParseVersion(bad, a));

    wchar_t dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"bst", 0, path);
    win::WriteFileAtomic(path, "abc");
    std::string sha256;
    Check("file hash", HashOf(path, 3, sha256) &&
                           sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    Check("wrong size rejected", !HashOf(path, 4, sha256));
    DeleteFileW(path);

    printf("%d failure(s)\n", g_failures);
    return g_failures ? 1 : 0;
}
