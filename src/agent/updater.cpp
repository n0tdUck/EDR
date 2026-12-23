// Bastion Endpoint Security - one-click software update from GitHub Releases.
#include "updater.h"

#include <aclapi.h>
#include <sddl.h>
#include <winternl.h>

#include <algorithm>

#include "../common/bastion_version.h"
#include "../common/text.h"
#include "../common/update_key.h"
#include "log.h"

namespace bastion::agent {

namespace {

using json = nlohmann::json;

constexpr int64_t kDownloadLimitMs = 30 * 60 * 1000;
constexpr int64_t kInstallLimitMs = 30 * 60 * 1000;

std::wstring Folder() { return win::JoinPath(win::Paths().dataDir, L"Updates"); }
std::wstring PendingFile() { return win::JoinPath(Folder(), L"pending.json"); }

// Whether Windows accepts test-signed drivers (bcdedit /set testsigning on).
bool TestSigningEnabled() {
    struct {
        ULONG Length;
        ULONG Options;
    } info{sizeof(info), 0};
    using Query = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    constexpr ULONG kCodeIntegrityInformation = 103, kTestSign = 0x02;
    return query && query(kCodeIntegrityInformation, &info, sizeof(info), nullptr) >= 0 && (info.Options & kTestSign);
}

int64_t ProcessStartTime(HANDLE process) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0;
    return static_cast<int64_t>(created.dwHighDateTime) << 32 | created.dwLowDateTime;
}

struct Pending {
    std::string target;
    DWORD pid = 0;
    int64_t started = 0;
};

Pending ReadPending() {
    Pending p;
    std::string text;
    win::ReadFileBytes(PendingFile(), text, 4096);
    json j = json::parse(text, nullptr, false);
    if (!j.is_object()) return p;
    if (j.contains("to") && j["to"].is_string()) p.target = j["to"].get<std::string>();
    if (j.contains("pid") && j["pid"].is_number_unsigned()) p.pid = j["pid"].get<DWORD>();
    if (j.contains("started") && j["started"].is_number_integer()) p.started = j["started"].get<int64_t>();
    return p;
}

// The installer process of a pending update, if it still runs (the start time
// tells it apart from a later process with the same id).
win::Handle OpenInstaller(const Pending& p) {
    win::Handle process(p.pid ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid) : nullptr);
    if (process && ProcessStartTime(process.Get()) != p.started) process.Reset();
    return process;
}

std::string InstallerError(DWORD code) {
    if (code == ERROR_INSTALL_ALREADY_RUNNING)
        return "another installation is in progress; try again when it has finished";
    return "the installer failed (error " + std::to_string(code) + "); details are in Logs\\update.log";
}

}  // namespace

bool Updater::InstallerRunning() {
    if (!win::FileExists(PendingFile())) return false;
    win::Handle process = OpenInstaller(ReadPending());
    return process && WaitForSingleObject(process.Get(), 0) == WAIT_TIMEOUT;
}

void Updater::Start(Hooks hooks) {
    hooks_ = std::move(hooks);
    stop_.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!win::FileExists(PendingFile())) return;
    std::lock_guard<std::mutex> lock(mu_);
    busy_ = true;
    state_ = "installing";
    thread_ = std::thread([this] { Resume(); });
}

void Updater::Stop() {
    {
        std::lock_guard<std::mutex> lock(mu_);     // Begin starts no thread after this
        if (stop_) SetEvent(stop_.Get());
    }
    if (thread_.joinable()) thread_.join();
}

bool Updater::Begin(std::string* error) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!stop_ || Stopping()) {
        if (error) *error = "the agent is stopping";
        return false;
    }
    if (busy_) {
        if (error) *error = "an update is already running";
        return false;
    }
    if (thread_.joinable()) thread_.join();     // finished: busy_ is cleared last
    busy_ = true;
    state_ = "checking";
    message_.clear();
    version_.clear();
    percent_ = 0;
    thread_ = std::thread([this] { Run(); });
    return true;
}

Updater::json Updater::StatusLocked() const {
    return json{{"state", state_},     {"busy", busy_},       {"message", message_},
                {"version", version_}, {"percent", percent_}, {"current", BST_VERSION_STRING}};
}

void Updater::Set(const std::string& state, const std::string& message, int percent) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        state_ = state;
        message_ = message;
        if (percent >= 0) percent_ = percent;
    }
    if (hooks_.publish) hooks_.publish(Status());
}

void Updater::Finish(const std::string& state, const std::string& message) {
    if (state == "failed") LOGW("update failed: %s", message.c_str());
    else LOGI("update: %s", message.c_str());
    json status;
    {
        std::lock_guard<std::mutex> lock(mu_);
        state_ = state;
        message_ = message;
        busy_ = false;
        status = StatusLocked();
    }
    // Begin may now hold the lock while it waits for this thread: do not take it again.
    if (hooks_.publish) hooks_.publish(status);
}

// Only SYSTEM and administrators may touch the folder. ProgramData lets every
// user create folders, so an existing one is taken over, not trusted.
bool Updater::PrepareFolder(std::string* error) {
    std::wstring dir = Folder();
    auto fail = [&](const char* what, DWORD code) {
        *error = std::string(what) + ": " + win::ErrorMessageA(code);
        return false;
    };
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1,
                                                              &sd, nullptr))
        return fail("cannot prepare the update folder", GetLastError());
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    DWORD code = CreateDirectoryW(dir.c_str(), &sa) ? ERROR_SUCCESS : GetLastError();
    if (code == ERROR_ALREADY_EXISTS) {
        DWORD attributes = GetFileAttributesW(dir.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            code = ERROR_DIRECTORY;
        } else {
            PSID owner = nullptr;
            PACL dacl = nullptr;
            BOOL present = FALSE, defaulted = FALSE;
            GetSecurityDescriptorOwner(sd, &owner, &defaulted);
            GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
            code = SetNamedSecurityInfoW(dir.data(), SE_FILE_OBJECT,
                                         OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
                                             PROTECTED_DACL_SECURITY_INFORMATION,
                                         owner, nullptr, dacl, nullptr);
        }
    }
    LocalFree(sd);
    if (code != ERROR_SUCCESS) return fail("cannot prepare the update folder", code);

    DeletePackages();
    return true;
}

void Updater::DeletePackages() {
    std::wstring dir = Folder();
    WIN32_FIND_DATAW found{};
    HANDLE find = FindFirstFileW(win::JoinPath(dir, L"BastionEndpointSecurity-*.msi").c_str(), &found);
    if (find != INVALID_HANDLE_VALUE) {
        do DeleteFileW(win::JoinPath(dir, found.cFileName).c_str());
        while (FindNextFileW(find, &found));
        FindClose(find);
    }
}

// The download runs in a helper process (bastionctl fetch). TLS cannot work in
// this one: Windows sets it up through lsass.exe, which has to write into the
// caller's memory, and the driver allows that to nobody. It also keeps data
// from the internet out of the protected process until it has been verified.
bool Updater::Get(const std::wstring& url, uint64_t maxBytes, const std::function<bool(const char*, DWORD)>& sink,
                  std::string* error) {
    auto fail = [&](const std::string& why) {
        *error = why;
        return false;
    };
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    HANDLE r = nullptr, w = nullptr, er = nullptr, ew = nullptr;
    if (!CreatePipe(&r, &w, &inherit, 1u << 20)) return fail("cannot start the download");
    win::Handle outRead(r), outWrite(w);
    if (!CreatePipe(&er, &ew, &inherit, 4096)) return fail("cannot start the download");
    win::Handle errRead(er), errWrite(ew);
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(er, HANDLE_FLAG_INHERIT, 0);

    // The helper inherits its two pipe ends and nothing else of the agent.
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<uint8_t> storage(size);
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdOutput = w;
    si.StartupInfo.hStdError = ew;
    si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    HANDLE inherited[] = {w, ew};
    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size) ||
        !UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited),
                                   nullptr, nullptr))
        return fail("cannot start the download");
    const std::wstring& dir = win::Paths().installDir;
    std::wstring exe = win::JoinPath(dir, L"bastionctl.exe");
    std::wstring command = L"\"" + exe + L"\" fetch " + url;
    PROCESS_INFORMATION pi{};
    BOOL created = CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, dir.c_str(), &si.StartupInfo, &pi);
    DWORD createError = GetLastError();
    DeleteProcThreadAttributeList(si.lpAttributeList);
    if (!created) return fail("cannot start the download: " + win::ErrorMessageA(createError));
    win::Handle process(pi.hProcess);
    CloseHandle(pi.hThread);
    outWrite.Reset();   // so that the pipes end with the helper
    errWrite.Reset();
    auto abort = [&](const std::string& why) {
        TerminateProcess(process.Get(), 1);
        return fail(why);
    };

    const int64_t deadline = win::NowUnixMs() + kDownloadLimitMs;
    std::vector<char> buffer(256u << 10);
    uint64_t total = 0;
    for (;;) {
        DWORD available = 0, read = 0;
        if (!PeekNamedPipe(r, nullptr, 0, nullptr, &available, nullptr)) break;     // the helper has ended
        if (Stopping(available ? 0 : 20)) return abort("the agent is stopping");
        if (win::NowUnixMs() > deadline) return abort("the download took too long");
        if (!available) continue;
        if (!ReadFile(r, buffer.data(), std::min(available, static_cast<DWORD>(buffer.size())), &read, nullptr)) break;
        total += read;
        if (total > maxBytes) return abort("the download is larger than expected");
        if (!sink(buffer.data(), read)) return abort("cannot save the update: " + win::ErrorMessageA(GetLastError()));
    }
    DWORD code = 1, read = 0;
    if (WaitForSingleObject(process.Get(), 5000) != WAIT_OBJECT_0) return abort("the download did not end properly");
    GetExitCodeProcess(process.Get(), &code);
    if (code == 0) return true;
    char reason[512];
    if (!ReadFile(er, reason, sizeof(reason), &read, nullptr)) read = 0;
    std::string why(text::Trim(std::string_view(reason, read)));
    return fail(why.empty() ? "the download failed" : why);
}

bool Updater::Download(const update::Manifest& m, const std::wstring& path, std::string* error) {
    win::Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) {
        *error = "cannot save the update: " + win::ErrorMessageA(GetLastError());
        return false;
    }
    std::wstring url = text::Widen(std::string(BST_UPDATE_BASE_URL) + "/download/v" + m.version + "/" + m.file);
    uint64_t done = 0;
    int shown = 0;
    if (!Get(url, m.size,
             [&](const char* data, DWORD size) {
                 DWORD written = 0;
                 if (!WriteFile(file.Get(), data, size, &written, nullptr) || written != size) return false;
                 done += size;
                 int percent = static_cast<int>(done * 100 / m.size);
                 if (percent != shown) Set("downloading", "", shown = percent);
                 return true;
             },
             error))
        return false;
    if (done == m.size) return true;
    *error = "the download was interrupted; try again";
    return false;
}

void Updater::Run() {
    auto keys = update::BuiltInKeys();
    if (keys.empty()) return Finish("failed", "this build has no update key, so it cannot check updates");

    std::string error, envelope;
    if (!Get(text::Widen(BST_UPDATE_BASE_URL "/latest/download/update.json"), update::kMaxManifestBytes,
             [&](const char* data, DWORD size) {
                 envelope.append(data, size);
                 return true;
             },
             &error))
        return Finish("failed", error);
    update::Manifest m;
    if (!update::ParseSignedManifest(envelope, keys, m, &error)) return Finish("failed", error);

    update::Version offered{}, current{};
    if (!update::ParseVersion(m.version, offered) || !update::ParseVersion(BST_VERSION_STRING, current))
        return Finish("failed", "cannot compare versions");
    if (offered <= current) return Finish("current", "Bastion is up to date (" BST_VERSION_STRING ")");
    if (m.testSignedDriver && !TestSigningEnabled())
        return Finish("failed", "version " + m.version + " has a test-signed driver, which needs Windows test mode");

    {
        std::lock_guard<std::mutex> lock(mu_);
        version_ = m.version;
    }
    LOGI("update: downloading version %s", m.version.c_str());
    Set("downloading", "", 0);
    if (!PrepareFolder(&error)) return Finish("failed", error);
    std::wstring path = win::JoinPath(Folder(), text::Widen(m.file));
    if (!Download(m, path, &error)) {
        DeleteFileW(path.c_str());
        return Finish("failed", error);
    }

    // Verified and installed through a handle that keeps others from changing the file.
    std::string sha256;
    win::Handle package(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                    FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!package || !update::HashFile(package.Get(), m.size, sha256) || sha256 != m.sha256) {
        package.Reset();
        DeleteFileW(path.c_str());
        return Finish("failed", "the downloaded file does not match its checksum; try again");
    }
    Install(m, path, package.Get());
}

void Updater::Install(const update::Manifest& m, const std::wstring& path, HANDLE /*held open*/) {
    Set("installing", "", 100);
    LOGI("update: installing version %s", m.version.c_str());
    wchar_t system[MAX_PATH];
    if (!GetSystemDirectoryW(system, MAX_PATH)) return Finish("failed", "cannot find Windows Installer");
    std::wstring msiexec = win::JoinPath(system, L"msiexec.exe");
    // Without Restart Manager: it would close every program that uses the AMSI
    // provider (PowerShell, Office, ...). Files in use are replaced by renaming.
    std::wstring command = L"\"" + msiexec + L"\" /i \"" + path + L"\" /qn /norestart /l*v \"" +
                           win::JoinPath(win::Paths().logDir, L"update.log") +
                           L"\" REBOOT=ReallySuppress MSIRESTARTMANAGERCONTROL=Disable";

    hooks_.beginInstall();
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    // Suspended until the pending file exists: the installer soon stops this agent.
    if (!CreateProcessW(msiexec.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                        nullptr, system, &si, &pi)) {
        DWORD code = GetLastError();
        hooks_.endInstall();
        return Finish("failed", "cannot start Windows Installer: " + win::ErrorMessageA(code));
    }
    win::Handle process(pi.hProcess), thread(pi.hThread);
    json pending = {{"to", m.version}, {"pid", pi.dwProcessId}, {"started", ProcessStartTime(process.Get())}};
    if (!win::WriteFileAtomic(PendingFile(), pending.dump())) {
        TerminateProcess(process.Get(), ERROR_INSTALL_FAILURE);
        hooks_.endInstall();
        return Finish("failed", "cannot record the update");
    }
    ResumeThread(thread.Get());

    HANDLE waits[] = {stop_.Get(), process.Get()};
    if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) == WAIT_OBJECT_0) return;  // being replaced
    // The installer ended without stopping this agent, so nothing was changed.
    DWORD code = ERROR_INSTALL_FAILURE;
    GetExitCodeProcess(process.Get(), &code);
    DeleteFileW(PendingFile().c_str());
    hooks_.endInstall();
    Finish("failed", InstallerError(code));
}

// Runs in the agent that the installer (or a rollback) started.
void Updater::Resume() {
    const Pending pending = ReadPending();
    const std::string& target = pending.target;
    {
        std::lock_guard<std::mutex> lock(mu_);
        version_ = target;
        percent_ = 100;
    }
    // The installer is still finishing: its exit code is the reliable result.
    bool haveCode = false;
    DWORD code = 0;
    if (win::Handle process = OpenInstaller(pending)) {
        HANDLE waits[] = {stop_.Get(), process.Get()};
        DWORD wait = WaitForMultipleObjects(2, waits, FALSE, static_cast<DWORD>(kInstallLimitMs));
        if (wait == WAIT_OBJECT_0) return;  // rolled back or shut down: the next agent reports
        haveCode = wait == WAIT_OBJECT_0 + 1 && GetExitCodeProcess(process.Get(), &code);
    }
    hooks_.endInstall();
    DeleteFileW(PendingFile().c_str());
    DeletePackages();
    bool installed = target == BST_VERSION_STRING;
    if (haveCode && code == ERROR_SUCCESS_REBOOT_REQUIRED && installed)
        return Finish("done", "Updated to " + target + ". Restart Windows to finish.");
    if (installed && (!haveCode || code == ERROR_SUCCESS)) return Finish("done", "Updated to " + target);
    Finish("failed", haveCode && code != ERROR_SUCCESS ? InstallerError(code)
                                                       : "the update did not complete; version " BST_VERSION_STRING " is still installed");
}

}  // namespace bastion::agent
