// Bastion Endpoint Security - one-click software update from GitHub Releases.
//
// Runs in the agent because it is SYSTEM and its data folder is protected:
// check the signed manifest, download the MSI, verify it, hand it to Windows
// Installer. The installer replaces this very process, so the new agent (or the
// old one, after a rollback) picks up the result from a small file on disk.
#pragma once

#include "../common/update_manifest.h"
#include "../common/winutil.h"

#include <nlohmann/json.hpp>

#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace bastion::agent {

class Updater {
public:
    using json = nlohmann::json;
    struct Hooks {
        std::function<void()> beginInstall;         // suspend self-protection
        std::function<void()> endInstall;           // the installer failed and this agent keeps running
        std::function<void(const json&)> publish;   // status changed
    };

    ~Updater() { Stop(); }
    void Start(Hooks hooks);    // also resumes tracking of an update that restarted the agent
    void Stop();

    // True while the installer that started this agent is still working. The agent
    // then starts in maintenance mode, or it would block the installer's last
    // steps; endInstall is called when the installer exits.
    static bool InstallerRunning();

    // Begins check + download + install; false if one is already running.
    bool Begin(std::string* error);
    json Status() const {
        std::lock_guard<std::mutex> lock(mu_);
        return StatusLocked();
    }

private:
    json StatusLocked() const;
    void Run();
    void Resume();
    void Set(const std::string& state, const std::string& message = "", int percent = -1);
    void Finish(const std::string& state, const std::string& message);
    bool Stopping(DWORD waitMs = 0) const { return WaitForSingleObject(stop_.Get(), waitMs) == WAIT_OBJECT_0; }
    bool PrepareFolder(std::string* error);
    static void DeletePackages();
    // Streams an HTTPS download to `sink`; fails on anything but a complete answer of at most maxBytes.
    bool Get(const std::wstring& url, uint64_t maxBytes, const std::function<bool(const char*, DWORD)>& sink,
             std::string* error);
    bool Download(const update::Manifest& m, const std::wstring& path, std::string* error);
    void Install(const update::Manifest& m, const std::wstring& path, HANDLE package);

    Hooks hooks_;
    win::Handle stop_;
    std::thread thread_;
    mutable std::mutex mu_;     // guards everything below
    bool busy_ = false;
    std::string state_ = "idle";    // idle checking downloading installing current done failed
    std::string message_;
    std::string version_;           // version being installed
    int percent_ = 0;
};

}  // namespace bastion::agent
