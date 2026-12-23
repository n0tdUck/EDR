// Bastion Endpoint Security - download helper of the software update.
#include "../common/winutil.h"

#include <winhttp.h>

#include <cstdio>

#include "../common/text.h"
#include "fetch.h"

namespace bastion::ctl {

namespace {

struct HttpHandle {
    HINTERNET h = nullptr;
    explicit HttpHandle(HINTERNET handle) : h(handle) {}
    ~HttpHandle() {
        if (h) WinHttpCloseHandle(h);
    }
    HttpHandle(const HttpHandle&) = delete;
    HttpHandle& operator=(const HttpHandle&) = delete;
};

std::string HttpError(DWORD error) {
    switch (error) {
        case ERROR_WINHTTP_NAME_NOT_RESOLVED:
        case ERROR_WINHTTP_CANNOT_CONNECT:
        case ERROR_WINHTTP_CONNECTION_ERROR:
            return "cannot reach the update server; check the internet connection";
        case ERROR_WINHTTP_TIMEOUT: return "the update server did not answer in time";
        case ERROR_WINHTTP_SECURE_FAILURE: return "no secure connection to the update server (certificate problem)";
        default: return "download failed (error " + std::to_string(error) + ")";
    }
}

}  // namespace

int Fetch(const std::string& address) {
    auto fail = [](const std::string& why) {
        fprintf(stderr, "%s\n", why.c_str());
        return 1;
    };
    const std::wstring url = text::Widen(address);
    URL_COMPONENTS parts{sizeof(parts)};
    wchar_t host[256], path[2048];
    parts.lpszHostName = host;
    parts.dwHostNameLength = ARRAYSIZE(host);
    parts.lpszUrlPath = path;
    parts.dwUrlPathLength = ARRAYSIZE(path);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts) || parts.nScheme != INTERNET_SCHEME_HTTPS)
        return fail("invalid update address");

    HttpHandle session(WinHttpOpen(L"BastionUpdate/1", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                   WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.h) return fail(HttpError(GetLastError()));
    WinHttpSetTimeouts(session.h, 10000, 10000, 15000, 15000);
    HttpHandle connection(WinHttpConnect(session.h, host, parts.nPort, 0));
    if (!connection.h) return fail(HttpError(GetLastError()));
    HttpHandle request(WinHttpOpenRequest(connection.h, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH));
    if (!request.h) return fail(HttpError(GetLastError()));
    // GitHub redirects to its download servers; never follow a redirect to plain HTTP.
    DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    if (!WinHttpSetOption(request.h, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy)) ||
        !WinHttpSendRequest(request.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.h, nullptr))
        return fail(HttpError(GetLastError()));
    DWORD status = 0, length = sizeof(status);
    if (!WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                             &status, &length, WINHTTP_NO_HEADER_INDEX))
        return fail(HttpError(GetLastError()));
    if (status == HTTP_STATUS_NOT_FOUND) return fail("no update has been published yet");
    if (status != HTTP_STATUS_OK) return fail("the update server answered with error " + std::to_string(status));

    std::vector<char> buffer(256u << 10);
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    for (;;) {
        DWORD read = 0, written = 0;
        if (!WinHttpReadData(request.h, buffer.data(), static_cast<DWORD>(buffer.size()), &read)) {
            DWORD error = GetLastError();
            return fail(error == ERROR_WINHTTP_CONNECTION_ERROR ? "the download was interrupted; try again" : HttpError(error));
        }
        if (read == 0) return 0;
        for (DWORD done = 0; done < read; done += written)
            if (!WriteFile(out, buffer.data() + done, read - done, &written, nullptr)) return 1;    // the agent gave up
    }
}

}  // namespace bastion::ctl
