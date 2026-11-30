// mie-wvt-rights-probe: TEST PROGRAM, Windows only, never installed or packaged.
//
// Measures the lowest rights at which WinVerifyTrust still accepts a file (reviewer's term 1 for
// the Windows second-check helper: "a separate, short-lived helper process at the lowest rights at
// which WinVerifyTrust works"; SIGNATURE_INTEGRATION.md section 25.1). It decides nothing in the
// product; engine/tests/wvt_rights.py runs it and prints what it measured.
//
//   mie-wvt-rights-probe measure FILE
//       opens FILE (a private copy of a program with an embedded signature) through mie::io,
//       asks WinVerifyTrust about it on that handle in this process (the baseline), then starts
//       itself as a child in each of four ways, hands the handle over read-only and prints the
//       child's answer. One line of ASCII JSON per record.
//   mie-wvt-rights-probe control FILE
//       a negative control in the ruled mode only (AppContainer, inherited read handle, empty
//       path; reviewer B-4471): the in-process empty-path answer, then the AppContainer child's.
//   mie-wvt-rights-probe revocation FILE
//       R-REV (a), reviewer B-4477: whole-chain revocation from CACHED data only, empty path, in
//       this process and in the AppContainer child. No network anywhere.
//   mie-wvt-rights-probe disallow add|remove FILE [user|machine]
//       R-REV (d): puts FILE's own signer certificate into, or takes it out of, the CurrentUser
//       (default) or the LocalMachine Disallowed store; prints the store's count before and after. Refused unless
//       GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted (GitHub-hosted CI runners only,
//       reviewer B-4478).
//   mie-wvt-rights-probe child MODE
//       the child: takes the handed-over file and asks WinVerifyTrust twice (with the path read
//       back from the handle, and with an empty path), and prints what it runs as.
//
// The four ways, from the most confined:
//   appcontainer    mie::sandbox::run_confined: the worker's own confinement (AppContainer with no
//                   capability, job, mitigation and child-process policies);
//   low-restricted  a restricted token (every privilege but change-notify removed; restricting
//                   SIDs: the user, the logon session, Everyone, Users, Authenticated Users,
//                   RESTRICTED) at Low integrity, in a job;
//   low             the user's token at Low integrity, in a job;
//   user            mie::sandbox::run_confined without the confinement: the user's token, in the
//                   same job limits.
// WinVerifyTrust is asked exactly as second_check.cpp asks it: no user interface, no revocation
// check, cached data only. Nothing here was compiled or run when it was written.
#include "mie/io.hpp"
#include "mie/sandbox.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <initializer_list>
#include <memory>
#include <string>
#include <vector>

#include <windows.h>

#include <sddl.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

namespace {

using nlohmann::json;

constexpr DWORD kHandedOverRights = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;  // as run_confined
constexpr std::uint64_t kMemoryBytes = 256ull * 1024 * 1024;
constexpr DWORD kWaitMilliseconds = 60 * 1000;
constexpr DWORD kMaxOutputBytes = 64 * 1024;

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { reset(); }
    HANDLE* put() { return &value; }
    void reset() {
        if (value != nullptr && value != INVALID_HANDLE_VALUE) ::CloseHandle(value);
        value = nullptr;
    }
};

struct LocalSid {
    PSID value = nullptr;
    LocalSid() = default;
    LocalSid(const LocalSid&) = delete;
    LocalSid& operator=(const LocalSid&) = delete;
    ~LocalSid() {
        if (value != nullptr) ::LocalFree(value);
    }
};

void print(const json& line) {
    const std::string text = line.dump(-1, ' ', true, json::error_handler_t::replace) + "\n";
    std::fputs(text.c_str(), stdout);
    std::fflush(stdout);
}

std::string narrow(const std::wstring& wide) {
    if (wide.empty()) return {};
    const int size =
        ::WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(static_cast<std::size_t>(size), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), size, nullptr, nullptr);
    return out;
}

std::wstring widen(const std::string& text) {
    if (text.empty()) return {};
    const int size = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}

std::string hex32(unsigned long value) {
    char text[16];
    std::snprintf(text, sizeof text, "0x%08lX", value);
    return text;
}

std::string win_error(const char* what, DWORD code) { return std::string(what) + " failed: " + hex32(code); }

// WinVerifyTrust on `handle`, with the same flags as second_check.cpp. `with_path`: the path is
// read back from the handle; otherwise an empty path is given (the UNSURE point there).
json ask(HANDLE handle, bool with_path, bool wholechain_cache_only = false) {
    json out;
    wchar_t path[1024] = L"";
    if (with_path) {
        const DWORD length = ::GetFinalPathNameByHandleW(handle, path, 1024, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (length == 0 || length >= 1024) {
            out["path_from_handle"] = win_error("GetFinalPathNameByHandleW", ::GetLastError());
            path[0] = L'\0';
        } else {
            out["path_from_handle"] = "read";
        }
    } else {
        out["path_from_handle"] = "not asked: an empty path was given";
    }
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.hFile = handle;
    file_info.pcwszFilePath = path;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    // The product's setting (second_check.cpp): no revocation check, cached data only. R-REV (a)
    // measures whole-chain revocation from cached data only, never from the network.
    trust.fdwRevocationChecks = wholechain_cache_only ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &file_info;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = wholechain_cache_only ? (WTD_REVOCATION_CHECK_CHAIN | WTD_CACHE_ONLY_URL_RETRIEVAL)
                                              : (WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL);
    out["revocation"] = wholechain_cache_only ? "WTD_REVOKE_WHOLECHAIN, WTD_REVOCATION_CHECK_CHAIN | WTD_CACHE_ONLY_URL_RETRIEVAL"
                                              : "WTD_REVOKE_NONE, WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL";
    const LONG status = ::WinVerifyTrust(nullptr, &action, &trust);
    out["status"] = hex32(static_cast<unsigned long>(status));
    out["accepted"] = status == ERROR_SUCCESS;
    if (status == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA* provider = ::WTHelperProvDataFromStateData(trust.hWVTStateData);
        CRYPT_PROVIDER_SGNR* signer =
            provider != nullptr ? ::WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
        if (signer != nullptr && signer->pasCertChain != nullptr && signer->csCertChain >= 1) {
            out["chain_length"] = signer->csCertChain;
            wchar_t name[512];
            const DWORD count = ::CertGetNameStringW(signer->pasCertChain[0].pCert, CERT_NAME_ATTR_TYPE, 0,
                                                     const_cast<char*>(szOID_COMMON_NAME), name, 512);
            out["signer"] = count > 1 ? narrow(std::wstring(name, count - 1)) : std::string();
        } else {
            out["chain_length"] = 0;
        }
    }
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    ::WinVerifyTrust(nullptr, &action, &trust);
    return out;
}

// What this process runs as: integrity level, AppContainer, restricted token.
json self_description() {
    json out;
    Handle token;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, token.put())) {
        out["token"] = win_error("OpenProcessToken", ::GetLastError());
        return out;
    }
    DWORD size = 0;
    ::GetTokenInformation(token.value, TokenIntegrityLevel, nullptr, 0, &size);
    std::vector<unsigned char> buffer(size);
    if (size > 0 && ::GetTokenInformation(token.value, TokenIntegrityLevel, buffer.data(), size, &size)) {
        const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buffer.data());
        const UCHAR parts = *::GetSidSubAuthorityCount(label->Label.Sid);
        if (parts > 0) {
            const DWORD rid = *::GetSidSubAuthority(label->Label.Sid, static_cast<DWORD>(parts - 1));
            out["integrity"] = rid >= SECURITY_MANDATORY_SYSTEM_RID   ? "system"
                               : rid >= SECURITY_MANDATORY_HIGH_RID   ? "high"
                               : rid >= SECURITY_MANDATORY_MEDIUM_RID ? "medium"
                               : rid >= SECURITY_MANDATORY_LOW_RID    ? "low"
                                                                      : "untrusted";
        }
    }
    DWORD is_container = 0;
    DWORD length = sizeof is_container;
    if (::GetTokenInformation(token.value, TokenIsAppContainer, &is_container, length, &length)) {
        out["appcontainer"] = is_container != 0;
    }
    out["restricted"] = ::IsTokenRestricted(token.value) != FALSE;
    return out;
}

json first_line(const std::string& output) {
    const std::string line = output.substr(0, output.find('\n'));
    json parsed = json::parse(line, nullptr, false);
    if (parsed.is_discarded()) return json(output.substr(0, 400));
    return parsed;
}

int child(const std::string& mode) {
    json line;
    line["record"] = "child";
    line["mode"] = mode;
    line["self"] = self_description();
    std::string error;
    std::unique_ptr<mie::io::File> file = mie::sandbox::inherited_file(error);
    if (!file) {
        line["error"] = error;
        print(line);
        return 0;
    }
    const HANDLE handle = reinterpret_cast<HANDLE>(file->native_handle());
    line["with_path"] = ask(handle, true);
    line["empty_path"] = ask(handle, false);
    if (mode == "appcontainer-wholechain") line["wholechain_empty_path"] = ask(handle, false, true);
    print(line);
    return 0;
}

// The environment the worker gets (sandbox_win.cpp child_environment), plus the handed-over file.
std::wstring environment_block(HANDLE file_copy) {
    std::vector<std::wstring> variables;
    for (const wchar_t* name :
         {L"SystemRoot", L"windir", L"SystemDrive", L"LOCALAPPDATA", L"APPDATA", L"USERPROFILE", L"TEMP", L"TMP"}) {
        wchar_t value[32768];
        const DWORD length = ::GetEnvironmentVariableW(name, value, 32768);
        if (length > 0 && length < 32768) variables.push_back(std::wstring(name) + L"=" + std::wstring(value, length));
    }
    wchar_t root[32768];
    const DWORD root_length = ::GetEnvironmentVariableW(L"SystemRoot", root, 32768);
    if (root_length > 0 && root_length < 32768) {
        const std::wstring folder(root, root_length);
        variables.push_back(L"PATH=" + folder + L"\\System32;" + folder);
    }
    variables.push_back(L"MIE_INHERITED_FILE=" + std::to_wstring(reinterpret_cast<std::uintptr_t>(file_copy)));
    std::sort(variables.begin(), variables.end(),
              [](const std::wstring& a, const std::wstring& b) { return ::_wcsicmp(a.c_str(), b.c_str()) < 0; });
    std::wstring block;
    for (const std::wstring& variable : variables) {
        block += variable;
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

bool sid_from_text(const wchar_t* text, LocalSid& out) { return ::ConvertStringSidToSidW(text, &out.value) != FALSE; }

// Starts this program as `child MODE` under a Low-integrity token (restricted or not), in a job.
json run_with_token(const std::wstring& self, const std::string& mode, HANDLE file_handle) {
    json r;
    r["record"] = "run";
    r["mode"] = mode;
    const auto fail = [&r](const std::string& why) {
        r["end"] = "StartFailed";
        r["detail"] = why;
        return r;
    };

    Handle own;
    if (!::OpenProcessToken(::GetCurrentProcess(),
                            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, own.put())) {
        return fail(win_error("OpenProcessToken", ::GetLastError()));
    }
    Handle token;
    std::vector<unsigned char> user_buffer;
    std::vector<unsigned char> groups_buffer;
    LocalSid everyone, users, authenticated, restricted_sid;
    if (mode == "low-restricted") {
        std::vector<SID_AND_ATTRIBUTES> restricting;
        DWORD size = 0;
        ::GetTokenInformation(own.value, TokenUser, nullptr, 0, &size);
        user_buffer.resize(size);
        if (size == 0 || !::GetTokenInformation(own.value, TokenUser, user_buffer.data(), size, &size)) {
            return fail(win_error("GetTokenInformation (TokenUser)", ::GetLastError()));
        }
        restricting.push_back({reinterpret_cast<TOKEN_USER*>(user_buffer.data())->User.Sid, 0});
        size = 0;
        ::GetTokenInformation(own.value, TokenGroups, nullptr, 0, &size);
        groups_buffer.resize(size);
        if (size > 0 && ::GetTokenInformation(own.value, TokenGroups, groups_buffer.data(), size, &size)) {
            const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(groups_buffer.data());
            for (DWORD i = 0; i < groups->GroupCount; ++i) {
                if ((groups->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID) {
                    restricting.push_back({groups->Groups[i].Sid, 0});
                }
            }
        }
        if (!sid_from_text(L"S-1-1-0", everyone) || !sid_from_text(L"S-1-5-32-545", users) ||
            !sid_from_text(L"S-1-5-11", authenticated) || !sid_from_text(L"S-1-5-12", restricted_sid)) {
            return fail(win_error("ConvertStringSidToSid", ::GetLastError()));
        }
        for (PSID sid : {everyone.value, users.value, authenticated.value, restricted_sid.value}) {
            restricting.push_back({sid, 0});
        }
        if (!::CreateRestrictedToken(own.value, DISABLE_MAX_PRIVILEGE, 0, nullptr, 0, nullptr,
                                     static_cast<DWORD>(restricting.size()), restricting.data(), token.put())) {
            return fail(win_error("CreateRestrictedToken", ::GetLastError()));
        }
    } else {
        if (!::DuplicateTokenEx(own.value, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                                nullptr, SecurityImpersonation, TokenPrimary, token.put())) {
            return fail(win_error("DuplicateTokenEx", ::GetLastError()));
        }
    }
    LocalSid low;
    if (!sid_from_text(L"S-1-16-4096", low)) return fail(win_error("ConvertStringSidToSid (Low)", ::GetLastError()));
    TOKEN_MANDATORY_LABEL label{};
    label.Label.Attributes = SE_GROUP_INTEGRITY;
    label.Label.Sid = low.value;
    if (!::SetTokenInformation(token.value, TokenIntegrityLevel, &label,
                               static_cast<DWORD>(sizeof label + ::GetLengthSid(low.value)))) {
        return fail(win_error("SetTokenInformation (Low integrity)", ::GetLastError()));
    }

    SECURITY_ATTRIBUTES inheritable{};
    inheritable.nLength = sizeof inheritable;
    inheritable.bInheritHandle = TRUE;
    Handle in_read, in_write, out_read, out_write, file_copy;
    if (!::CreatePipe(in_read.put(), in_write.put(), &inheritable, 0) ||
        !::CreatePipe(out_read.put(), out_write.put(), &inheritable, kMaxOutputBytes)) {
        return fail(win_error("CreatePipe", ::GetLastError()));
    }
    ::SetHandleInformation(in_write.value, HANDLE_FLAG_INHERIT, 0);
    ::SetHandleInformation(out_read.value, HANDLE_FLAG_INHERIT, 0);
    if (!::DuplicateHandle(::GetCurrentProcess(), file_handle, ::GetCurrentProcess(), file_copy.put(),
                           kHandedOverRights, TRUE, 0)) {
        return fail(win_error("DuplicateHandle (file)", ::GetLastError()));
    }

    Handle job;
    job.value = ::CreateJobObjectW(nullptr, nullptr);
    if (job.value == nullptr) return fail(win_error("CreateJobObject", ::GetLastError()));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                                              JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
                                              JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = static_cast<SIZE_T>(kMemoryBytes);
    limits.JobMemoryLimit = static_cast<SIZE_T>(kMemoryBytes);
    if (!::SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof limits)) {
        return fail(win_error("SetInformationJobObject (limits)", ::GetLastError()));
    }
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
    ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                             JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                             JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
                             JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
    if (!::SetInformationJobObject(job.value, JobObjectBasicUIRestrictions, &ui, sizeof ui)) {
        return fail(win_error("SetInformationJobObject (UI)", ::GetLastError()));
    }

    HANDLE handle_list[3] = {in_read.value, out_write.value, file_copy.value};
    SIZE_T attribute_size = 0;
    ::InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_size);
    std::vector<unsigned char> attribute_store(attribute_size);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attribute_store.data());
    if (!::InitializeProcThreadAttributeList(attributes, 1, 0, &attribute_size)) {
        return fail(win_error("InitializeProcThreadAttributeList", ::GetLastError()));
    }
    struct ListEnd {
        LPPROC_THREAD_ATTRIBUTE_LIST list;
        ~ListEnd() { ::DeleteProcThreadAttributeList(list); }
    } list_end{attributes};
    if (!::UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handle_list,
                                     sizeof handle_list, nullptr, nullptr)) {
        return fail(win_error("UpdateProcThreadAttribute (handle list)", ::GetLastError()));
    }

    std::wstring command_line = L"\"" + self + L"\" child " + widen(mode);
    std::vector<wchar_t> command(command_line.begin(), command_line.end());
    command.push_back(L'\0');
    std::wstring environment = environment_block(file_copy.value);

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof startup;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = in_read.value;
    startup.StartupInfo.hStdOutput = out_write.value;
    startup.StartupInfo.hStdError = out_write.value;
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION process{};
    if (!::CreateProcessAsUserW(token.value, self.c_str(), command.data(), nullptr, nullptr, TRUE,
                                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT |
                                    CREATE_NO_WINDOW,
                                environment.data(), nullptr, &startup.StartupInfo, &process)) {
        return fail(win_error("CreateProcessAsUser", ::GetLastError()));
    }
    Handle process_handle, thread_handle;
    process_handle.value = process.hProcess;
    thread_handle.value = process.hThread;
    if (!::AssignProcessToJobObject(job.value, process.hProcess)) {
        const DWORD code = ::GetLastError();
        ::TerminateProcess(process.hProcess, 1);
        return fail(win_error("AssignProcessToJobObject", code));
    }
    ::ResumeThread(process.hThread);
    // The child holds its own copies now.
    in_read.reset();
    out_write.reset();
    file_copy.reset();
    in_write.reset();

    if (::WaitForSingleObject(process.hProcess, kWaitMilliseconds) == WAIT_TIMEOUT) {
        ::TerminateJobObject(job.value, 1);
        ::WaitForSingleObject(process.hProcess, 5000);
        r["end"] = "KilledByTimeLimit";
    } else {
        r["end"] = "Exited";
    }
    DWORD exit_code = 0;
    ::GetExitCodeProcess(process.hProcess, &exit_code);
    r["exit_code"] = hex32(exit_code);
    std::string output;
    char chunk[4096];
    DWORD got = 0;
    while (output.size() < kMaxOutputBytes && ::ReadFile(out_read.value, chunk, sizeof chunk, &got, nullptr) && got > 0) {
        output.append(chunk, got);
    }
    r["child"] = first_line(output);
    r["confinement"] = mode + ": job (one process, " + std::to_string(kMemoryBytes >> 20) + " MiB, UI restricted)";
    return r;
}

json run_sandboxed(const std::filesystem::path& self, const std::string& mode, const mie::io::File& file) {
    mie::sandbox::Limits limits;
    limits.memory_bytes = kMemoryBytes;
    limits.wall_seconds = static_cast<int>(kWaitMilliseconds / 1000);
    mie::sandbox::RunOptions options;
    options.confine = mode != "user";  // only "user": the same job limits, the user's own token
    const mie::sandbox::ChildResult result =
        mie::sandbox::run_confined(self, {"child", mode}, &file, {}, limits, kMaxOutputBytes, options);
    json r;
    r["record"] = "run";
    r["mode"] = mode;
    r["end"] = mie::sandbox::to_string(result.end);
    r["exit_code"] = hex32(static_cast<unsigned long>(result.exit_code));
    r["detail"] = result.detail.substr(0, 400);
    r["confinement"] = result.confinement;
    r["child"] = first_line(result.output);
    return r;
}

int measure(const std::filesystem::path& self, const std::filesystem::path& subject) {
    mie::io::IoError io_error;
    std::unique_ptr<mie::io::File> file = mie::io::open_regular(subject, io_error);
    if (!file) {
        print(json{{"record", "error"}, {"error", std::string("cannot open the file: ") + mie::io::to_string(io_error.code)}});
        return 1;
    }
    const HANDLE handle = reinterpret_cast<HANDLE>(file->native_handle());
    json baseline;
    baseline["record"] = "baseline";
    baseline["mode"] = "this process, the handle that opened the file";
    baseline["self"] = self_description();
    baseline["with_path"] = ask(handle, true);
    baseline["empty_path"] = ask(handle, false);
    print(baseline);

    // The same process with a handle of only the rights a child gets: tells the handle's rights
    // apart from the process's.
    Handle read_only;
    json narrow_handle;
    narrow_handle["record"] = "baseline";
    narrow_handle["mode"] = "this process, a handle with only the handed-over rights";
    if (::DuplicateHandle(::GetCurrentProcess(), handle, ::GetCurrentProcess(), read_only.put(), kHandedOverRights,
                          FALSE, 0)) {
        narrow_handle["with_path"] = ask(read_only.value, true);
        narrow_handle["empty_path"] = ask(read_only.value, false);
    } else {
        narrow_handle["error"] = win_error("DuplicateHandle", ::GetLastError());
    }
    print(narrow_handle);

    print(run_sandboxed(self, "appcontainer", *file));
    print(run_with_token(self.wstring(), "low-restricted", handle));
    print(run_with_token(self.wstring(), "low", handle));
    print(run_sandboxed(self, "user", *file));
    return 0;
}

// A negative control in the ruled mode only (reviewer B-4471 condition 1: the helper runs in the
// AppContainer with the inherited read handle and an EMPTY path): the in-process answer with an
// empty path on the opening handle, then the AppContainer child's. A control file (unsigned, or a
// signed copy with one byte changed in its signed range) must not be accepted in either.
int control(const std::filesystem::path& self, const std::filesystem::path& subject) {
    mie::io::IoError io_error;
    std::unique_ptr<mie::io::File> file = mie::io::open_regular(subject, io_error);
    if (!file) {
        print(json{{"record", "error"}, {"error", std::string("cannot open the file: ") + mie::io::to_string(io_error.code)}});
        return 1;
    }
    json baseline;
    baseline["record"] = "baseline";
    baseline["mode"] = "this process, the handle that opened the file";
    baseline["empty_path"] = ask(reinterpret_cast<HANDLE>(file->native_handle()), false);
    print(baseline);
    print(run_sandboxed(self, "appcontainer", *file));
    return 0;
}

// R-REV (a), reviewer B-4477: whole-chain revocation from cached data only (no network), with an
// empty path, in this process and in the AppContainer child.
int revocation(const std::filesystem::path& self, const std::filesystem::path& subject) {
    mie::io::IoError io_error;
    std::unique_ptr<mie::io::File> file = mie::io::open_regular(subject, io_error);
    if (!file) {
        print(json{{"record", "error"}, {"error", std::string("cannot open the file: ") + mie::io::to_string(io_error.code)}});
        return 1;
    }
    json baseline;
    baseline["record"] = "baseline";
    baseline["mode"] = "this process, the handle that opened the file";
    baseline["wholechain_empty_path"] = ask(reinterpret_cast<HANDLE>(file->native_handle()), false, true);
    print(baseline);
    print(run_sandboxed(self, "appcontainer-wholechain", *file));
    return 0;
}

std::string hex_bytes(const unsigned char* data, DWORD size) {
    std::string out;
    char two[3];
    for (DWORD i = 0; i < size; ++i) {
        std::snprintf(two, sizeof two, "%02x", data[i]);
        out += two;
    }
    return out;
}

// The signer's (leaf) certificate of FILE's embedded signature, read from the signature itself
// (CryptQueryObject and the signer info; no chain is built, so no chain-engine cache is warmed).
PCCERT_CONTEXT signer_leaf(const std::filesystem::path& subject, json& line) {
    HCERTSTORE store = nullptr;
    HCRYPTMSG message = nullptr;
    if (!::CryptQueryObject(CERT_QUERY_OBJECT_FILE, subject.c_str(), CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                            CERT_QUERY_FORMAT_FLAG_BINARY, 0, nullptr, nullptr, nullptr, &store, &message, nullptr)) {
        line["error"] = win_error("CryptQueryObject", ::GetLastError());
        return nullptr;
    }
    PCCERT_CONTEXT leaf = nullptr;
    DWORD size = 0;
    if (::CryptMsgGetParam(message, CMSG_SIGNER_CERT_INFO_PARAM, 0, nullptr, &size) && size > 0) {
        std::vector<unsigned char> info(size);
        if (::CryptMsgGetParam(message, CMSG_SIGNER_CERT_INFO_PARAM, 0, info.data(), &size)) {
            leaf = ::CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT,
                                                info.data(), nullptr);
        }
    }
    if (leaf == nullptr) line["error"] = win_error("finding the signer certificate", ::GetLastError());
    ::CryptMsgClose(message);
    ::CertCloseStore(store, 0);
    return leaf;
}

int count_certificates(HCERTSTORE store) {
    int count = 0;
    PCCERT_CONTEXT each = nullptr;
    while ((each = ::CertEnumCertificatesInStore(store, each)) != nullptr) ++count;
    return count;
}

// R-REV (d), reviewer B-4477: puts the measured file's OWN leaf certificate into (add) or takes it
// out of (remove) the CurrentUser Disallowed store, and prints the store's count before and after.
// The asks in between run in a separate process (control FILE), so this process's chain engine plays
// no part. "remove" deletes only an entry equal to this file's leaf; the caller removes only what its
// own add put there.
int disallow(const std::string& action, const std::filesystem::path& subject, bool machine) {
    json line;
    line["record"] = "disallow";
    line["action"] = action;
    line["store"] = machine ? "LocalMachine\\Disallowed" : "CurrentUser\\Disallowed";
    // Only on a CI runner (reviewer B-4478): a crash between add and remove on a person's own computer
    // would leave a real publisher's certificate distrusted there.
    // Both must hold: GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted (GitHub's own throwaway
    // runners; a self-hosted runner or a person's computer has neither, unless set on purpose).
    wchar_t ci[8] = L"";
    const DWORD ci_length = ::GetEnvironmentVariableW(L"GITHUB_ACTIONS", ci, 8);
    wchar_t hosted[32] = L"";
    const DWORD hosted_length = ::GetEnvironmentVariableW(L"RUNNER_ENVIRONMENT", hosted, 32);
    if (ci_length != 4 || std::wstring(ci, ci_length) != L"true" || hosted_length != 13 ||
        std::wstring(hosted, hosted_length) != L"github-hosted") {
        line["error"] = "refused: not a GitHub-hosted CI runner (GITHUB_ACTIONS=true and "
                        "RUNNER_ENVIRONMENT=github-hosted are both required)";
        line["not_run"] = true;
        print(line);
        return 1;
    }
    PCCERT_CONTEXT leaf = signer_leaf(subject, line);
    if (leaf == nullptr) {
        print(line);
        return 1;
    }
    unsigned char thumb[20];
    DWORD thumb_size = sizeof thumb;
    if (::CertGetCertificateContextProperty(leaf, CERT_SHA1_HASH_PROP_ID, thumb, &thumb_size)) {
        line["leaf_sha1_thumbprint"] = hex_bytes(thumb, thumb_size);
    }
    // LocalMachine\Disallowed is where Windows' automatic disallowed-certificate list lives (B-4539).
    HCERTSTORE disallowed = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                            machine ? CERT_SYSTEM_STORE_LOCAL_MACHINE : CERT_SYSTEM_STORE_CURRENT_USER,
                                            L"Disallowed");
    if (disallowed == nullptr) {
        line["error"] = win_error(machine ? "CertOpenStore(LocalMachine Disallowed)" : "CertOpenStore(CurrentUser Disallowed)",
                                  ::GetLastError());
        ::CertFreeCertificateContext(leaf);
        print(line);
        return 1;
    }
    line["count_before"] = count_certificates(disallowed);
    if (action == "add") {
        const bool added = ::CertAddCertificateContextToStore(disallowed, leaf, CERT_STORE_ADD_NEW, nullptr) != FALSE;
        line["added"] = added;
        if (!added) line["error"] = win_error("CertAddCertificateContextToStore", ::GetLastError());
    } else {
        PCCERT_CONTEXT present =
            ::CertFindCertificateInStore(disallowed, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_EXISTING, leaf, nullptr);
        const bool removed = present != nullptr && ::CertDeleteCertificateFromStore(present) != FALSE;  // frees `present`
        line["removed"] = removed;
        if (!removed) line["error"] = win_error(present == nullptr ? "finding the leaf in Disallowed" : "CertDeleteCertificateFromStore", ::GetLastError());
    }
    line["count_after"] = count_certificates(disallowed);
    ::CertCloseStore(disallowed, 0);
    ::CertFreeCertificateContext(leaf);
    print(line);
    return 0;
}

bool own_path(std::filesystem::path& out) {
    wchar_t self[32768];
    const DWORD length = ::GetModuleFileNameW(nullptr, self, 32768);
    if (length == 0 || length >= 32768) {
        print(json{{"record", "error"}, {"error", win_error("GetModuleFileName", ::GetLastError())}});
        return false;
    }
    out = std::filesystem::path(std::wstring(self, length));
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "child") return child(argv[2]);
    if ((argc == 4 || argc == 5) && std::string(argv[1]) == "disallow" &&
        (std::string(argv[2]) == "add" || std::string(argv[2]) == "remove")) {
        const std::string store = argc == 5 ? argv[4] : "user";
        if (store != "user" && store != "machine") return 2;
        return disallow(argv[2], std::filesystem::path(argv[3]), store == "machine");
    }
    if (argc == 3) {
        const std::string command = argv[1];
        if (command == "measure" || command == "control" || command == "revocation") {
            std::filesystem::path self;
            if (!own_path(self)) return 1;
            const std::filesystem::path subject(argv[2]);
            return command == "measure" ? measure(self, subject)
                 : command == "control" ? control(self, subject)
                                        : revocation(self, subject);
        }
    }
    std::fputs("usage: mie-wvt-rights-probe measure FILE | control FILE | revocation FILE | disallow add|remove FILE [user|machine]"
               " | child MODE\n", stderr);
    return 2;
}
