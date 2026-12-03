// The quarantine store's system steps on Windows (platform.hpp).
#include "platform.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <utility>
#include <vector>

#include <windows.h>

#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>

namespace mie::quarantine::platform {

namespace {

namespace fs = std::filesystem;

std::string win_error(const char* what, DWORD code) { return std::string(what) + " failed, error " + std::to_string(code); }

// Path text for messages, as UTF-8 (path::string() uses the code page and can throw).
std::string utf8(const fs::path& path) {
    const std::u8string text = path.u8string();
    return std::string(text.begin(), text.end());
}

struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    Handle() = default;
    explicit Handle(HANDLE value) : h(value) {}
    ~Handle() {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) ::CloseHandle(h);
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : h(other.h) { other.h = INVALID_HANDLE_VALUE; }
    bool ok() const { return h != INVALID_HANDLE_VALUE && h != nullptr; }
};

// The current user's SID (binary, inside `token_user`) and as text.
bool current_user(std::vector<BYTE>& token_user, std::wstring& sid_text, std::string& error) {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        error = win_error("OpenProcessToken", ::GetLastError());
        return false;
    }
    Handle owned(token);
    DWORD needed = 0;
    ::GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    token_user.assign(needed, 0);
    if (needed == 0 || !::GetTokenInformation(token, TokenUser, token_user.data(), needed, &needed)) {
        error = win_error("GetTokenInformation", ::GetLastError());
        return false;
    }
    LPWSTR text = nullptr;
    if (!::ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(token_user.data())->User.Sid, &text)) {
        error = win_error("ConvertSidToStringSidW", ::GetLastError());
        return false;
    }
    sid_text = text;
    ::LocalFree(text);
    return true;
}

PSID user_sid(std::vector<BYTE>& token_user) { return reinterpret_cast<TOKEN_USER*>(token_user.data())->User.Sid; }

class HandleFile final : public NewFile {
public:
    explicit HandleFile(HANDLE h) : h_(h) {}
    ~HandleFile() override {
        if (h_ != INVALID_HANDLE_VALUE) ::CloseHandle(h_);
    }
    HandleFile(const HandleFile&) = delete;
    HandleFile& operator=(const HandleFile&) = delete;

    bool write(std::span<const std::uint8_t> bytes, std::string& error) override {
        std::size_t done = 0;
        while (done < bytes.size()) {
            const DWORD want = static_cast<DWORD>(std::min<std::size_t>(bytes.size() - done, 1u << 20));
            DWORD wrote = 0;
            if (!::WriteFile(h_, bytes.data() + done, want, &wrote, nullptr) || wrote == 0) {
                error = win_error("WriteFile", ::GetLastError());
                return false;
            }
            done += wrote;
        }
        return true;
    }
    bool finish(std::string& error) override {
        if (!::FlushFileBuffers(h_)) {
            error = win_error("FlushFileBuffers", ::GetLastError());
            abandon();
            return false;
        }
        ::CloseHandle(h_);
        h_ = INVALID_HANDLE_VALUE;
        return true;
    }
    void abandon() override {
        if (h_ == INVALID_HANDLE_VALUE) return;
        FILE_DISPOSITION_INFO gone{};
        gone.DeleteFile = TRUE;
        ::SetFileInformationByHandle(h_, FileDispositionInfo, &gone, sizeof gone);
        ::CloseHandle(h_);
        h_ = INVALID_HANDLE_VALUE;
    }

private:
    HANDLE h_;
};

// A file's identity: the volume serial number and the 128-bit file id (FileIdInfo), or, on a
// volume that does not give that (FAT, for example), the 32-bit serial and the 64-bit index.
struct Identity {
    ULONGLONG volume = 0;
    unsigned char id[16] = {};
    bool known = false;
};

Identity identity_of(HANDLE h) {
    Identity out;
    FILE_ID_INFO info{};
    if (::GetFileInformationByHandleEx(h, FileIdInfo, &info, sizeof info)) {
        out.volume = info.VolumeSerialNumber;
        std::memcpy(out.id, &info.FileId, sizeof out.id);
        out.known = true;
        return out;
    }
    BY_HANDLE_FILE_INFORMATION basic{};
    if (::GetFileInformationByHandle(h, &basic)) {
        out.volume = basic.dwVolumeSerialNumber;
        const ULONGLONG index = (static_cast<ULONGLONG>(basic.nFileIndexHigh) << 32) | basic.nFileIndexLow;
        std::memcpy(out.id, &index, sizeof index);
        out.known = true;
    }
    return out;
}

bool same_identity(const Identity& a, const Identity& b) {
    return a.known && b.known && a.volume == b.volume && std::memcmp(a.id, b.id, sizeof a.id) == 0;
}

class WinGuard final : public OriginalGuard {
public:
    explicit WinGuard(HANDLE delete_handle) : handle_(delete_handle) {}

    bool remove(std::string& how, std::string& error) override {
        // The handle was opened by path and proven to be the copied file; it shares no delete and
        // no write, so the file can be neither changed, renamed nor replaced while it is held.
        // POSIX semantics: the name goes at once; the read-only attribute does not stop it.
        FILE_DISPOSITION_INFO_EX posix{};
        posix.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
                      FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
        if (::SetFileInformationByHandle(handle_.h, FileDispositionInfoEx, &posix, sizeof posix)) {
            how = "POSIX-semantics delete";
            return true;
        }
        const DWORD code = ::GetLastError();
        if (code != ERROR_NOT_SUPPORTED && code != ERROR_INVALID_PARAMETER && code != ERROR_INVALID_FUNCTION) {
            error = win_error("deleting it", code);
            return false;
        }
        // S6-4: a volume without POSIX-semantics delete (FAT, exFAT): the classic delete on the SAME
        // handle (the name goes when the last handle closes), the read-only attribute cleared
        // first and put back if the delete is refused.
        FILE_BASIC_INFO basic{};
        if (!::GetFileInformationByHandleEx(handle_.h, FileBasicInfo, &basic, sizeof basic)) {
            error = win_error("deleting it (classic): reading its attributes", ::GetLastError());
            return false;
        }
        const DWORD original_attributes = basic.FileAttributes;
        if ((original_attributes & FILE_ATTRIBUTE_READONLY) != 0) {
            basic.FileAttributes &= ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
            if (basic.FileAttributes == 0) basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
            if (!::SetFileInformationByHandle(handle_.h, FileBasicInfo, &basic, sizeof basic)) {
                error = win_error("deleting it (classic): clearing read-only", ::GetLastError());
                return false;
            }
        }
        FILE_DISPOSITION_INFO classic{};
        classic.DeleteFile = TRUE;
        if (!::SetFileInformationByHandle(handle_.h, FileDispositionInfo, &classic, sizeof classic)) {
            const DWORD refused = ::GetLastError();
            if ((original_attributes & FILE_ATTRIBUTE_READONLY) != 0) {
                basic.FileAttributes = original_attributes;
                ::SetFileInformationByHandle(handle_.h, FileBasicInfo, &basic, sizeof basic);
            }
            error = win_error("deleting it (classic)", refused);
            return false;
        }
        how = "classic delete on the same handle (the volume has no POSIX-semantics delete, error " +
              std::to_string(code) + ")";
        return true;
    }

private:
    Handle handle_;
};

// True if `path` exists as a real folder: not a link, not a junction (no reparse point).
bool real_folder(const fs::path& path, std::string& error) {
    const DWORD attributes = ::GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD code = ::GetLastError();
        error = (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND)
                    ? "the folder " + utf8(path) + " no longer exists"
                    : win_error(("reading " + utf8(path)).c_str(), code);
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        error = "a part of the path is a link, a junction or not a folder: " + utf8(path);
        return false;
    }
    return true;
}

std::wstring final_path(HANDLE h) {
    std::wstring text(32768, L'\0');
    const DWORD length = ::GetFinalPathNameByHandleW(h, text.data(), static_cast<DWORD>(text.size()),
                                                     FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
    if (length == 0 || length >= text.size()) return std::wstring();
    text.resize(length);
    return text;
}

}  // namespace

bool ensure_private_directory(const fs::path& directory, std::string& error) {
    std::vector<BYTE> token_user;
    std::wstring sid;
    if (!current_user(token_user, sid, error)) return false;
    // Owner: the user; access: only the user, inherited by the item files; protected from the
    // folder above.
    const std::wstring sddl = L"O:" + sid + L"D:P(A;OICI;FA;;;" + sid + L")";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        error = win_error("ConvertStringSecurityDescriptorToSecurityDescriptorW", ::GetLastError());
        return false;
    }
    SECURITY_ATTRIBUTES attributes{sizeof attributes, descriptor, FALSE};
    const BOOL made = ::CreateDirectoryW(directory.c_str(), &attributes);
    const DWORD made_error = ::GetLastError();
    ::LocalFree(descriptor);
    if (!made && made_error != ERROR_ALREADY_EXISTS) {
        error = win_error("CreateDirectoryW", made_error);
        return false;
    }
    // Read back what is really there.
    Handle folder(::CreateFileW(directory.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!folder.ok() || !::GetFileInformationByHandle(folder.h, &info)) {
        error = win_error("opening the quarantine folder", ::GetLastError());
        return false;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        error = "the quarantine folder is a link, a junction or not a folder";
        return false;
    }
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR read_back = nullptr;
    const DWORD got = ::GetSecurityInfo(folder.h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                        &owner, nullptr, &dacl, nullptr, &read_back);
    if (got != ERROR_SUCCESS) {
        error = win_error("GetSecurityInfo", got);
        return false;
    }
    bool private_folder = owner != nullptr && ::EqualSid(owner, user_sid(token_user)) && dacl != nullptr;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    private_folder = private_folder && ::GetSecurityDescriptorControl(read_back, &control, &revision) &&
                     (control & SE_DACL_PROTECTED) != 0;
    if (private_folder) {
        ACL_SIZE_INFORMATION sizes{};
        private_folder = ::GetAclInformation(dacl, &sizes, sizeof sizes, AclSizeInformation) && sizes.AceCount >= 1;
        for (DWORD i = 0; private_folder && i < sizes.AceCount; ++i) {
            void* ace = nullptr;
            private_folder = ::GetAce(dacl, i, &ace) && ace != nullptr &&
                             static_cast<ACE_HEADER*>(ace)->AceType == ACCESS_ALLOWED_ACE_TYPE &&
                             ::EqualSid(reinterpret_cast<PSID>(&static_cast<ACCESS_ALLOWED_ACE*>(ace)->SidStart),
                                        user_sid(token_user));
        }
    }
    ::LocalFree(read_back);
    if (!private_folder) {
        error = "the quarantine folder is not owned by this user alone, or others have access to it";
        return false;
    }
    return true;
}

std::unique_ptr<NewFile> create_store_file(const fs::path& path, bool& exists, std::string& error) {
    exists = false;
    const HANDLE h = ::CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD code = ::GetLastError();
        exists = code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS;
        error = win_error("CreateFileW", code);
        return nullptr;
    }
    return std::make_unique<HandleFile>(h);
}

bool rename_no_replace(const fs::path& from, const fs::path& to, std::string& error) {
    if (!::MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_WRITE_THROUGH)) {
        error = win_error("MoveFileExW", ::GetLastError());
        return false;
    }
    return true;
}

bool remove_store_file(const fs::path& path, std::string& error) {
    if (!::DeleteFileW(path.c_str())) {
        const DWORD code = ::GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return true;
        error = win_error("DeleteFileW", code);
        return false;
    }
    return true;
}

std::unique_ptr<OriginalGuard> guard_original(io::File& file, const fs::path& path, std::string& error) {
    const Identity scanned = identity_of(reinterpret_cast<HANDLE>(file.native_handle()));
    // A second handle BY PATH (never following a link) with delete access, sharing only reading:
    // from now on nobody can write to it, rename it or delete it, and a file another program holds
    // open for writing, deleting or without sharing is refused here, before anything is copied.
    // It must be the same file as the one opened for reading.
    Handle held(::CreateFileW(path.c_str(), DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                              FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!held.ok()) {
        const DWORD code = ::GetLastError();
        error = code == ERROR_SHARING_VIOLATION
                    ? "another program has it open (for writing, or without allowing deletion); it was left in place"
                    : win_error("holding it for removal", code);
        return nullptr;
    }
    if (!same_identity(identity_of(held.h), scanned)) {
        error = "the path no longer names the file that was opened; it was left in place";
        return nullptr;
    }
    const HANDLE h = held.h;
    held.h = INVALID_HANDLE_VALUE;
    return std::make_unique<WinGuard>(h);
}

fs::path resolved(const fs::path& path) {
    Handle folder(::CreateFileW(path.parent_path().c_str(), FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!folder.ok()) return {};
    std::wstring text(32768, L'\0');
    const DWORD length = ::GetFinalPathNameByHandleW(folder.h, text.data(), static_cast<DWORD>(text.size()),
                                                     FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0 || length >= text.size()) return {};
    text.resize(length);
    if (text.rfind(L"\\\\?\\UNC\\", 0) == 0) {
        text = L"\\\\" + text.substr(8);
    } else if (text.rfind(L"\\\\?\\", 0) == 0) {
        text = text.substr(4);
    }
    return fs::path(text) / path.filename();
}

std::unique_ptr<NewFile> create_restore_target(const fs::path& original, fs::path& created, std::string& error) {
    const fs::path parent = original.parent_path();
    const std::wstring name = original.filename().wstring();
    if (name.empty() || name == L"." || name == L"..") {
        error = "the recorded path has no file name";
        return nullptr;
    }
    // S6-1: every folder from below the root to the parent is a real folder (no link, no junction).
    fs::path walked = parent.root_path();
    for (const fs::path& part : parent.relative_path()) {
        walked /= part;
        if (!real_folder(walked, error)) {
            error = "nothing was restored: " + error;
            return nullptr;
        }
    }
    // The parent held WITHOUT delete sharing while the file is made: it cannot be renamed or
    // replaced meanwhile; it is checked once more through the handle.
    Handle folder(::CreateFileW(parent.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!folder.ok() || !::GetFileInformationByHandle(folder.h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        error = "nothing was restored: the folder " + utf8(parent) + " cannot be held as a real folder";
        return nullptr;
    }
    const std::wstring folder_path = final_path(folder.h);
    for (int attempt = 0; attempt < 1000; ++attempt) {
        const std::wstring candidate =
            attempt == 0 ? name
                         : name + L".restored" + (attempt == 1 ? std::wstring() : L"." + std::to_wstring(attempt - 1));
        const fs::path target = parent / candidate;
        const HANDLE h = ::CreateFileW(target.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            const DWORD code = ::GetLastError();
            if (code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS) continue;
            error = win_error("nothing was restored: CreateFileW", code);
            return nullptr;
        }
        auto file = std::make_unique<HandleFile>(h);
        // The file must have been made in the folder that was checked.
        const std::wstring made = final_path(h);
        if (folder_path.empty() || made.size() <= folder_path.size() ||
            ::CompareStringOrdinal(made.c_str(), static_cast<int>(folder_path.size()), folder_path.c_str(),
                                   static_cast<int>(folder_path.size()), TRUE) != CSTR_EQUAL ||
            made[folder_path.size()] != L'\\') {
            file->abandon();
            error = "nothing was restored: the file was not made in the folder that was checked";
            return nullptr;
        }
        created = target;
        return file;
    }
    error = "nothing was restored: no free name";
    return nullptr;
}

std::string utc_now() {
    const std::time_t now = std::time(nullptr);
    std::tm parts{};
    ::gmtime_s(&parts, &now);
    char text[32];
    std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &parts);
    return text;
}

bool random_hex(std::size_t bytes, std::string& out, std::string& error) {
    std::vector<unsigned char> raw(bytes);
    if (::BCryptGenRandom(nullptr, raw.data(), static_cast<ULONG>(raw.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        error = "the system's random source failed";
        return false;
    }
    static const char* digits = "0123456789abcdef";
    out.clear();
    for (const unsigned char b : raw) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return true;
}

}  // namespace mie::quarantine::platform
