#include "mie/pe_analysis.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <system_error>
#include <utility>
#include <set>
#include <string_view>

#include "mie/entropy.hpp"
#include "mie/internal_literal.hpp"

namespace mie::pe {

namespace {

using std::string_view;

// D-14: pe_analyzer.py:637 (the overlay warning, more than 1 MiB) and :17 MAX_OVERLAY_ENTROPY_BYTES.
constexpr std::uint64_t kOverlayWarningBytes = 1024 * 1024;
constexpr std::uint64_t kMaxOverlayEntropyBytes = 32ull * 1024 * 1024;

// Python's round(x, 4): the correctly rounded 4-place decimal of x, read back. std::to_chars
// rounds the exact binary value, as Python does (x * 10000 then std::round can differ by an ulp).
double round4(double x) {
    char text[64];
    const std::to_chars_result written = std::to_chars(text, text + sizeof text, x, std::chars_format::fixed, 4);
    double back = x;
    if (written.ec == std::errc{}) {
        std::from_chars(text, written.ptr, back);
    }
    return back;
}

// ---- the reference's lists, copied exactly (line numbers: dexmond_mie/pe_analyzer.py at ff313e2) ----
// Stored via MIE_INTERNAL_STR so MIE's own worker binary does not embed plaintext packer/API
// indicator literals that trigger its own rules; runtime values are identical.

// PACKER_SECTIONS, pe_analyzer.py:26-29
const std::array<string_view, 20>& packer_sections() {
    static const std::array<string_view, 20> kList{
        MIE_INTERNAL_STR("upx0"),     MIE_INTERNAL_STR("upx1"),     MIE_INTERNAL_STR("upx2"),
        MIE_INTERNAL_STR(".upx"),     MIE_INTERNAL_STR(".aspack"),  MIE_INTERNAL_STR(".adata"),
        MIE_INTERNAL_STR(".themida"), MIE_INTERNAL_STR(".vmp0"),    MIE_INTERNAL_STR(".vmp1"),
        MIE_INTERNAL_STR(".vmp2"),    MIE_INTERNAL_STR(".petite"),  MIE_INTERNAL_STR(".nsp0"),
        MIE_INTERNAL_STR(".nsp1"),    MIE_INTERNAL_STR(".mpress1"), MIE_INTERNAL_STR(".mpress2"),
        MIE_INTERNAL_STR(".enigma1"), MIE_INTERNAL_STR(".enigma2"), MIE_INTERNAL_STR(".fsg"),
        MIE_INTERNAL_STR(".mew"),     MIE_INTERNAL_STR(".y0da")};
    return kList;
}

// SUSPICIOUS_IMPORTS, pe_analyzer.py:34-42
const std::array<string_view, 20>& suspicious_imports() {
    static const std::array<string_view, 20> kList{
        MIE_INTERNAL_STR("VirtualAllocEx"),
        MIE_INTERNAL_STR("WriteProcessMemory"),
        MIE_INTERNAL_STR("ReadProcessMemory"),
        MIE_INTERNAL_STR("CreateRemoteThread"),
        MIE_INTERNAL_STR("CreateRemoteThreadEx"),
        MIE_INTERNAL_STR("NtCreateThreadEx"),
        MIE_INTERNAL_STR("QueueUserAPC"),
        MIE_INTERNAL_STR("SetWindowsHookExA"),
        MIE_INTERNAL_STR("SetWindowsHookExW"),
        MIE_INTERNAL_STR("LdrLoadDll"),
        MIE_INTERNAL_STR("CheckRemoteDebuggerPresent"),
        MIE_INTERNAL_STR("NtQueryInformationProcess"),
        MIE_INTERNAL_STR("AdjustTokenPrivileges"),
        MIE_INTERNAL_STR("CryptEncrypt"),
        MIE_INTERNAL_STR("CryptDecrypt"),
        MIE_INTERNAL_STR("InternetOpenA"),
        MIE_INTERNAL_STR("InternetOpenUrlA"),
        MIE_INTERNAL_STR("URLDownloadToFileA"),
        MIE_INTERNAL_STR("URLDownloadToFileW"),
        MIE_INTERNAL_STR("WinExec")};
    return kList;
}

// D-3 (F-7): the names the fix branch (79561d1) adds to SUSPICIOUS_IMPORTS.
const std::array<string_view, 5>& suspicious_imports_d3() {
    static const std::array<string_view, 5> kList{
        MIE_INTERNAL_STR("NtAllocateVirtualMemory"), "InternetOpenW", "InternetOpenUrlW", "WinHttpOpen",
        "WinHttpSendRequest"};
    return kList;
}
// D-3 (F-7): added to the download chain.
constexpr std::array<string_view, 4> kDownloadD3{"InternetOpenW", "InternetOpenUrlW", "WinHttpOpen",
                                                 "WinHttpSendRequest"};

// _LOADLIB, pe_analyzer.py:57
const std::array<string_view, 5>& load_lib_apis() {
    static const std::array<string_view, 5> kList{
        MIE_INTERNAL_STR("LoadLibraryA"), MIE_INTERNAL_STR("LoadLibraryW"), MIE_INTERNAL_STR("LoadLibraryExA"),
        MIE_INTERNAL_STR("LoadLibraryExW"), MIE_INTERNAL_STR("LdrLoadDll")};
    return kList;
}

// _EXEC, pe_analyzer.py:58-59
constexpr std::array<string_view, 7> kExec{
    "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
    "CreateProcessA", "CreateProcessW", "WinExec"};

// _ANTIDEBUG_EXTRA, pe_analyzer.py:61-62
const std::array<string_view, 4>& antidebug_extra_apis() {
    static const std::array<string_view, 4> kList{
        MIE_INTERNAL_STR("CheckRemoteDebuggerPresent"), MIE_INTERNAL_STR("NtQueryInformationProcess"),
        MIE_INTERNAL_STR("ZwQueryInformationProcess"), MIE_INTERNAL_STR("NtSetInformationThread")};
    return kList;
}

// CHAIN_APIS, pe_analyzer.py:70-85: the start of a chain's description -> the APIs it is built from.
struct ChainApis {
    string_view prefix;
    std::vector<string_view> apis;
};

std::vector<ChainApis> build_chain_apis(bool d3, bool d2_import_precision) {
    std::vector<ChainApis> t;
    t.push_back({"Process Injection Chain",                                   // :71-73
                 {MIE_INTERNAL_STR("VirtualAllocEx"), MIE_INTERNAL_STR("VirtualAlloc"),
                  MIE_INTERNAL_STR("WriteProcessMemory"), MIE_INTERNAL_STR("NtWriteVirtualMemory"),
                  MIE_INTERNAL_STR("CreateRemoteThread"), MIE_INTERNAL_STR("NtCreateThreadEx"),
                  MIE_INTERNAL_STR("QueueUserAPC")}});
    t.push_back({"Remote Download & Exec Chain",                              // :74-76
                 {"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenUrlA",
                  "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"}});
    if (d3) {  // F-7, the fix branch's CHAIN_APIS
        t[0].apis.insert(t[0].apis.end(),
                         {MIE_INTERNAL_STR("NtAllocateVirtualMemory"), MIE_INTERNAL_STR("CreateRemoteThreadEx")});
        t[1].apis.insert(t[1].apis.end(), kDownloadD3.begin(), kDownloadD3.end());
    }
    if (d2_import_precision) {
        t.push_back({"System Hooking / Keylogging Chain",
                     {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetRawInputData",
                      "ToUnicode", "ToUnicodeEx", "ToAscii"}});
    } else {
        t.push_back({"System Hooking / Keylogging Chain",                     // :77-78
                     {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetForegroundWindow"}});
    }
    ChainApis dynamic{"Dynamic API Resolution Chain", {}};                    // :79-80
    const auto& ll = load_lib_apis();
    dynamic.apis.assign(ll.begin(), ll.end());
    dynamic.apis.insert(dynamic.apis.end(),
                        {"GetProcAddress", MIE_INTERNAL_STR("VirtualAlloc"), "VirtualProtect"});
    t.push_back(std::move(dynamic));
    ChainApis persistence{"Persistence Chain", {"RegSetValueExA", "RegSetValueExW"}};  // :81
    persistence.apis.insert(persistence.apis.end(), kExec.begin(), kExec.end());
    t.push_back(std::move(persistence));
    t.push_back({"Privilege Adjustment Chain",                                // :82-83
                 {"OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValueA",
                  "LookupPrivilegeValueW"}});
    ChainApis antidebug{"Anti-Debug Chain", {MIE_INTERNAL_STR("IsDebuggerPresent")}};  // :84
    const auto& ad = antidebug_extra_apis();
    antidebug.apis.insert(antidebug.apis.end(), ad.begin(), ad.end());
    t.push_back(std::move(antidebug));
    return t;
}

const std::vector<ChainApis>& chain_apis(bool d3, bool d2_import_precision) {
    static const std::vector<ChainApis> t00 = build_chain_apis(false, false);
    static const std::vector<ChainApis> t01 = build_chain_apis(false, true);
    static const std::vector<ChainApis> t10 = build_chain_apis(true, false);
    static const std::vector<ChainApis> t11 = build_chain_apis(true, true);
    if (d3) return d2_import_precision ? t11 : t10;
    return d2_import_precision ? t01 : t00;
}

// ---- helpers ----

using NameSet = std::set<std::string, std::less<>>;

bool has(const NameSet& names, string_view name) { return names.find(name) != names.end(); }

template <typename List>
bool has_any(const NameSet& names, const List& candidates) {
    for (const string_view candidate : candidates) {
        if (has(names, candidate)) {
            return true;
        }
    }
    return false;
}

template <typename List>
bool in_list(const List& list, string_view name) {
    return std::find(list.begin(), list.end(), name) != list.end();
}

// _get_section_permissions, pe_analyzer.py:547-555
std::string permissions_of(const Section& section) {
    std::string perms;
    if ((section.characteristics & 0x20000000u) != 0) perms.push_back('X');
    if ((section.characteristics & 0x40000000u) != 0) perms.push_back('R');
    if ((section.characteristics & 0x80000000u) != 0) perms.push_back('W');
    return perms;
}

bool executable(const Section& section) { return (section.characteristics & 0x20000000u) != 0; }
bool writable(const Section& section) { return (section.characteristics & 0x80000000u) != 0; }

// The bytes of a range the reader reported, checked against the buffer. A range that does
// not lie inside the buffer gives no bytes.
std::span<const std::uint8_t> bytes_of(const Range& range, std::span<const std::uint8_t> data) {
    if (range.begin > range.end || range.end > data.size()) {
        return {};
    }
    return data.subspan(static_cast<std::size_t>(range.begin), static_cast<std::size_t>(range.end - range.begin));
}

// The span the reference uses to decide "rva is in this section" (pe_analyzer.py:301, :459).
std::int64_t section_span(const Section& section) {
    return static_cast<std::int64_t>(std::max(section.virtual_size, section.raw_size));
}

std::string ascii_lower(const std::string& text) {
    std::string out = text;
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

bool starts_with(const std::string& text, string_view prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

// _section_names_clean, pe_analyzer.py:480-492: every raw name is printable ASCII with no NUL
// before its padding, and no name repeats.
bool section_names_clean(const Image& image) {
    std::set<std::string> seen;
    for (const Section& section : image.sections) {
        std::size_t length = section.raw_name.size();
        while (length > 0 && section.raw_name[length - 1] == 0) {
            --length;
        }
        std::string name;
        for (std::size_t i = 0; i < length; ++i) {
            const std::uint8_t byte = section.raw_name[i];
            if (byte < 0x20 || byte > 0x7e) {  // includes an embedded NUL
                return false;
            }
            name.push_back(static_cast<char>(byte));
        }
        if (!seen.insert(name).second) {
            return false;
        }
    }
    return true;
}

// get_resource_section, pe_analyzer.py:291-307.
std::optional<std::size_t> resource_section_of(const Image& image) {
    if (!image.has_resources || !image.resource_root_has_entries || image.directories.size() <= 2 ||
        image.directories[2].virtual_address == 0) {
        return std::nullopt;
    }
    const std::int64_t rva = image.directories[2].virtual_address;
    for (std::size_t i = 0; i < image.sections.size(); ++i) {
        const Section& section = image.sections[i];
        const std::int64_t start = section.virtual_address;
        if (start <= rva && rva < start + section_span(section)) {
            if (executable(section) || writable(section)) {
                return std::nullopt;
            }
            return i;
        }
    }
    return std::nullopt;
}

// resource_slack_entropy, pe_analyzer.py:324-341: the section's bytes that are not inside a
// resource data entry.
ResourceSlack resource_slack_of(const Image& image, const Section& section, std::span<const std::uint8_t> data) {
    const std::span<const std::uint8_t> raw = bytes_of(section.data, data);
    const std::int64_t raw_size = static_cast<std::int64_t>(raw.size());
    std::vector<std::pair<std::int64_t, std::int64_t>> covered;
    for (const ResourceData& entry : image.resource_data) {
        const std::int64_t relative = static_cast<std::int64_t>(entry.rva) - static_cast<std::int64_t>(section.virtual_address);
        const std::int64_t start = std::max<std::int64_t>(relative, 0);
        const std::int64_t end = std::min<std::int64_t>(relative + static_cast<std::int64_t>(entry.size), raw_size);
        if (start < end) {
            covered.emplace_back(start, end);
        }
    }
    std::sort(covered.begin(), covered.end());
    std::vector<std::uint8_t> slack;
    std::int64_t pos = 0;
    for (const auto& [start, end] : covered) {
        if (start > pos) {
            slack.insert(slack.end(), raw.begin() + static_cast<std::ptrdiff_t>(pos),
                         raw.begin() + static_cast<std::ptrdiff_t>(start));
        }
        pos = std::max(pos, end);
    }
    if (pos < raw_size) {
        slack.insert(slack.end(), raw.begin() + static_cast<std::ptrdiff_t>(pos), raw.end());
    }
    ResourceSlack out;
    out.size = slack.size();
    out.entropy = slack.empty() ? 0.0 : shannon_entropy(slack);
    return out;
}

}  // namespace

// section_at_rva, pe_analyzer.py:456-462
std::optional<std::size_t> section_at_rva(const Image& image, std::int64_t rva) {
    for (std::size_t i = 0; i < image.sections.size(); ++i) {
        const Section& section = image.sections[i];
        const std::int64_t start = section.virtual_address;
        if (start <= rva && rva < start + section_span(section)) {
            return i;
        }
    }
    return std::nullopt;
}

ImportAnalysis analyze_imports(const Image& image, const AnalysisOptions& options) {
    ImportAnalysis out;
    if (!image.parsed) {
        return out;
    }
    const bool d3 = options.d3_imports;
    // _get_imports, pe_analyzer.py:557-569; D-3: the fix branch's (delay imports, merged)
    out.imports = d3 ? stage1_imports(image) : reference_imports(image);

    NameSet all;
    for (const auto& [dll, names] : out.imports) {
        out.total_imports += names.size();
        for (const std::string& name : names) {
            all.insert(name);
        }
    }

    // get_api_chains, pe_analyzer.py:216-239
    if ((has(all, MIE_INTERNAL_STR("VirtualAllocEx")) || has(all, MIE_INTERNAL_STR("VirtualAlloc")) ||
         (d3 && has(all, MIE_INTERNAL_STR("NtAllocateVirtualMemory")))) &&
        (has(all, MIE_INTERNAL_STR("WriteProcessMemory")) || has(all, MIE_INTERNAL_STR("NtWriteVirtualMemory"))) &&
        (has(all, MIE_INTERNAL_STR("CreateRemoteThread")) || has(all, MIE_INTERNAL_STR("NtCreateThreadEx")) ||
         has(all, MIE_INTERNAL_STR("QueueUserAPC")) || (d3 && has(all, MIE_INTERNAL_STR("CreateRemoteThreadEx"))))) {
        out.api_chains.emplace_back(
            MIE_INTERNAL_STR("Process Injection Chain (VirtualAllocEx + WriteProcessMemory + Thread Creation)"));
    }
    static constexpr std::array<string_view, 2> direct_dropper{"URLDownloadToFileA", "URLDownloadToFileW"};
    static constexpr std::array<string_view, 4> download{"URLDownloadToFileA", "URLDownloadToFileW",
                                                         "InternetOpenA", "InternetOpenUrlA"};
    static constexpr std::array<string_view, 5> execute{"WinExec", "ShellExecuteA", "ShellExecuteW",
                                                        "CreateProcessA", "CreateProcessW"};
    if ((has_any(all, download) || (d3 && has_any(all, kDownloadD3))) && has_any(all, execute)) {
        // Under d2_import_precision, direct file-dropper APIs (URLDownloadToFile*), obsolete WinExec,
        // or compact stager/downloader binaries (<= 120 imports) remain a major api_chain (35 MEDIUM).
        // General-purpose WinHTTP/WinINet + CreateProcess/ShellExecute in large applications (> 120
        // imports, such as GUI installers/updaters) is recorded as a minor chain (15) so it still
        // elevates to MEDIUM+ with any corroborating signal without false-alarming on imports alone.
        const bool major_download =
            !options.d2_import_precision || has_any(all, direct_dropper) || has(all, "WinExec") ||
            out.total_imports <= 120;
        if (major_download) {
            out.api_chains.emplace_back("Remote Download & Exec Chain (Internet API + Execution)");
        } else {
            out.minor_api_chains.emplace_back("Remote Download & Exec Chain (Internet API + Execution)");
        }
    }
    static constexpr std::array<string_view, 2> hooks{"SetWindowsHookExA", "SetWindowsHookExW"};
    static constexpr std::array<string_view, 2> capture_parity{"GetAsyncKeyState", "GetForegroundWindow"};
    static constexpr std::array<string_view, 5> capture_stage1{"GetAsyncKeyState", "GetRawInputData",
                                                               "ToUnicode",        "ToUnicodeEx",
                                                               "ToAscii"};
    const bool has_capture =
        options.d2_import_precision ? has_any(all, capture_stage1) : has_any(all, capture_parity);
    if (has_any(all, hooks) && has_capture) {
        out.api_chains.emplace_back("System Hooking / Keylogging Chain (SetWindowsHookEx + Input Capture)");
    }

    // get_minor_api_chains, pe_analyzer.py:241-268
    const std::array<string_view, 2> alloc_or_protect{MIE_INTERNAL_STR("VirtualAlloc"), "VirtualProtect"};
    static constexpr std::array<string_view, 2> reg_set{"RegSetValueExA", "RegSetValueExW"};
    static constexpr std::array<string_view, 2> lookup{"LookupPrivilegeValueA", "LookupPrivilegeValueW"};
    if (has_any(all, load_lib_apis()) && has(all, "GetProcAddress")) {
        if (has_any(all, alloc_or_protect)) {
            out.minor_api_chains.emplace_back(
                MIE_INTERNAL_STR("Dynamic API Resolution Chain (LoadLibrary + GetProcAddress + VirtualAlloc/VirtualProtect)"));
        } else if (out.total_imports <= kTinyImportTable) {
            out.minor_api_chains.emplace_back("Dynamic API Resolution Chain (LoadLibrary + GetProcAddress, only " +
                                              std::to_string(out.total_imports) + " imports)");
        }
    }
    if (has_any(all, reg_set) && has_any(all, kExec)) {
        out.minor_api_chains.emplace_back("Persistence Chain (RegSetValueEx + process execution)");
    }
    if (has(all, "OpenProcessToken") && has(all, "AdjustTokenPrivileges")) {
        const std::string extra = has_any(all, lookup) ? " + LookupPrivilegeValue" : "";
        out.minor_api_chains.emplace_back("Privilege Adjustment Chain (OpenProcessToken + AdjustTokenPrivileges" +
                                          extra + ")");
    }
    if (has(all, MIE_INTERNAL_STR("IsDebuggerPresent")) && has_any(all, antidebug_extra_apis())) {
        out.minor_api_chains.emplace_back(
            MIE_INTERNAL_STR("Anti-Debug Chain (IsDebuggerPresent + a second anti-debug API)"));
    }

    // get_suspicious_imports, pe_analyzer.py:180-187: sorted(set(...))
    const auto& susp = suspicious_imports();
    const auto& susp_d3 = suspicious_imports_d3();
    for (const std::string& name : all) {  // a std::set iterates in sorted order
        if (in_list(susp, name) || (d3 && in_list(susp_d3, name))) {
            out.suspicious_imports.push_back(name);
        }
    }

    // scored_import_names, pe_analyzer.py:189-198: imported names that are in SUSPICIOUS_IMPORTS
    // or belong to a chain that was reported (matched by the start of its description).
    NameSet scored;
    for (const string_view name : susp) {
        scored.insert(std::string(name));
    }
    if (d3) {
        for (const string_view name : susp_d3) {
            scored.insert(std::string(name));
        }
    }
    std::vector<std::string> reported = out.api_chains;
    reported.insert(reported.end(), out.minor_api_chains.begin(), out.minor_api_chains.end());
    for (const std::string& chain : reported) {
        for (const ChainApis& entry : chain_apis(d3, options.d2_import_precision)) {
            if (starts_with(chain, entry.prefix)) {
                for (const string_view api : entry.apis) {
                    scored.insert(std::string(api));
                }
            }
        }
    }
    for (const std::string& name : all) {
        if (has(scored, name)) {
            out.scored_import_names.push_back(name);
        }
    }
    return out;
}

Analysis analyze(const Image& image, std::span<const std::uint8_t> data,
                 const std::vector<std::string>& packer_rules, const AnalysisOptions& options) {
    Analysis out;
    out.valid = image.parsed;
    if (!image.parsed) {
        return out;
    }
    const std::size_t count = image.sections.size();

    for (const Section& section : image.sections) {
        out.section_names.push_back(section.name);
        out.section_permissions.push_back(permissions_of(section));
        const std::span<const std::uint8_t> bytes = bytes_of(section.data, data);
        out.section_entropy.push_back(bytes.empty() ? 0.0 : shannon_entropy(bytes));  // pefile get_entropy
    }

    out.imports = analyze_imports(image, options);

    // scored_import_name_spans, pe_analyzer.py:200-214: over EVERY import descriptor pefile
    // listed (not the dictionary of _get_imports), the name strings of scored imports.
    {
        const NameSet scored(out.imports.scored_import_names.begin(), out.imports.scored_import_names.end());
        std::set<std::pair<std::uint64_t, std::uint64_t>> spans;
        std::vector<const ImportLibrary*> libraries;
        for (const ImportLibrary& library : image.imports) libraries.push_back(&library);
        if (options.d3_imports) {  // D-3: the fix branch's spans cover the delay imports too
            for (const ImportLibrary& library : image.delay_imports) libraries.push_back(&library);
        }
        for (const ImportLibrary* library : libraries) {
            for (const ImportSymbol& symbol : library->symbols) {
                if (symbol.name.empty() || !symbol.has_name_offset) {
                    continue;
                }
                if (has(scored, symbol.name)) {
                    spans.emplace(symbol.name_offset, symbol.name_offset + symbol.name.size());
                }
            }
        }
        for (const auto& [begin, end] : spans) {
            out.scored_import_name_spans.push_back(Range{begin, end});
        }
    }

    // get_packer_sections, pe_analyzer.py:519-526. Lower-casing is ASCII only here; no
    // non-ASCII character lower-cases to a name of the list within the eight bytes of a
    // section name.
    const auto& packers = packer_sections();
    for (const Section& section : image.sections) {
        if (in_list(packers, ascii_lower(section.name))) {
            out.packer_sections.push_back(section.name);
        }
    }

    // confirmed_upx_sections, pe_analyzer.py:494-517
    if (std::find(packer_rules.begin(), packer_rules.end(), "Packer_UPX") != packer_rules.end() &&
        section_names_clean(image)) {
        std::optional<std::size_t> i0;
        std::optional<std::size_t> i1;
        const string_view upx0_name = MIE_INTERNAL_STR("UPX0");
        const string_view upx1_name = MIE_INTERNAL_STR("UPX1");
        for (std::size_t i = 0; i < count; ++i) {  // a later section of the same name wins, as in the dict
            if (image.sections[i].name == upx0_name) i0 = i;
            if (image.sections[i].name == upx1_name) i1 = i;
        }
        if (i0 && i1) {
            const Section& upx0 = image.sections[*i0];
            const Section& upx1 = image.sections[*i1];
            const bool layout = upx0.raw_size == 0 && upx0.virtual_size != 0 && upx1.raw_size != 0 &&
                                executable(upx0) && executable(upx1);
            if (layout && section_at_rva(image, static_cast<std::int64_t>(image.entry_point)) == i1) {
                out.confirmed_upx_sections = {*i0, *i1};
                std::sort(out.confirmed_upx_sections.begin(), out.confirmed_upx_sections.end());
            }
        }
    }

    // has_tls_callbacks and tls_callback_section, pe_analyzer.py:433-478
    out.tls_callbacks = image.tls.has_callbacks;
    if (out.tls_callbacks && image.tls.first_readable && image.tls.first_callback >= image.image_base) {
        // first - ImageBase; a negative difference names no section
        const std::uint64_t rva = image.tls.first_callback - image.image_base;
        if (rva <= 0x7FFFFFFFFFFFFFFFull) {
            out.tls_callback_section = section_at_rva(image, static_cast<std::int64_t>(rva));
        }
    }

    // _check_anomalies, pe_analyzer.py:605-639
    out.resource_section = resource_section_of(image);
    for (std::size_t i = 0; i < count; ++i) {
        const Section& section = image.sections[i];
        if (out.resource_section && *out.resource_section == i) {
            out.resource_slack = resource_slack_of(image, section, data);
            if (out.resource_slack.size >= kMinResourceSlackBytes && out.resource_slack.entropy > kSectionHighEntropy) {
                out.warnings.push_back("Section " + section.name +
                                       " has very high entropy outside its resource data entries");
            }
        } else if (out.section_entropy[i] > kSectionHighEntropy) {
            out.high_entropy_sections.push_back(i);
            out.warnings.push_back("Section " + section.name + " has very high entropy (packed/encrypted?)");
        }
        if (writable(section) && executable(section)) {
            out.wx_sections.push_back(i);
        }
    }
    if (!out.wx_sections.empty()) {
        // ", ".join(names): a separator between every two names, also when a name is empty
        // (a section with an empty name gives ", UPX1", as in the reference).
        std::string names;
        bool first = true;
        for (const std::size_t index : out.wx_sections) {
            if (!first) {
                names += ", ";
            }
            first = false;
            names += image.sections[index].name;
        }
        out.warnings.push_back("Writable and executable section(s): " + names);
    }
    // D-4 (F-10, the fix branch's _check_anomalies): not for a DLL, whose entry point may be zero.
    const bool dll = (image.characteristics & 0x2000) != 0;
    if (image.entry_point == 0 && !(options.d4_no_dll_zero_entry && dll)) {
        out.warnings.emplace_back("Entry point is zero");
    }
    if (out.tls_callbacks) {
        out.warnings.emplace_back("PE uses TLS Callbacks to execute code before main entry point");
    }
    // pe_analyzer.py:636-638, the overlay warning: never produced in parity (D-14 below).
    if (options.d14_overlay && image.overlay_start && data.size() > *image.overlay_start) {
        out.overlay.present = true;
        out.overlay.size = data.size() - *image.overlay_start;
        if (out.overlay.size > kOverlayWarningBytes) {
            out.warnings.push_back("Significant PE overlay data detected (" +
                                   std::to_string(out.overlay.size / (1024 * 1024)) +
                                   " MB appended past last section)");
        }
    }

    // parse_certificate_table, pe_analyzer.py:343-403 (computed by the reader)
    out.certificate_present = image.certificates.present;
    out.certificate_valid = image.certificates.valid;
    out.certificate_problems = image.certificates.problems;

    // D-14 (design, section 7c), PARITY behaviour: get_overlay_info (pe_analyzer.py:270-282) and
    // get_overlay_entropy (:405-431) call pefile's PE.get_overlay_data_offset(), which pefile
    // 2024.8.26 does not have; the AttributeError is swallowed. The reference therefore reports
    // "no overlay" and an overlay entropy of size 0 for EVERY file. Reproduced as is; real
    // overlay detection belongs to the stage 1 profile and is measured on its own.
    //
    // D-14 (stage 1): get_overlay_entropy as the reference meant it. The pieces from the overlay
    // start to the end of the file; a VALID certificate table at or after the start is cut out,
    // only the spans its DER lengths declare; the entropy is taken over at most
    // MAX_OVERLAY_ENTROPY_BYTES of what is left and rounded to 4 places. D-12 narrows "valid" to
    // "verified" (options.d12_verified_certificate_only).
    if (!options.d14_overlay || !image.overlay_start) {
        return out;
    }
    const std::uint64_t start = *image.overlay_start;
    const std::uint64_t end = data.size();
    std::vector<std::pair<std::uint64_t, std::uint64_t>> pieces{{start, end}};
    const bool may_cut = !options.d12_verified_certificate_only || options.certificate_verified;  // D-12
    if (image.certificates.valid && image.certificates.offset >= start && may_cut) {
        pieces.clear();
        std::uint64_t pos = start;
        for (const Range& span : image.certificates.spans) {
            pieces.emplace_back(pos, span.begin);
            pos = std::min<std::uint64_t>(span.end, end);
            // A valid table lies inside the file, so pos >= span.begin; guarded all the same.
            out.overlay_entropy.certificate_excluded += pos > span.begin ? pos - span.begin : 0;
        }
        pieces.emplace_back(pos, end);
    }
    std::vector<std::uint8_t> blob;
    for (const auto& [a, b] : pieces) {
        if (b <= a) continue;
        out.overlay_entropy.size += b - a;
        const std::uint64_t room = kMaxOverlayEntropyBytes - std::min<std::uint64_t>(blob.size(), kMaxOverlayEntropyBytes);
        const std::uint64_t take = std::min<std::uint64_t>(b - a, room);
        blob.insert(blob.end(), data.begin() + static_cast<std::ptrdiff_t>(a),
                    data.begin() + static_cast<std::ptrdiff_t>(a + take));
    }
    out.overlay_entropy.entropy = blob.empty() ? 0.0 : round4(shannon_entropy(blob));
    return out;
}

}  // namespace mie::pe
