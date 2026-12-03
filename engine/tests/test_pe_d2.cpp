// Regression tests for D-2 import precision and internal detection literal encoding:
// - Legitimate installer/uninstaller (Inno Setup / Win32 GUI) imports: SetWindowsHookExW +
//   GetForegroundWindow does not trigger System Hooking / Keylogging Chain in stage 1, and
//   routine minor import chains alone cap at 25 (SUSPICIOUS LOW) instead of 35 (MEDIUM).
// - Suspicious unsigned installer: routine imports + any corroborating indicator reaches MEDIUM+.
// - Genuine keylogger (SetWindowsHookEx + GetAsyncKeyState / GetKeyboardState / GetRawInputData /
//   ToUnicode) and process injector (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)
//   still fire major api_chain (35, MEDIUM) and stack to MALICIOUS.
// - Compile-time encoded internal literals still detect all string indicators identically.
#include <algorithm>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/pe.hpp"
#include "mie/pe_analysis.hpp"
#include "mie/scoring.hpp"
#include "mie/strings.hpp"

namespace {

mie::pe::Image image_with_imports(const std::vector<std::pair<std::string, std::vector<std::string>>>& libs) {
    mie::pe::Image img;
    img.parsed = true;
    for (const auto& [dll, names] : libs) {
        mie::pe::ImportLibrary lib;
        lib.dll = dll;
        for (const std::string& name : names) {
            mie::pe::ImportSymbol sym;
            sym.name = name;
            lib.symbols.push_back(std::move(sym));
        }
        img.imports.push_back(std::move(lib));
    }
    return img;
}

mie::ScoringTable load_table(const char* path) {
    std::ifstream in(path, std::ios::binary);
    REQUIRE(in.good());
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    mie::ScoringTable t;
    std::string error;
    const bool ok = mie::load_scoring_table(text, t, error);
    INFO(error);
    REQUIRE(ok);
    return t;
}

bool has_chain_prefix(const std::vector<std::string>& chains, const std::string& prefix) {
    return std::any_of(chains.begin(), chains.end(),
                       [&](const std::string& c) { return c.rfind(prefix, 0) == 0; });
}

void score_imports(mie::Scorer& scorer, const mie::pe::ImportAnalysis& imports) {
    for (const std::string& chain : imports.api_chains) {
        scorer.add_finding("api_chain", "Behavioral API Chain detected: " + chain);
    }
    for (const std::string& chain : imports.minor_api_chains) {
        const std::string cat =
            chain.rfind("Dynamic API Resolution", 0) == 0 ? "dynamic_resolution_chain" : "api_chain_minor";
        scorer.add_finding(cat, "Behavioral API Chain detected: " + chain);
    }
    if (!imports.suspicious_imports.empty()) {
        scorer.add_finding("suspicious_import", "Suspicious API imports");
    }
}

}  // namespace

mie::pe::AnalysisOptions stage1_d2_options() {
    mie::pe::AnalysisOptions o;
    o.d2_import_precision = true;
    return o;
}

TEST_CASE("D-2 import precision: legitimate Inno Setup uninstaller stays LOW while parity keeps reference", "[pe][d2]") {
    const mie::pe::Image uninstaller = image_with_imports({
        {"user32.dll", {"SetWindowsHookExW", "GetForegroundWindow", "GetKeyState", "GetKeyboardState", "MessageBoxW"}},
        {"kernel32.dll", {"LoadLibraryW", "GetProcAddress", "VirtualAlloc", "VirtualProtect", "CreateProcessW"}},
        {"advapi32.dll", {"RegSetValueExW", "OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValueW"}},
        {"shell32.dll", {"ShellExecuteW"}},
    });

    // Parity preserves the reference's SetWindowsHookEx + GetForegroundWindow chain.
    const mie::pe::ImportAnalysis parity_imp = mie::pe::analyze_imports(uninstaller, mie::pe::AnalysisOptions{});
    REQUIRE(has_chain_prefix(parity_imp.api_chains, "System Hooking / Keylogging Chain"));
    const mie::ScoringTable parity_tbl = load_table(MIE_SCORING_TABLE_FILE);
    mie::Scorer parity_scorer(parity_tbl);
    score_imports(parity_scorer, parity_imp);
    REQUIRE(parity_scorer.score() == 35);
    REQUIRE(parity_scorer.verdict() == "SUSPICIOUS (MEDIUM)");

    // Stage 1: GetForegroundWindow alone is standard GUI code, not keylogging, and routine minor
    // import chains alone cap at 25 (SUSPICIOUS LOW).
    const mie::pe::ImportAnalysis s1_imp = mie::pe::analyze_imports(uninstaller, stage1_d2_options());
    REQUIRE_FALSE(has_chain_prefix(s1_imp.api_chains, "System Hooking / Keylogging Chain"));
    REQUIRE(s1_imp.api_chains.empty());
    REQUIRE(s1_imp.minor_api_chains.size() == 3);
    const mie::ScoringTable s1_tbl = load_table(MIE_STAGE1_TABLE_FILE);
    mie::Scorer s1_scorer(s1_tbl);
    score_imports(s1_scorer, s1_imp);
    REQUIRE(s1_scorer.score() == 25);
    REQUIRE(s1_scorer.verdict() == "SUSPICIOUS (LOW)");
}

TEST_CASE("D-2 import precision: suspicious unsigned installer with corroborating indicator reaches MEDIUM+", "[pe][d2]") {
    const mie::pe::Image installer = image_with_imports({
        {"user32.dll", {"SetWindowsHookExW", "GetForegroundWindow"}},
        {"kernel32.dll", {"LoadLibraryW", "GetProcAddress", "VirtualAlloc", "CreateProcessW"}},
        {"advapi32.dll", {"RegSetValueExW", "OpenProcessToken", "AdjustTokenPrivileges"}},
    });
    const mie::pe::ImportAnalysis s1_imp = mie::pe::analyze_imports(installer, stage1_d2_options());
    const mie::ScoringTable s1_tbl = load_table(MIE_STAGE1_TABLE_FILE);

    // Routine installer imports (25) + suspicious PowerShell string (5) => 30 (MEDIUM).
    {
        mie::Scorer scorer(s1_tbl);
        score_imports(scorer, s1_imp);
        scorer.add_finding("suspicious_string", "Suspicious strings (powershell)");
        REQUIRE(scorer.score() == 30);
        REQUIRE(scorer.verdict() == "SUSPICIOUS (MEDIUM)");
    }
    // Routine installer imports (25) + packer (15) + obfuscated script (25) + suspicious_string (5) => 70 (MALICIOUS).
    {
        mie::Scorer scorer(s1_tbl);
        score_imports(scorer, s1_imp);
        scorer.add_finding("packer_detected", "Packer detected: UPX");
        scorer.add_finding("obfuscated_script", "Obfuscated script pattern detected");
        scorer.add_finding("suspicious_string", "Suspicious strings (powershell)");
        REQUIRE(scorer.score() == 70);
        REQUIRE(scorer.verdict() == "MALICIOUS");
    }
}

TEST_CASE("D-2 import precision: real keylogger and process injector still trigger major api_chain (35 MEDIUM)", "[pe][d2]") {
    const mie::ScoringTable s1_tbl = load_table(MIE_STAGE1_TABLE_FILE);

    for (const char* key_api : {"GetAsyncKeyState", "GetRawInputData", "ToUnicode", "ToUnicodeEx", "ToAscii"}) {
        const mie::pe::Image keylogger = image_with_imports({
            {"user32.dll", {"SetWindowsHookExW", key_api}},
        });
        const mie::pe::ImportAnalysis imp = mie::pe::analyze_imports(keylogger, stage1_d2_options());
        INFO("key_api=" << key_api);
        REQUIRE(has_chain_prefix(imp.api_chains, "System Hooking / Keylogging Chain"));
        mie::Scorer scorer(s1_tbl);
        score_imports(scorer, imp);
        REQUIRE(scorer.score() == 35);
        REQUIRE(scorer.verdict() == "SUSPICIOUS (MEDIUM)");
    }

    const mie::pe::Image injector = image_with_imports({
        {"kernel32.dll", {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}},
    });
    const mie::pe::ImportAnalysis inj_imp = mie::pe::analyze_imports(injector, stage1_d2_options());
    REQUIRE(has_chain_prefix(inj_imp.api_chains, "Process Injection Chain"));
    mie::Scorer inj_scorer(s1_tbl);
    score_imports(inj_scorer, inj_imp);
    REQUIRE(inj_scorer.score() == 35);
    REQUIRE(inj_scorer.verdict() == "SUSPICIOUS (MEDIUM)");
}

TEST_CASE("D-3 + D-2 import precision: download-exec distinguishes droppers from large GUI installers", "[pe][d2][d3]") {
    mie::pe::AnalysisOptions opts;
    opts.d3_imports = true;
    opts.d2_import_precision = true;

    std::vector<std::string> gui_filler;
    for (int i = 0; i < 150; ++i) {
        gui_filler.push_back("GuiHelper" + std::to_string(i));
    }
    const mie::ScoringTable s1_tbl = load_table(MIE_STAGE1_TABLE_FILE);

    // Large GUI installer with WinHttpOpen + CreateProcessW: minor chain only, stays LOW (<= 25) alone.
    {
        auto img = image_with_imports({
            {"winhttp.dll", {"WinHttpOpen", "WinHttpSendRequest"}},
            {"kernel32.dll", {"CreateProcessW", "LoadLibraryW", "GetProcAddress", "VirtualAlloc"}},
            {"user32.dll", gui_filler},
        });
        const auto imp = mie::pe::analyze_imports(img, opts);
        REQUIRE(imp.api_chains.empty());
        REQUIRE(has_chain_prefix(imp.minor_api_chains, "Remote Download & Exec Chain"));
        mie::Scorer scorer(s1_tbl);
        score_imports(scorer, imp);
        REQUIRE(scorer.score() == 25);
        REQUIRE(scorer.verdict() == "SUSPICIOUS (LOW)");
    }
    // Compact downloader stub (<= 120 imports) with WinHttpOpen + CreateProcessW: still major api_chain (35 MEDIUM).
    {
        auto img = image_with_imports({
            {"winhttp.dll", {"WinHttpOpen", "WinHttpSendRequest"}},
            {"kernel32.dll", {"CreateProcessW"}},
        });
        const auto imp = mie::pe::analyze_imports(img, opts);
        REQUIRE(has_chain_prefix(imp.api_chains, "Remote Download & Exec Chain"));
    }
    // Direct URLDownloadToFileW + CreateProcessW even in a large binary: still major api_chain (35 MEDIUM).
    {
        auto img = image_with_imports({
            {"urlmon.dll", {"URLDownloadToFileW"}},
            {"kernel32.dll", {"CreateProcessW"}},
            {"user32.dll", gui_filler},
        });
        const auto imp = mie::pe::analyze_imports(img, opts);
        REQUIRE(has_chain_prefix(imp.api_chains, "Remote Download & Exec Chain"));
    }
    // WinHttpOpen + obsolete WinExec even in a large binary: still major api_chain (35 MEDIUM).
    {
        auto img = image_with_imports({
            {"winhttp.dll", {"WinHttpOpen"}},
            {"kernel32.dll", {"WinExec"}},
            {"user32.dll", gui_filler},
        });
        const auto imp = mie::pe::analyze_imports(img, opts);
        REQUIRE(has_chain_prefix(imp.api_chains, "Remote Download & Exec Chain"));
    }
}

TEST_CASE("Encoded internal string indicators detect genuine malicious indicators identically", "[strings][d2]") {
    const auto scan_text = [](const std::string& s, bool fixed_b64 = true) {
        const std::vector<std::uint8_t> bytes(s.begin(), s.end());
        return mie::strings::scan(bytes, {}, mie::strings::ScanOptions{fixed_b64});
    };
    REQUIRE(scan_text("cmd /c PowerShell -enc AAAA").powershell);
    REQUIRE(scan_text("use VirtualAllocEx and WriteProcessMemory").suspicious_api);
    REQUIRE(scan_text("IEX (New-Object Net.Webclient)").obfuscated_script);
    REQUIRE(scan_text("Invoke-Expression ([System.Convert]::FromBase64String($x))").obfuscated_script);
    REQUIRE(scan_text("payload=TVqQAAMAAAAEAAAAABCDEFGHIJKLMNOPQRSTUVWXYZ").b64_executable);
    REQUIRE_FALSE(scan_text("plain benign diagnostic log message").powershell);
    REQUIRE_FALSE(scan_text("plain benign diagnostic log message").suspicious_api);
    REQUIRE_FALSE(scan_text("plain benign diagnostic log message").obfuscated_script);
}
