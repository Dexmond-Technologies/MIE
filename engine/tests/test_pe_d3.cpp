// D-3 (design F-7, F-8, F-9; the fix branch 79561d1): delay imports read, a DLL listed twice merged
// and de-duplicated, and the fix branch's API names. Fed hand-made images (no file, no parser), so
// each difference is shown on its own, with the parity behaviour beside it.
#include <algorithm>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/pe.hpp"
#include "mie/pe_analysis.hpp"

namespace {

mie::pe::ImportLibrary library(const std::string& dll, const std::vector<std::string>& names) {
    mie::pe::ImportLibrary out;
    out.dll = dll;
    for (const std::string& name : names) {
        mie::pe::ImportSymbol symbol;
        symbol.name = name;
        out.symbols.push_back(symbol);
    }
    return out;
}

mie::pe::Image image(std::vector<mie::pe::ImportLibrary> imports, std::vector<mie::pe::ImportLibrary> delay = {}) {
    mie::pe::Image out;
    out.parsed = true;
    out.imports = std::move(imports);
    out.delay_imports = std::move(delay);
    out.has_imports = !out.imports.empty();
    out.has_delay_imports = !out.delay_imports.empty();
    return out;
}

bool has_chain(const std::vector<std::string>& chains, const std::string& prefix) {
    return std::any_of(chains.begin(), chains.end(), [&](const std::string& c) { return c.rfind(prefix, 0) == 0; });
}

const mie::pe::AnalysisOptions kParity{};
const mie::pe::AnalysisOptions kStage1{true};

}  // namespace

TEST_CASE("D-3 F-8: the injection chain in DELAY imports is seen in stage 1 only", "[pe]") {
    const auto img = image({}, {library("kernel32.dll", {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"})});
    REQUIRE_FALSE(has_chain(mie::pe::analyze_imports(img, kParity).api_chains, "Process Injection Chain"));
    const auto stage1 = mie::pe::analyze_imports(img, kStage1);
    REQUIRE(has_chain(stage1.api_chains, "Process Injection Chain"));
    REQUIRE(stage1.total_imports == 3);
}

TEST_CASE("D-3 F-7: NtAllocateVirtualMemory and CreateRemoteThreadEx complete the injection chain", "[pe]") {
    const auto img = image({library("ntdll.dll", {"NtAllocateVirtualMemory", "WriteProcessMemory", "CreateRemoteThreadEx"})});
    REQUIRE_FALSE(has_chain(mie::pe::analyze_imports(img, kParity).api_chains, "Process Injection Chain"));
    const auto stage1 = mie::pe::analyze_imports(img, kStage1);
    REQUIRE(has_chain(stage1.api_chains, "Process Injection Chain"));
    REQUIRE(std::find(stage1.suspicious_imports.begin(), stage1.suspicious_imports.end(), "NtAllocateVirtualMemory") !=
            stage1.suspicious_imports.end());
}

TEST_CASE("D-3 F-7: the W and WinHTTP internet APIs complete the download chain", "[pe]") {
    for (const std::string api : {"InternetOpenW", "InternetOpenUrlW", "WinHttpOpen", "WinHttpSendRequest"}) {
        INFO(api);
        const auto img = image({library("x.dll", {api, "WinExec"})});
        REQUIRE_FALSE(has_chain(mie::pe::analyze_imports(img, kParity).api_chains, "Remote Download & Exec Chain"));
        const auto stage1 = mie::pe::analyze_imports(img, kStage1);
        REQUIRE(has_chain(stage1.api_chains, "Remote Download & Exec Chain"));
        REQUIRE(std::find(stage1.scored_import_names.begin(), stage1.scored_import_names.end(), api) !=
                stage1.scored_import_names.end());
    }
}

TEST_CASE("D-3 F-9: a DLL listed twice is merged in stage 1; parity keeps only its last list", "[pe]") {
    const auto img = image({library("kernel32.dll", {"LoadLibraryA", "GetProcAddress"}),
                            library("kernel32.dll", {"VirtualAlloc", "GetProcAddress"})});
    const auto parity = mie::pe::analyze_imports(img, kParity);
    REQUIRE(parity.imports.size() == 1);
    REQUIRE(parity.imports[0].second == std::vector<std::string>{"VirtualAlloc", "GetProcAddress"});
    REQUIRE_FALSE(has_chain(parity.minor_api_chains, "Dynamic API Resolution Chain"));  // LoadLibraryA was overwritten
    const auto stage1 = mie::pe::analyze_imports(img, kStage1);
    REQUIRE(stage1.imports.size() == 1);
    REQUIRE(stage1.imports[0].second == std::vector<std::string>{"LoadLibraryA", "GetProcAddress", "VirtualAlloc"});
    REQUIRE(stage1.total_imports == 3);  // GetProcAddress once
    REQUIRE(has_chain(stage1.minor_api_chains, "Dynamic API Resolution Chain"));
}

TEST_CASE("D-3: the parity view of these images equals the reference's view (no change without the switch)", "[pe]") {
    const auto img = image({library("a.dll", {"x", "y"})}, {library("b.dll", {"VirtualAllocEx"})});
    REQUIRE(mie::pe::analyze_imports(img, kParity).imports == mie::pe::reference_imports(img));
    REQUIRE(mie::pe::analyze_imports(img, kStage1).imports == mie::pe::stage1_imports(img));
    REQUIRE(mie::pe::stage1_imports(img).size() == 2);
}

// ---- D-4 (F-10): no "entry point is zero" anomaly for a DLL --------------------------------------

namespace {

bool warns_zero_entry(std::uint16_t characteristics, bool d4) {
    mie::pe::Image img;
    img.parsed = true;
    img.entry_point = 0;
    img.characteristics = characteristics;
    mie::pe::AnalysisOptions options;
    options.d4_no_dll_zero_entry = d4;
    const auto analysis = mie::pe::analyze(img, {}, {}, options);
    return std::find(analysis.warnings.begin(), analysis.warnings.end(), "Entry point is zero") != analysis.warnings.end();
}

}  // namespace

TEST_CASE("D-4 F-10: a DLL with entry point zero is reported in parity only; an EXE in both", "[pe]") {
    REQUIRE(warns_zero_entry(0x2002, false));        // DLL, parity
    REQUIRE_FALSE(warns_zero_entry(0x2002, true));   // DLL, stage 1
    REQUIRE(warns_zero_entry(0x0002, false));        // EXE, parity
    REQUIRE(warns_zero_entry(0x0002, true));         // EXE, stage 1
}
