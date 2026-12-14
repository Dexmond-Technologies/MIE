cmake_minimum_required(VERSION 3.24)
project(mie_engine VERSION 1.1.1 LANGUAGES CXX)

# Builds happen in CI only (GitHub Actions, Windows and Ubuntu runners).

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(MIE_BUILD_TESTS "Build the unit tests and register the CI tests" ON)
option(MIE_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (GCC/Clang)" OFF)
option(MIE_FUZZ_ONLY "Build only the fuzz targets (Clang, libFuzzer)" OFF)
option(MIE_WITH_RULES "Build the rules engine (YARA 4.6.0 from engine/vcpkg-ports, manifest feature 'rules')" OFF)
option(WITH_UI "Build the Qt 6 desktop window and tray (mie-ui)" OFF)
set(MIE_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." CACHE PATH "Repository root (holds the Python reference)")

if(MSVC)
  add_compile_options(/W4 /WX /permissive- /utf-8)
  add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

if(MIE_SANITIZE AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(nlohmann_json CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)

# Decompression for the zip and tar readers (also needed by their fuzz targets).
find_package(ZLIB REQUIRED)
find_package(BZip2 REQUIRED)
find_package(LibLZMA REQUIRED)
set(MIE_ARCHIVE_SOURCES
  src/archive/archive.cpp
  src/archive/codec.cpp
  src/archive/zip_reader.cpp
  src/archive/tar_reader.cpp)

# ---- the shipped data, pinned by SHA-256 at configure time (mie/data_pins.hpp) -------
# The scoring table, the reputation list (reputation option A, B-4588) and the rule files the
# rules engine loads (top-level *.yar / *.yara, not auto_generated.yar). A changed file is
# re-read on the next build (CMAKE_CONFIGURE_DEPENDS). generated/data_pins.json carries the
# same table, with each file's place in the repository, for engine/packaging/stage.py.
# Forward slashes: the Windows CI passes the workspace with backslashes, and the path also goes
# into a C string (MIE_REPO_ROOT_DIR, tests).
file(TO_CMAKE_PATH "${MIE_REPO_ROOT}" MIE_REPO_ROOT_SLASHES)
set(MIE_DATA_PIN_LINES "")
set(MIE_DATA_PIN_JSON "")
macro(mie_pin_data name source_relative)
  file(SHA256 "${MIE_REPO_ROOT_SLASHES}/${source_relative}" mie_pin_digest)
  string(APPEND MIE_DATA_PIN_LINES "    {\"${name}\", \"${mie_pin_digest}\"},\n")
  if(NOT MIE_DATA_PIN_JSON STREQUAL "")
    string(APPEND MIE_DATA_PIN_JSON ",\n")
  endif()
  string(APPEND MIE_DATA_PIN_JSON
         "  {\"path\": \"${name}\", \"sha256\": \"${mie_pin_digest}\", \"source\": \"${source_relative}\"}")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${MIE_REPO_ROOT_SLASHES}/${source_relative}")
endmacro()
# What ships is the STAGE 1 profile (design 7b; the parity profile never ships): its table and
# its own rule folder. The parity tests keep reading engine/data/scoring.reference.json and rules/.
set(MIE_SHIPPED_TABLE "engine/data/scoring.stage1.json")
set(MIE_SHIPPED_RULES "engine/data/rules-stage1")
mie_pin_data("scoring.json" "${MIE_SHIPPED_TABLE}")
mie_pin_data("reputation.json" "data/reputation.json")
# The publisher cap's trust data (owner B-4721: the reference's list UNCHANGED; r-01's order step 1a).
mie_pin_data("trusted_publishers.json" "config/trusted_publishers.json")
mie_pin_data("trust/authenticode_roots.pem" "trust/authenticode_roots.pem")
# The pinned rule files must be exactly what rules::collect_rule_sources loads (S3-C1). It also
# loads files BELOW the top level (any folder except one named "proposed"), and of two files
# with one name space it keeps one. Neither is pinned here, so either stops the configuration
# instead of leaving a loaded rule file out of the release. Checked on both rule folders.
foreach(mie_rule_dir IN ITEMS "rules" "${MIE_SHIPPED_RULES}")
  file(GLOB mie_top RELATIVE "${MIE_REPO_ROOT_SLASHES}/${mie_rule_dir}" CONFIGURE_DEPENDS
       "${MIE_REPO_ROOT_SLASHES}/${mie_rule_dir}/*.yar" "${MIE_REPO_ROOT_SLASHES}/${mie_rule_dir}/*.yara")
  list(REMOVE_ITEM mie_top "auto_generated.yar")
  if(NOT mie_top)
    message(FATAL_ERROR "no rule file under ${MIE_REPO_ROOT_SLASHES}/${mie_rule_dir}")
  endif()
  file(GLOB_RECURSE mie_all RELATIVE "${MIE_REPO_ROOT_SLASHES}/${mie_rule_dir}" CONFIGURE_DEPENDS
       "${MIE_REPO_ROOT_SLASHES}/${mie_rule_dir}/*.yar" "${MIE_REPO_ROOT_SLASHES}/${mie_rule_dir}/*.yara")
  foreach(mie_rule IN LISTS mie_all)
    if(mie_rule MATCHES "/" AND NOT mie_rule MATCHES "(^|/)proposed/")
      message(FATAL_ERROR "${mie_rule_dir}/${mie_rule}: the rules engine would load this file, but the release "
                          "pins only top-level rule files; move it to the top level or into proposed/")
    endif()
  endforeach()
  foreach(mie_rule IN LISTS mie_top)
    if(mie_rule MATCHES "\\.yara$")
      string(REGEX REPLACE "\\.yara$" ".yar" mie_twin "${mie_rule}")
      if(mie_twin IN_LIST mie_top)
        message(FATAL_ERROR "${mie_rule_dir}/${mie_rule} and ${mie_rule_dir}/${mie_twin} share one name space; "
                            "the rules engine keeps only one of them")
      endif()
    endif()
  endforeach()
endforeach()
file(GLOB MIE_RULE_FILES RELATIVE "${MIE_REPO_ROOT_SLASHES}/${MIE_SHIPPED_RULES}" CONFIGURE_DEPENDS
     "${MIE_REPO_ROOT_SLASHES}/${MIE_SHIPPED_RULES}/*.yar" "${MIE_REPO_ROOT_SLASHES}/${MIE_SHIPPED_RULES}/*.yara")
list(SORT MIE_RULE_FILES)
list(REMOVE_ITEM MIE_RULE_FILES "auto_generated.yar")
foreach(mie_rule IN LISTS MIE_RULE_FILES)
  mie_pin_data("rules/${mie_rule}" "${MIE_SHIPPED_RULES}/${mie_rule}")
endforeach()
configure_file(src/core/data_pins.inc.in "${CMAKE_CURRENT_BINARY_DIR}/generated/data_pins.inc" @ONLY)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/generated/data_pins.json" "[\n${MIE_DATA_PIN_JSON}\n]\n")

# ---- fuzz-only build: the channel frame decoder under libFuzzer -------------------
if(MIE_FUZZ_ONLY)
  add_executable(fuzz_frame fuzz/fuzz_frame.cpp src/channel/frame.cpp)
  target_include_directories(fuzz_frame PRIVATE include)
  target_link_libraries(fuzz_frame PRIVATE nlohmann_json::nlohmann_json)
  target_compile_options(fuzz_frame PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -g)
  target_link_options(fuzz_frame PRIVATE -fsanitize=fuzzer,address,undefined)

  add_executable(fuzz_signature fuzz/fuzz_signature.cpp src/signature/authenticode.cpp src/signature/second_check.cpp src/signature/policy.cpp
    src/signature/measure.cpp)
  target_include_directories(fuzz_signature PRIVATE include)
  target_link_libraries(fuzz_signature PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json)
  target_compile_options(fuzz_signature PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -g)
  target_link_options(fuzz_signature PRIVATE -fsanitize=fuzzer,address,undefined)

  foreach(target fuzz_zip fuzz_tar)
    add_executable(${target} fuzz/${target}.cpp ${MIE_ARCHIVE_SOURCES})
    target_include_directories(${target} PRIVATE include)
    target_link_libraries(${target} PRIVATE ZLIB::ZLIB BZip2::BZip2 LibLZMA::LibLZMA)
    target_compile_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -g)
    target_link_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined)
  endforeach()

  add_executable(fuzz_pe fuzz/fuzz_pe.cpp src/pe/pe_reader.cpp)
  target_include_directories(fuzz_pe PRIVATE include)
  target_compile_options(fuzz_pe PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -g)
  target_link_options(fuzz_pe PRIVATE -fsanitize=fuzzer,address,undefined)

  add_executable(fuzz_elf fuzz/fuzz_elf.cpp src/elf/elf_reader.cpp src/core/entropy.cpp)
  target_include_directories(fuzz_elf PRIVATE include)
  target_compile_options(fuzz_elf PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -g)
  target_link_options(fuzz_elf PRIVATE -fsanitize=fuzzer,address,undefined)

  # The rules engine over untrusted bytes, with the release's pinned rule files, against a libyara built
  # from the pinned source and instrumented like this target (engine/tools/build_libyara.sh fuzz). Built
  # only when that library's prefix is given.
  set(MIE_FUZZ_YARA_PREFIX "" CACHE PATH "Prefix of the instrumented static libyara (build_libyara.sh fuzz)")
  if(MIE_FUZZ_YARA_PREFIX)
    find_package(Threads REQUIRED)
    find_library(MIE_FUZZ_LIBYARA NAMES liblibyara.a PATHS "${MIE_FUZZ_YARA_PREFIX}/lib" "${MIE_FUZZ_YARA_PREFIX}/lib64"
                 NO_DEFAULT_PATH REQUIRED)
    add_library(mie_fuzz_libyara STATIC IMPORTED)
    set_target_properties(mie_fuzz_libyara PROPERTIES
      IMPORTED_LOCATION "${MIE_FUZZ_LIBYARA}"
      INTERFACE_INCLUDE_DIRECTORIES "${MIE_FUZZ_YARA_PREFIX}/include"
      INTERFACE_LINK_LIBRARIES "OpenSSL::SSL;OpenSSL::Crypto;Threads::Threads;m")
    file(READ "${MIE_REPO_ROOT_SLASHES}/engine/third_party/pins.json" mie_pins_text)
    string(JSON mie_fuzz_yara_version GET "${mie_pins_text}" libraries yara expected_version)
    file(READ "${MIE_REPO_ROOT_SLASHES}/${MIE_SHIPPED_TABLE}" mie_table_text)
    string(JSON mie_fuzz_max_scan GET "${mie_table_text}" limits MAX_SCAN_BYTES)
    string(JSON mie_fuzz_window GET "${mie_table_text}" limits OVERSIZE_WINDOW_BYTES)
    message(STATUS "fuzz_rules_scan: libyara ${MIE_FUZZ_LIBYARA}, YARA ${mie_fuzz_yara_version}, "
                   "rules ${MIE_SHIPPED_RULES}, MAX_SCAN_BYTES ${mie_fuzz_max_scan}, OVERSIZE_WINDOW_BYTES ${mie_fuzz_window}")
    add_executable(fuzz_rules_scan fuzz/fuzz_rules_scan.cpp src/rules/rules_yara.cpp src/core/rule_sources.cpp
      src/core/hash.cpp src/core/data_pins.cpp src/core/io_common.cpp src/core/io_posix.cpp)
    target_include_directories(fuzz_rules_scan PRIVATE include "${CMAKE_CURRENT_BINARY_DIR}/generated")
    target_compile_definitions(fuzz_rules_scan PRIVATE
      "MIE_FUZZ_RULES_DIR=\"${MIE_REPO_ROOT_SLASHES}/${MIE_SHIPPED_RULES}\""
      "MIE_FUZZ_YARA_VERSION=\"${mie_fuzz_yara_version}\""
      "MIE_FUZZ_MAX_SCAN_BYTES=${mie_fuzz_max_scan}ULL"
      "MIE_FUZZ_OVERSIZE_WINDOW_BYTES=${mie_fuzz_window}ULL")
    target_link_libraries(fuzz_rules_scan PRIVATE mie_fuzz_libyara OpenSSL::Crypto nlohmann_json::nlohmann_json)
    target_compile_options(fuzz_rules_scan PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -g)
    target_link_options(fuzz_rules_scan PRIVATE -fsanitize=fuzzer,address,undefined)
  endif()

  # The target as it was when it stopped in run 45117930444: built only for the regression check.
  add_executable(fuzz_pe_old_ee62e76 fuzz/regress/fuzz_pe_ee62e76.cpp src/pe/pe_reader.cpp)
  target_include_directories(fuzz_pe_old_ee62e76 PRIVATE include)
  target_compile_options(fuzz_pe_old_ee62e76 PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -g)
  target_link_options(fuzz_pe_old_ee62e76 PRIVATE -fsanitize=fuzzer,address,undefined)
  return()
endif()

find_package(Threads REQUIRED)

# ---- engine library: no interface code, no network code ---------------------------
add_library(mie_core STATIC
  src/core/entropy.cpp
  src/core/hash.cpp
  src/core/io_common.cpp
  src/core/result.cpp
  src/core/rule_sources.cpp
  src/core/scoring.cpp
  src/core/strings.cpp
)
if(WIN32)
  target_sources(mie_core PRIVATE src/core/io_win.cpp)
else()
  target_sources(mie_core PRIVATE src/core/io_posix.cpp)
endif()
target_include_directories(mie_core PUBLIC include)
target_link_libraries(mie_core PUBLIC nlohmann_json::nlohmann_json PRIVATE OpenSSL::Crypto)

# the pinned data table, generated above (before the fuzz-only section, which uses it too)
target_sources(mie_core PRIVATE src/core/data_pins.cpp)
target_include_directories(mie_core PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")

# ---- worker confinement ---------------------------------------------------------------
if(WIN32)
  set(MIE_SANDBOX_SOURCE src/sandbox/sandbox_win.cpp)
  set(MIE_SANDBOX_SYSTEM_LIBS userenv advapi32)
else()
  set(MIE_SANDBOX_SOURCE src/sandbox/sandbox_posix.cpp)
  set(MIE_SANDBOX_SYSTEM_LIBS "")
endif()
# Shipped: no test switches (reviewer's finding SB-1).
add_library(mie_sandbox STATIC ${MIE_SANDBOX_SOURCE})
# Tests only: the same source with the test switches compiled in. Never linked into a shipped program.
add_library(mie_sandbox_testhooks STATIC ${MIE_SANDBOX_SOURCE})
target_compile_definitions(mie_sandbox_testhooks PRIVATE MIE_SANDBOX_TEST_HOOKS=1)
foreach(lib mie_sandbox mie_sandbox_testhooks)
  target_include_directories(${lib} PUBLIC include)
  target_link_libraries(${lib} PUBLIC mie_core PRIVATE ${MIE_SANDBOX_SYSTEM_LIBS} Threads::Threads)
endforeach()

# Test programs of the confinement: never installed, never packaged.
add_executable(mie-sandbox-testchild src/sandbox/testchild.cpp)
target_link_libraries(mie-sandbox-testchild PRIVATE mie_sandbox_testhooks mie_core)
# The same test child built with the SHIPPED library: must ignore the test switches.
add_executable(mie-sandbox-shippedchild src/sandbox/testchild.cpp)
target_link_libraries(mie-sandbox-shippedchild PRIVATE mie_sandbox mie_core)
if(WIN32)
  target_link_libraries(mie-sandbox-testchild PRIVATE ws2_32)
  target_link_libraries(mie-sandbox-shippedchild PRIVATE ws2_32)
endif()
add_executable(mie-sandbox-testparent src/sandbox/testparent.cpp)
target_link_libraries(mie-sandbox-testparent PRIVATE mie_sandbox_testhooks mie_core)

# ---- reader for Windows executables (own code, standard library only) --------------
add_library(mie_pe STATIC src/pe/pe_reader.cpp)
target_include_directories(mie_pe PUBLIC include)

# ---- analysis of Windows executables (the reference's judgement, parity profile) ---
add_library(mie_pe_analysis STATIC src/pe/pe_analysis.cpp)
target_include_directories(mie_pe_analysis PUBLIC include)
target_link_libraries(mie_pe_analysis PUBLIC mie_pe mie_core)

# ---- bounded static reader for Linux ELF executables (ELF32/ELF64, v1.1) -----------
add_library(mie_elf STATIC src/elf/elf_reader.cpp)
target_include_directories(mie_elf PUBLIC include)
target_link_libraries(mie_elf PUBLIC mie_core)

# ---- zip and tar container readers (own code; decompression by zlib, bzip2, liblzma) ----
add_library(mie_archive STATIC ${MIE_ARCHIVE_SOURCES})
target_include_directories(mie_archive PUBLIC include)
target_link_libraries(mie_archive PRIVATE ZLIB::ZLIB BZip2::BZip2 LibLZMA::LibLZMA)

# ---- rules engine (YARA) -----------------------------------------------------------
if(MIE_WITH_RULES)
  find_package(unofficial-libyara CONFIG REQUIRED)
  add_library(mie_rules STATIC src/rules/rules_yara.cpp)
  target_include_directories(mie_rules PUBLIC include)
  target_link_libraries(mie_rules PUBLIC mie_core PRIVATE unofficial::libyara::libyara)

  # ---- the scan pipeline: joins the parts into one scan (parity profile) -------------
  add_library(mie_engine STATIC src/engine/engine.cpp)
  target_include_directories(mie_engine PUBLIC include)
  target_link_libraries(mie_engine PUBLIC mie_core mie_rules mie_pe_analysis mie_elf mie_archive)

  add_executable(mie-parity-run src/tools/parity_run.cpp)
  target_link_libraries(mie-parity-run PRIVATE mie_engine mie_signature)

  # ---- the worker: the confined process that parses untrusted bytes, and its parent side ----
  add_library(mie_worker_protocol STATIC src/worker/protocol.cpp)
  target_include_directories(mie_worker_protocol PUBLIC include)
  target_link_libraries(mie_worker_protocol PUBLIC mie_core mie_sandbox)

  add_library(mie_worker_host STATIC src/worker/host.cpp)
  target_include_directories(mie_worker_host PUBLIC include)
  target_link_libraries(mie_worker_host PUBLIC mie_worker_protocol mie_sandbox mie_channel mie_core)

  # The shipped worker: no arguments, no test switch.
  add_executable(mie-worker src/worker/main.cpp)
  target_link_libraries(mie-worker PRIVATE mie_engine mie_worker_protocol mie_sandbox mie_channel mie_signature)

  # The same source with the test hooks: NEVER installed, NEVER packaged; only tests start it.
  add_executable(mie-worker-testhooks src/worker/main.cpp)
  target_compile_definitions(mie-worker-testhooks PRIVATE MIE_WORKER_TEST_HOOKS=1)
  target_link_libraries(mie-worker-testhooks PRIVATE mie_engine mie_worker_protocol mie_sandbox mie_channel mie_signature)

  # Test runner: the table of mie-parity-run, every scan through a confined worker.
  add_executable(mie-worker-run src/worker/worker_run.cpp)
  target_link_libraries(mie-worker-run PRIVATE mie_worker_host)
endif()

# ---- local channel -----------------------------------------------------------------
add_library(mie_channel STATIC src/channel/frame.cpp)
if(WIN32)
  target_sources(mie_channel PRIVATE src/channel/transport_win.cpp)
  target_link_libraries(mie_channel PRIVATE advapi32)
else()
  target_sources(mie_channel PRIVATE src/channel/transport_posix.cpp)
endif()
target_include_directories(mie_channel PUBLIC include)
target_link_libraries(mie_channel PUBLIC nlohmann_json::nlohmann_json)

# ---- programs ----------------------------------------------------------------------
# ---- quarantine (S6): the service's store; owner-only, never through a link --------------
add_library(mie_quarantine STATIC src/quarantine_store/store.cpp)
if(WIN32)
  target_sources(mie_quarantine PRIVATE src/quarantine_store/platform_win.cpp)
  target_link_libraries(mie_quarantine PRIVATE advapi32 bcrypt)
else()
  target_sources(mie_quarantine PRIVATE src/quarantine_store/platform_posix.cpp)
endif()
target_include_directories(mie_quarantine PUBLIC include)
target_link_libraries(mie_quarantine PUBLIC mie_core PRIVATE nlohmann_json::nlohmann_json)

# ---- opt-in folder watcher for mie-service dispatch (Linux inotify / Win32, v1.1) --
add_library(mie_folder_watcher STATIC src/service/folder_watcher.cpp src/service/watch_manager.cpp)
target_include_directories(mie_folder_watcher PUBLIC include)
target_link_libraries(mie_folder_watcher PRIVATE Threads::Threads)

if(MIE_WITH_RULES)
  # The service scans through confined workers (worker host), so it exists only with the rules
  # engine; every release and every CI test build has it. It finds mie-worker next to itself.
  add_executable(mie-service src/service/main.cpp)
  target_link_libraries(mie-service PRIVATE mie_worker_host mie_quarantine mie_folder_watcher mie_channel mie_core Threads::Threads)
  add_dependencies(mie-service mie-worker)
endif()

add_executable(mie src/cli/main.cpp)
target_link_libraries(mie PRIVATE mie_channel)
if(WIN32)
  target_link_libraries(mie PRIVATE shell32)  # CommandLineToArgvW: the arguments as UTF-8
endif()

add_executable(mie-probe src/probe/main.cpp)
target_link_libraries(mie-probe PRIVATE mie_core)

if(MIE_WITH_RULES)
  target_link_libraries(mie-probe PRIVATE mie_rules)
  target_compile_definitions(mie-probe PRIVATE MIE_WITH_RULES)
endif()

add_executable(mie-pe-probe src/probe/pe_probe.cpp)
target_link_libraries(mie-pe-probe PRIVATE mie_pe nlohmann_json::nlohmann_json)

# ---- Authenticode signature check (own code on OpenSSL; copies the reference's portable path) ----
add_library(mie_signature STATIC src/signature/authenticode.cpp src/signature/second_check.cpp src/signature/policy.cpp
    src/signature/measure.cpp)
target_include_directories(mie_signature PUBLIC include)
target_link_libraries(mie_signature PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json)
if(WIN32)
  # The second, independent check of the shipped profile is Windows' own (WinVerifyTrust).
  target_link_libraries(mie_signature PRIVATE wintrust crypt32)
endif()

add_executable(mie-signature-probe src/probe/signature_probe.cpp)
target_link_libraries(mie-signature-probe PRIVATE mie_signature mie_core nlohmann_json::nlohmann_json)

if(WIN32)
  # Test program, never installed or packaged: at which rights WinVerifyTrust still accepts a file
  # (reviewer's term 1 for the Windows second-check helper; SIGNATURE_INTEGRATION.md section 25.1).
  add_executable(mie-wvt-rights-probe src/probe/wvt_rights_probe.cpp)
  target_link_libraries(mie-wvt-rights-probe PRIVATE mie_sandbox mie_core nlohmann_json::nlohmann_json
                        wintrust crypt32 advapi32)
endif()

add_executable(mie-archive-probe src/probe/archive_probe.cpp)
target_link_libraries(mie-archive-probe PRIVATE mie_archive mie_core nlohmann_json::nlohmann_json)

add_executable(mie-pe-analysis-probe src/probe/pe_analysis_probe.cpp)
target_link_libraries(mie-pe-analysis-probe PRIVATE mie_pe_analysis nlohmann_json::nlohmann_json)

add_executable(mie-scoring-check src/probe/scoring_check.cpp)
target_link_libraries(mie-scoring-check PRIVATE mie_core)

# ---- tests -------------------------------------------------------------------------
if(MIE_BUILD_TESTS)
  enable_testing()
  find_package(Catch2 3 CONFIG REQUIRED)
  add_executable(mie_tests
    tests/test_archive.cpp
    tests/test_data_pins.cpp
    tests/test_elf_reader.cpp
    tests/test_entropy.cpp
    tests/test_folder_watcher.cpp
    tests/test_frame.cpp
    tests/test_hash.cpp
    tests/test_pe_d2.cpp
    tests/test_result.cpp
    tests/test_scoring.cpp
    tests/test_pe_d3.cpp
    tests/test_second_check.cpp
    tests/test_strings_d1.cpp
    tests/test_strings_d11.cpp
    tests/test_strings_d5.cpp
    tests/test_transport.cpp
    tests/test_watch_manager.cpp
  )
  target_link_libraries(mie_tests PRIVATE mie_core mie_channel mie_archive mie_signature mie_pe_analysis mie_elf
                        mie_folder_watcher LibLZMA::LibLZMA Catch2::Catch2WithMain Threads::Threads)
  target_compile_definitions(mie_tests PRIVATE "MIE_SCORING_TABLE_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/data/scoring.reference.json\"")
  target_compile_definitions(mie_tests PRIVATE "MIE_STAGE1_TABLE_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/data/scoring.stage1.json\"")
  target_compile_definitions(mie_tests PRIVATE "MIE_STAGE1_RULES_DIR=\"${CMAKE_CURRENT_SOURCE_DIR}/data/rules-stage1\"")
  target_compile_definitions(mie_tests PRIVATE "MIE_REPO_ROOT_DIR=\"${MIE_REPO_ROOT_SLASHES}\"")
  if(MIE_WITH_RULES)
    # The release loader (S3-C2) lives with the worker host, which exists only with the rules engine.
    target_sources(mie_tests PRIVATE tests/test_release_config.cpp tests/test_elf_engine.cpp)
    target_link_libraries(mie_tests PRIVATE mie_worker_host mie_engine)
  endif()
  add_test(NAME unit COMMAND mie_tests)

  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  add_test(NAME io_cases
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/io_cases.py $<TARGET_FILE:mie-probe>)
  add_test(NAME parity_primitives
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/parity_primitives.py
                   $<TARGET_FILE:mie-probe> ${MIE_REPO_ROOT})
  if(MIE_WITH_RULES)
    add_test(NAME service_smoke
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/service_smoke.py
                     $<TARGET_FILE:mie-service> $<TARGET_FILE:mie> ${MIE_REPO_ROOT})
  endif()
  # D-2 (design R-2): every "critical" rule of the shipped set has a file-type condition.
  add_test(NAME rules_lint
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tools/rules_lint.py
                   ${CMAKE_CURRENT_SOURCE_DIR}/data/rules-stage1)
  add_test(NAME rules_lint_self_test
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tools/rules_lint.py --self-test)
  add_test(NAME scoring_vectors
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/scoring_vectors_test.py
                   $<TARGET_FILE:mie-scoring-check> ${MIE_REPO_ROOT})
  set_tests_properties(unit io_cases parity_primitives scoring_vectors PROPERTIES TIMEOUT 300)
  if(MIE_WITH_RULES)
    set_tests_properties(service_smoke PROPERTIES TIMEOUT 300)
    add_test(NAME quarantine_cases
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/quarantine_cases.py
                     $<TARGET_FILE:mie-service> $<TARGET_FILE:mie> ${MIE_REPO_ROOT})
    set_tests_properties(quarantine_cases PROPERTIES TIMEOUT 900)
  endif()
  add_test(NAME strings_parity
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/strings_parity.py
                   $<TARGET_FILE:mie-probe> ${MIE_REPO_ROOT})
  set_tests_properties(strings_parity PROPERTIES TIMEOUT 600)
  add_test(NAME sandbox_cases
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/sandbox_cases.py
                   $<TARGET_FILE:mie-sandbox-testparent> $<TARGET_FILE:mie-sandbox-testchild>
                   $<TARGET_FILE:mie-sandbox-shippedchild>)
  set_tests_properties(sandbox_cases PROPERTIES TIMEOUT 600)
  add_test(NAME pe_parity
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/pe_parity.py
                   $<TARGET_FILE:mie-pe-probe> ${MIE_REPO_ROOT})
  set_tests_properties(pe_parity PROPERTIES TIMEOUT 900)
  add_test(NAME pe_analysis_parity
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/pe_analysis_parity.py
                   $<TARGET_FILE:mie-pe-analysis-probe> ${MIE_REPO_ROOT})
  set_tests_properties(pe_analysis_parity PROPERTIES TIMEOUT 1200)
  if(MIE_WITH_RULES)  # D-24's Linux half runs the engine in-process through mie-parity-run (T-2)
    add_test(NAME signature_parity
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/signature_parity.py
                     $<TARGET_FILE:mie-signature-probe> ${MIE_REPO_ROOT} $<TARGET_FILE:mie-parity-run>)
  else()
    add_test(NAME signature_parity
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/signature_parity.py
                     $<TARGET_FILE:mie-signature-probe> ${MIE_REPO_ROOT})
  endif()
  set_tests_properties(signature_parity PROPERTIES TIMEOUT 1800)
  add_test(NAME archive_parity
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/archive_parity.py
                   $<TARGET_FILE:mie-archive-probe> ${MIE_REPO_ROOT})
  set_tests_properties(archive_parity PROPERTIES TIMEOUT 3600)
  # the parity tests' keeping of every differing input (reviewer r-01, B-4448)
  add_test(NAME parity_keep
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/parity_keep_check.py)
  set_tests_properties(parity_keep PROPERTIES TIMEOUT 120)
  # the three parity tests really list and keep, against a stub probe that answers wrongly
  # (reviewer r-01, B-4454 K-2); Linux only (the stub is a script; the archive view is Linux's)
  if(NOT WIN32)
    add_test(NAME parity_keep_wiring
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/parity_keep_wiring.py ${MIE_REPO_ROOT})
    set_tests_properties(parity_keep_wiring PROPERTIES TIMEOUT 3600)
  endif()
  if(WIN32)
    # A measurement, not a test: it prints what it measured and never fails.
    add_test(NAME wvt_rights
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wvt_rights.py
                     $<TARGET_FILE:mie-wvt-rights-probe>)
    set_tests_properties(wvt_rights PROPERTIES TIMEOUT 900)
  endif()
  if(MIE_WITH_RULES)
    # Gate 2: parity set S through the whole C++ engine, compared with the Python reference.
    add_test(NAME worker_cases
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/worker_cases.py
                     $<TARGET_FILE:mie-worker-run> $<TARGET_FILE:mie-worker> $<TARGET_FILE:mie-worker-testhooks>
                     $<TARGET_FILE:mie-parity-run> ${MIE_REPO_ROOT})
    set_tests_properties(worker_cases PROPERTIES TIMEOUT 5400)
    add_test(NAME set_s_parity
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/set_s_parity.py
                     $<TARGET_FILE:mie-parity-run> ${MIE_REPO_ROOT})
    set_tests_properties(set_s_parity PROPERTIES TIMEOUT 1800)
    add_test(NAME rules_parity
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/rules_parity.py
                     $<TARGET_FILE:mie-probe> ${MIE_REPO_ROOT})
    set_tests_properties(rules_parity PROPERTIES TIMEOUT 600)
    # D-2's self-test rewrite: the stage 1 ransom-note rule matches exactly what the fix branch's does.
    add_test(NAME rules_equality_d2
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/rules_equality_d2.py
                     $<TARGET_FILE:mie-probe> ${MIE_REPO_ROOT})
    set_tests_properties(rules_equality_d2 PROPERTIES TIMEOUT 900)
    # D-5 (P2-1): every unopened container format is named and not fully scanned in stage 1.
    add_test(NAME p2_1_cases
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/p2_1_cases.py
                     $<TARGET_FILE:mie-parity-run> ${MIE_REPO_ROOT})
    set_tests_properties(p2_1_cases PROPERTIES TIMEOUT 600)
    # D-6 (F-14): the EICAR digests are never trusted in stage 1.
    add_test(NAME d6_cases
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d6_cases.py
                     $<TARGET_FILE:mie-parity-run> ${MIE_REPO_ROOT})
    set_tests_properties(d6_cases PROPERTIES TIMEOUT 600)
    # D-14: real overlay detection in stage 1, none in parity.
    add_test(NAME d14_cases
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d14_cases.py
                     $<TARGET_FILE:mie-parity-run> ${MIE_REPO_ROOT})
    set_tests_properties(d14_cases PROPERTIES TIMEOUT 600)
  endif()
endif()

# ---- Qt 6 desktop window and tray (mie-ui), optional (MV-3) ------------------------
if(WITH_UI)
  set(MIE_UI_BUILD_TESTS OFF CACHE BOOL "Build the Qt Test acceptance suite and test helpers" FORCE)
  add_subdirectory(ui)
endif()
