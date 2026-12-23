cmake_minimum_required(VERSION 3.24)
project(mie_ui VERSION 1.1.2 LANGUAGES CXX)

# Standalone or subdirectory CMake project for mie-ui (Qt 6.8.3 dynamic linking).

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

option(MIE_UI_BUILD_TESTS "Build the Qt Test acceptance suite and test helpers" ON)
option(MIE_UI_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (GCC/Clang)" OFF)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  if(MSVC)
    add_compile_options(/W4 /WX /permissive- /utf-8)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
  else()
    add_compile_options(-Wall -Wextra -Wpedantic -Werror)
  endif()

  if(MIE_UI_SANITIZE AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
    add_link_options(-fsanitize=address,undefined)
  endif()
endif()

find_package(nlohmann_json CONFIG REQUIRED)
find_package(Threads REQUIRED)

# Pin exact Qt 6.8.3 and require ONLY Core, Gui and Widgets for mie-ui.
find_package(Qt6 6.8.3 EXACT REQUIRED COMPONENTS Core Gui Widgets)

foreach(_qt_target IN ITEMS Qt6::Core Qt6::Gui Qt6::Widgets)
  get_target_property(_qt_type ${_qt_target} TYPE)
  if(NOT _qt_type STREQUAL "SHARED_LIBRARY")
    message(FATAL_ERROR "${_qt_target} must be a SHARED_LIBRARY for LGPLv3 dynamic linking, got ${_qt_type}")
  endif()
endforeach()

# ---- read-only engine channel & result sources (no engine files are modified) ------
set(MIE_ENGINE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/..")

add_library(mie_ui_channel STATIC
  "${MIE_ENGINE_DIR}/src/channel/frame.cpp"
  "${MIE_ENGINE_DIR}/src/core/result.cpp"
)
if(WIN32)
  target_sources(mie_ui_channel PRIVATE "${MIE_ENGINE_DIR}/src/channel/transport_win.cpp")
  target_link_libraries(mie_ui_channel PRIVATE advapi32)
else()
  target_sources(mie_ui_channel PRIVATE "${MIE_ENGINE_DIR}/src/channel/transport_posix.cpp")
endif()
target_include_directories(mie_ui_channel PUBLIC "${MIE_ENGINE_DIR}/include")
target_link_libraries(mie_ui_channel PUBLIC nlohmann_json::nlohmann_json)

# ---- UI core library (shared between mie-ui and mie_ui_tests) ----------------------
add_library(mie_ui_lib STATIC
  assets/resources.qrc
  src/arctic_theme.hpp
  src/arctic_theme.cpp
  src/arctic_widgets.hpp
  src/arctic_widgets.cpp
  src/splash_screen.hpp
  src/splash_screen.cpp
  src/ui_strings.hpp
  src/ui_strings.cpp
  src/text_sanitize.hpp
  src/text_sanitize.cpp
  src/service_client.hpp
  src/service_client.cpp
  src/main_window.hpp
  src/main_window.cpp
  src/single_instance.hpp
  src/single_instance.cpp
)
target_include_directories(mie_ui_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(mie_ui_lib PUBLIC
  mie_ui_channel
  Qt6::Core
  Qt6::Gui
  Qt6::Widgets
  Threads::Threads
)
# Linux: MainWindow::bringToFront gives the xcb plugin a fresh X server time through the plugin's native
# resources, declared in Qt's qpa header (Qt::GuiPrivate). Qt is pinned at exactly 6.8.3 above, so this
# interface cannot change under the build.
if(UNIX AND NOT APPLE)
  if(NOT TARGET Qt6::GuiPrivate)
    find_package(Qt6 6.8.3 EXACT REQUIRED COMPONENTS GuiPrivate)
  endif()
  target_link_libraries(mie_ui_lib PRIVATE Qt6::GuiPrivate)
endif()

# ---- Window and tray program: mie-ui -----------------------------------------------
add_executable(mie-ui src/main.cpp)
if(WIN32)
  target_sources(mie-ui PRIVATE assets/mie_ui.rc)
endif()
target_link_libraries(mie-ui PRIVATE mie_ui_lib Qt6::Core Qt6::Gui Qt6::Widgets)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set_target_properties(mie-ui PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
endif()

# ---- Acceptance tests (Qt Test, offscreen) -----------------------------------------
if(MIE_UI_BUILD_TESTS)
  enable_testing()
  find_package(Qt6 6.8.3 EXACT REQUIRED COMPONENTS Test)

  # T-2 and T-9 run against the engine's REAL mie-service. Since S4 it scans through confined workers,
  # so this project no longer builds its own copy: the workflow stages the engine as a release is
  # (engine/packaging/stage.py: mie-service with mie-worker and data/ next to it) and names it here.
  set(MIE_UI_SERVICE_BIN "" CACHE FILEPATH "The staged engine mie-service for T-2 and T-9")
  if(NOT MIE_UI_SERVICE_BIN)
    message(FATAL_ERROR "MIE_UI_SERVICE_BIN must name the staged engine mie-service (engine/packaging/stage.py)")
  endif()
  file(TO_CMAKE_PATH "${MIE_UI_SERVICE_BIN}" MIE_UI_SERVICE_PATH)
  if(NOT EXISTS "${MIE_UI_SERVICE_PATH}")
    message(FATAL_ERROR "MIE_UI_SERVICE_BIN does not exist: ${MIE_UI_SERVICE_PATH}")
  endif()

  add_executable(mie_ui_tests
    tests/fake_service.hpp
    tests/fake_service.cpp
    tests/test_mie_ui.hpp
    tests/test_mie_ui.cpp
  )
  target_link_libraries(mie_ui_tests PRIVATE
    mie_ui_lib
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Test
    Threads::Threads
  )
  if(WIN32)
    target_link_libraries(mie_ui_tests PRIVATE advapi32)
  endif()

  # Qt Test's own messages (FAIL!, Loc, Totals) also go to a file: on the Windows runner they did not
  # reach the job log, only the tests' own PASS lines did. The workflow prints the file afterwards.
  add_test(NAME mie_ui_acceptance COMMAND mie_ui_tests -o mie_ui_tests.txt,txt -o -,txt
           WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
  set_tests_properties(mie_ui_acceptance PROPERTIES TIMEOUT 420)
  set_property(TEST mie_ui_acceptance PROPERTY ENVIRONMENT_MODIFICATION
    "QT_QPA_PLATFORM=set:offscreen"
    "MIE_UI_BIN=set:$<TARGET_FILE:mie-ui>"
    "MIE_SERVICE_BIN=set:${MIE_UI_SERVICE_PATH}"
    "MIE_UI_STRINGS_CPP=set:${CMAKE_CURRENT_SOURCE_DIR}/src/ui_strings.cpp"
    "MIE_UI_SRC_DIR=set:${CMAKE_CURRENT_SOURCE_DIR}/src"
  )
endif()
