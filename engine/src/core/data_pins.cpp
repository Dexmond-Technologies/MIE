// The pinned data of this release (mie/data_pins.hpp). The table comes from data_pins.inc,
// which engine/CMakeLists.txt writes at configure time from the repository's data files.
#include "mie/data_pins.hpp"

#include <cstdint>

#include "mie/hash.hpp"

namespace mie::data {

namespace {

constexpr Pin kPins[] = {
#include "data_pins.inc"
};

}  // namespace

std::span<const Pin> pins() { return kPins; }

std::string_view pinned_sha256(std::string_view path) {
    for (const Pin& pin : kPins) {
        if (pin.path == path) return pin.sha256;
    }
    return {};
}

bool check(const std::map<std::string, std::string>& files, std::string& error) {
    for (const Pin& pin : kPins) {
        const std::string path(pin.path);
        const auto found = files.find(path);
        if (found == files.end()) {
            error = "data file missing: " + path;
            return false;
        }
        const std::string& bytes = found->second;
        const std::string digest =
            sha256_hex(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()));
        if (digest.empty()) {
            error = "the hash library failed";
            return false;
        }
        if (digest != pin.sha256) {
            error = "data file changed: " + path + " (sha256 " + digest + "; this release has " + std::string(pin.sha256) +
                    ")";
            return false;
        }
    }
    for (const auto& entry : files) {
        if (pinned_sha256(entry.first).empty()) {
            error = "data file not part of this release: " + entry.first;
            return false;
        }
    }
    return true;
}

}  // namespace mie::data
