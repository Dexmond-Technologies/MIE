// The data a release ships with, in the folder data/ next to the programs: the scoring table
// (data/scoring.json), the reputation list (data/reputation.json) and the rule files
// (data/rules/*.yar, *.yara). Each is pinned by its SHA-256 when the programs are BUILT
// (engine/CMakeLists.txt reads the repository's files at configure time). The service loads
// nothing else and refuses to start on any difference: a file missing, changed, or one more
// rule file (the owner's reputation option A, B-4588, applied to all the data).
#pragma once

#include <map>
#include <span>
#include <string>
#include <string_view>

namespace mie::data {

struct Pin {
    std::string_view path;    // below data/, forward slashes: "scoring.json", "rules/eicar.yar"
    std::string_view sha256;  // lower-case hex
};

// Every pinned file: the scoring table, the reputation list, then the rule files by name.
std::span<const Pin> pins();

// The pinned SHA-256 of `path`; empty if `path` is not part of this release.
std::string_view pinned_sha256(std::string_view path);

// `files`: every data file that was read, path below data/ -> the bytes read (the same bytes
// that will be used, so nothing can change between the check and the use). True only if it
// holds exactly the pinned paths, each with its pinned SHA-256. Otherwise false, with `error`
// naming the first difference.
bool check(const std::map<std::string, std::string>& files, std::string& error);

}  // namespace mie::data
