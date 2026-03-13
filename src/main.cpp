#include "check.hpp"

#include <apiset/resolver.h>
#include <peio/peio.h>
#include <argparse/argparse.hpp>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <iostream>
#include <ranges>
#include <string>
#include <unordered_map>
#include <vector>

using namespace std::string_literals;
using namespace std::string_view_literals;

static size_t VERBOSITY = 0;

namespace strutil {

static bool iends_with(std::string_view s, std::string_view suffix) noexcept {
  if (suffix.size() > s.size()) {
    return false;
  }
  return std::equal(suffix.rbegin(), suffix.rend(), s.rbegin(), [](char a, char b) {
    return std::tolower(a) == std::tolower(b);
  });
}

#ifdef _MSC_VER
static std::string get_env_s(std::string_view key, std::string_view defaultValue) noexcept {
  size_t size = 0;

  auto err = getenv_s(&size, nullptr, 0, key.data());
  if (err != 0 || size == 0) {
    return defaultValue.data();
  }

  std::string result(size, '\0');
  err = getenv_s(&size, result.data(), result.size(), key.data());
  if (err != 0 || size == 0) {
    return defaultValue.data();
  }

  if (!result.empty() && result.back() == '\0') {
    result.pop_back();
  }

  return result;
}
#endif

static std::string get_env(std::string_view key, std::string_view defaultValue) noexcept {
#ifdef _MSC_VER
  return get_env_s(key, defaultValue);
#else
  char* value = std::getenv(key.data());
  if (value) {
    return value;
  } else {
    return defaultValue.data();
  }
#endif
}

};  // namespace strutil

namespace logutil {

enum class LogTags {
  Debug = 0,
  Info = 1,
  Error = 2,
  None = 3,
};

constexpr std::string_view LOGTAG_PREFIXES[] = {
    "[D] "sv,
    "[I] "sv,
    "[X] "sv,
    "    "sv,
};

static std::string_view tag_to_prefix(LogTags tag) noexcept {
  return LOGTAG_PREFIXES[static_cast<size_t>(tag)];
}

template <typename... Args>
static void log(LogTags tag, size_t loglevel, std::string_view format_str, Args&&... args) noexcept {
  if (VERBOSITY >= loglevel) {
    try {
      auto&& message = std::vformat(format_str, std::make_format_args(args...));
      std::cout << tag_to_prefix(tag) << message << std::endl;
    } catch (const std::format_error& e) {
      std::cerr << "Format error: " << e.what() << std::endl;
    }
  }
}

template <typename... Args>
static void logD(size_t loglevel, std::string_view format_str, Args&&... args) noexcept {
  return log(LogTags::Debug, loglevel, format_str, args...);
}

template <typename... Args>
static void logI(size_t loglevel, std::string_view format_str, Args&&... args) noexcept {
  return log(LogTags::Info, loglevel, format_str, args...);
}

template <typename... Args>
static void logE(size_t loglevel, std::string_view format_str, Args&&... args) noexcept {
  return log(LogTags::Error, loglevel, format_str, args...);
}

template <typename... Args>
static void logN(size_t loglevel, std::string_view format_str, Args&&... args) noexcept {
  return log(LogTags::None, loglevel, format_str, args...);
}

static void log_divider(size_t loglevel) noexcept {
  if (VERBOSITY >= loglevel) {
    std::cout << "=================================================================================" << std::endl;
  }
}

};  // namespace logutil

static std::vector<std::string> get_import_dlls(const std::filesystem::path& filepath) {
  static apiset::Resolver resolver{};
  std::vector<std::string> dlls{};

  auto pe = peio::Pe{filepath};
  if (pe.arch() == peio::Arch::I686) {
    logutil::logD(2, "List of DLLs to import");

    std::vector<peio::ModuleEntry> imports{};
    try {
      imports.append_range(pe.imports());
    } catch (const std::exception& e) {
      logutil::logE(1, "pe.imports() throw error: {}", e.what());
    }
    try {
      imports.append_range(pe.delayImports());
    } catch (const std::exception& e) {
      logutil::logE(1, "pe.delayImports() throw error: {}", e.what());
    }
    for (const auto& dll : imports) {
      logutil::logN(2, "- {}", dll.name());

      auto&& hostdlls = resolver.resolve(dll.name());
      if (hostdlls) {
        for (auto&& hostdll : *hostdlls) {
          dlls.emplace_back(hostdll);
        }
      } else {
        dlls.emplace_back(dll.name());
      }
    }
  }

  return dlls;
}

static std::vector<std::filesystem::path> get_dll_search_paths(const std::filesystem::path& filepath) {
  static auto&& windir = std::filesystem::path{strutil::get_env("WINDIR", "C:\\Windows")};
  static auto&& env = strutil::get_env("PATH", "");
  static auto&& envdirs = std::string_view{env} | std::views::split(";"sv) | std::views::transform([](auto&& subrange) {
                            return std::filesystem::path{std::string_view{subrange}};
                          }) |
                          std::views::filter([](auto&& path) {
                            std::error_code ec;
                            return std::filesystem::is_directory(path, ec);
                          }) |
                          std::ranges::to<std::vector>();

  std::vector<std::filesystem::path> paths = {
      windir / "SysWOW64",
      windir,
      filepath.parent_path(),
  };
  paths.append_range(envdirs);

  if (VERBOSITY >= 4) {
    logutil::logI(4, "List of path to search");
    for (auto&& path : paths) {
      logutil::logN(4, "- {}", path.string());
    }
  }

  return paths;
};

static bool is_32bit_pe(const std::filesystem::path& path) noexcept {
  static std::unordered_map<std::filesystem::path, bool> CACHE{};

  if (auto&& it = CACHE.find(path); it != CACHE.end()) {
    return it->second;
  }

  try {
    auto pe = peio::Pe{path};
    bool result = pe.arch() == peio::Arch::I686;
    CACHE.emplace(path, result);
    return result;
  } catch (...) {
    CACHE.emplace(path, false);
    return false;
  }
}

static bool is_32bit_exe(const std::filesystem::path& path) noexcept {
  return (strutil::iends_with(path.string(), ".exe") && is_32bit_pe(path));
}

static bool is_32bit_dll(const std::filesystem::path& path) noexcept {
  return path.parent_path().filename() == "SysWOW64" || is_32bit_pe(path);
}

static bool find_dll(std::string_view dll, const std::vector<std::filesystem::path>& paths) {
  static std::unordered_map<std::string, bool> Is32BitDLL{};

  return std::ranges::any_of(paths, [&dll](auto&& path) {
    logutil::logD(3, "Is {} in {} ?", dll, path.string());
    auto&& dllpath = path / dll;
    return std::filesystem::exists(dllpath) && is_32bit_dll(dllpath);
  });
}

static std::vector<std::filesystem::path> collect_problematic_files_from_dir(const std::filesystem::path& dir) {
  std::vector<std::filesystem::path> problematics{};

  for (auto&& entry : std::filesystem::recursive_directory_iterator{dir}) {
    if (!entry.is_regular_file()) {
      continue;
    }

    auto&& filename = entry.path().filename().string();
    if (is_32bit_exe(entry.path())) {
      logutil::log_divider(2);
      logutil::logI(0, "Check -> {}", filename);

      auto&& importDLLs = get_import_dlls(entry.path());
      auto&& searchPaths = get_dll_search_paths(entry.path());

      auto missingDLLs = importDLLs | std::views::filter([&searchPaths](const auto& dll) {
                           return !find_dll(dll, searchPaths);
                         }) |
                         std::ranges::to<std::vector>();

      if (!missingDLLs.empty()) {
        logutil::logE(0, "Missing DLLs found");
        if (VERBOSITY >= 1) {
          for (auto&& dll : missingDLLs) {
            logutil::logN(1, "+ {}", dll);
          }
        }
        problematics.push_back(entry.path());
      }
    }
  }

  logutil::log_divider(0);

  return problematics;
}

int main(int argc, char** argv) {
  argparse::ArgumentParser program{"CheckDLLDependencies"};

  program.add_description("Check nonextent DLL dependencies.");
  program.add_argument("dirname").help("A dirname to programs");
  program.add_argument("-d", "--delete").help("Delete not available programs").default_value(false).implicit_value(true);
  program.add_argument("-V", "--verbose")
      .action([&](const auto&) {
        ++VERBOSITY;
      })
      .append()
      .default_value(false)
      .implicit_value(true)
      .nargs(0);

  try {
    program.parse_args(argc, argv);
  } catch (const std::exception& e) {
    std::cerr << e.what() << std::endl;
    std::cerr << program;
    return 1;
  }

  auto&& dirname = std::filesystem::canonical(program.get("dirname"));
  if (!std::filesystem::exists(dirname)) {
    std::cerr << "There is no specified dirname." << std::endl;
    std::cerr << "dirname = " << dirname << std::endl;
    return 1;
  }

  auto&& deleteFlag = program.get<bool>("-d");

  auto&& files = collect_problematic_files_from_dir(dirname);

  for (auto&& file : files) {
    std::cout << file.filename() << std::endl;
  }

  if (deleteFlag) {
    for (auto&& file : files) {
      std::filesystem::remove(file);
    }
  }
}
