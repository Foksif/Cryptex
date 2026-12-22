#pragma once

#include <expected>
#include <filesystem>
#include <optional>
#include <string>
#include <variant>

namespace cryptex {

struct InitCommand {
  std::filesystem::path store_path;
};

struct MountCommand {
  std::filesystem::path store_path;
  std::optional<std::filesystem::path> mountpoint;
  bool foreground = false;
};

struct HelpRequest {};
struct VersionRequest {};

using CliAction =
    std::variant<InitCommand, MountCommand, HelpRequest, VersionRequest>;

struct CliError {
  std::string message;
  int exit_code = 2;
};

class Cli {
public:
  std::expected<CliAction, CliError> parse(int argc, const char *argv[]);
};
} // namespace cryptex
