#include "cryptex/cli/cli.hpp"
#include <iostream>
#include <spdlog/spdlog.h>

int main(int argc, const char *argv[]) {
  cryptex::Cli cli;

  auto parsed = cli.parse(argc, argv);

  if (!parsed) {
    std::cout << parsed.error().message << "\n";
    return parsed.error().exit_code;
  }

  cryptex::CliAction &action = *parsed;

  if (auto *cmd = std::get_if<cryptex::MountCommand>(&action)) {
    // cmd->store_path, cmd->mountpoint, cmd->foreground
    // При передаче дальше можно сделать std::move(*cmd)
  } else if (auto *init = std::get_if<cryptex::InitCommand>(&action)) {
    // init->store_path
  } else if (std::holds_alternative<cryptex::HelpRequest>(action)) {
    std::cout << "commands:" << "\n";
    return 0;
  } else if (std::holds_alternative<cryptex::VersionRequest>(action)) {
    std::cout << "0.1" << "\n";
    return 0;
  }
}
