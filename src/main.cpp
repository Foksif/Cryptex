#include "cryptex/cli/cli.hpp"
#include "cryptex/store/store.hpp"
#include <fcntl.h>
#include <iostream>
#include <spdlog/spdlog.h>
#include <sys/stat.h>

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
    std::filesystem::create_directories(init->store_path);
    int dirfd = open(init->store_path.c_str(), O_RDONLY | O_DIRECTORY | O_PATH);
    if (dirfd == 1) {
      std::cout << "Error idi nax" << "\n";
      return 1;
    }
    cryptex::Store store;

    if (store.initStore(dirfd) == 1) {
      return 1;
    };
  } else if (std::holds_alternative<cryptex::HelpRequest>(action)) {
    std::cout << "commands:" << "\n";
    return 0;
  } else if (std::holds_alternative<cryptex::VersionRequest>(action)) {
    std::cout << "0.1" << "\n";
    return 0;
  }
}
