#include <fcntl.h>
#include <iostream>
#include <spdlog/spdlog.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cryptex/cli/cli.hpp"
#include "cryptex/store/fuse.hpp"
#include "cryptex/store/store.hpp"

static void des_handler(int sig) { (void)sig; }

int main(int argc, const char *argv[]) {
  cryptex::Cli cli;
  cryptex::Store store;

  auto parsed = cli.parse(argc, argv);

  if (!parsed) {
    std::cout << parsed.error().message << "\n";
    return parsed.error().exit_code;
  }

  cryptex::CliAction &action = *parsed;

  if (auto *cmd = std::get_if<cryptex::MountCommand>(&action)) {
    int dirfd = open(cmd->store_path.c_str(), O_RDONLY | O_DIRECTORY | O_PATH);
    if (dirfd == -1) {
      std::cout << "Couldn't open store path: "
                << std::system_category().message(errno) << std::endl;
      return 1;
    }

    if (store.mount(dirfd, cmd->mountpoint ? cmd->mountpoint->c_str()
                                           : cmd->store_path.c_str()) == 1) {
      return 1;
    };

    if (!cmd->foreground) {
      if (daemon(1, 0) == -1) {
        std::cout << "Couldn't daemonize: "
                  << std::system_category().message(errno) << std::endl;
        return 1;
      }
    }

    cryptex::Fuse fuse(store, cmd->mountpoint->c_str());
    fuse.run_my_fs();

  } else if (auto *init = std::get_if<cryptex::InitCommand>(&action)) {
    std::filesystem::create_directories(init->store_path);
    int dirfd = open(init->store_path.c_str(), O_RDONLY | O_DIRECTORY | O_PATH);
    if (dirfd == -1) {
      std::cout << "Couldn't open store path: "
                << std::system_category().message(errno) << std::endl;
      return 1;
    }

    if (store.initStore(dirfd) == 1) {
      return 1;
    };
  } else if (std::holds_alternative<cryptex::HelpRequest>(action)) {
    std::cout << "commands:" << "\n";
    return 0;
  } else if (std::holds_alternative<cryptex::VersionRequest>(action)) {
    std::cout << "cryptex v0.1" << "\n";
    return 0;
  }
}
