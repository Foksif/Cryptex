#include <cryptex/cli/cli.hpp>
#include <cstring>
#include <expected>

namespace cryptex {
std::expected<CliAction, CliError> Cli::parse(int argc, const char *argv[]) {
  if (argc < 2) {
    HelpRequest req;
    return req;
  }

  if (strcmp(argv[1], "mount") == 0) {
    MountCommand mount;

    if (argc > 2) {
      mount.store_path = argv[2];
    } else {
      CliError er;
      er.message = "Нету пути до store";
      return std::unexpected(er);
    }

    if (argc > 3) {
      mount.mountpoint = argv[3];
    }

    if (argc > 4) {
      for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "-f") == 0) {
          mount.foreground = true;
        }
      }
    }

    return mount;

  } else if (strcmp(argv[1], "init") == 0) {
    InitCommand init;

    if (argc > 2) {
      init.store_path = argv[2];
    } else {
      CliError er;
      er.message = "Нету пути до store";
      return std::unexpected(er);
    }

    return init;
  } else if (strcmp(argv[1], "help") == 0) {
    HelpRequest req;
    return req;
  } else if (strcmp(argv[1], "version") == 0) {
    VersionRequest req;
    return req;
  } else {
    CliError er;
    er.message = "Undefined command";
    return std::unexpected(er);
  };
}
} // namespace cryptex
