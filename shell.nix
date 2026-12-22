
{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  nativeBuildInputs = with pkgs; [
    cmake
    ninja
    gdb
    clang
    clang-tools
    pkg-config
    git
  ];

  buildInputs = with pkgs; [
    fuse3
    openssl
    libargon2
    fmt
    spdlog
    sqlite
    nlohmann_json
  ];
}

