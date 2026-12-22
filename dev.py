#!/usr/bin/env python3
import argparse
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
COMPILE_COMMANDS_LINK = ROOT_DIR / "compile_commands.json"
SHELL_NIX = ROOT_DIR / "shell.nix"


def ensure_nix_shell() -> None:
    if os.environ.get("IN_NIX_SHELL"):
        return
    if not SHELL_NIX.is_file() or shutil.which("nix-shell") is None:
        return
    cmd = " ".join(shlex.quote(arg) for arg in [sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]])
    os.execvp("nix-shell", ["nix-shell", str(SHELL_NIX), "--run", cmd])


def run(cmd: list[str]) -> None:
    subprocess.run(cmd, cwd=ROOT_DIR, check=True)


def update_compile_commands(build_dir: Path) -> None:
    target = build_dir / "compile_commands.json"
    if not target.is_file():
        return
    if COMPILE_COMMANDS_LINK.exists() or COMPILE_COMMANDS_LINK.is_symlink():
        COMPILE_COMMANDS_LINK.unlink()
    COMPILE_COMMANDS_LINK.symlink_to(target.relative_to(ROOT_DIR))


def configure(build_dir: Path, build_type: str) -> None:
    run([
        "cmake",
        "-B",
        str(build_dir),
        "-G",
        "Ninja",
        f"-DCMAKE_BUILD_TYPE={build_type}",
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
    ])
    update_compile_commands(build_dir)


def build(build_dir: Path, build_type: str, update_link: bool = True) -> Path:
    if not (build_dir / "build.ninja").is_file():
        configure(build_dir, build_type)
    jobs = str(os.cpu_count() or 4)
    run(["cmake", "--build", str(build_dir), "-j", jobs])
    if update_link:
        update_compile_commands(build_dir)
    return build_dir / "cryptexfs"


def remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="./dev.py",
        description="Скрипт сборки и запуска CryptexFS в окружении Nix",
    )
    sub = parser.add_subparsers(dest="command")

    for name, aliases, help_text in [
        ("cfg", ["configure"], "Только переконфигурировать CMake + Ninja"),
        ("build", ["b"], "Собрать Debug и обновить compile_commands.json"),
        ("rebuild", ["re"], "Удалить build/ и собрать с нуля"),
        ("release", [], "Собрать Release в build-release/"),
        ("clean", [], "Удалить папки сборки и симлинк compile_commands.json"),
    ]:
        sub.add_parser(name, aliases=aliases, help=help_text)

    p_run = sub.add_parser("run", aliases=["r"], help="Собрать и запустить cryptexfs")
    p_run.add_argument("extra", nargs=argparse.REMAINDER)

    p_gdb = sub.add_parser("gdb", aliases=["debug"], help="Собрать и запустить под gdb")
    p_gdb.add_argument("extra", nargs=argparse.REMAINDER)

    p_check = sub.add_parser("check", help="Проверить флаги clangd для файла")
    p_check.add_argument("file", nargs="?", default="src/main.cpp")

    p_nvim = sub.add_parser("nvim", aliases=["edit"], help="Собрать и открыть Neovim внутри nix-shell")
    p_nvim.add_argument("extra", nargs=argparse.REMAINDER)

    return parser.parse_args()


def main() -> None:
    ensure_nix_shell()
    args = parse_args()
    cmd = args.command or "build"

    debug_dir = ROOT_DIR / os.environ.get("BUILD_DIR", "build")
    debug_type = os.environ.get("BUILD_TYPE", "Debug")
    release_dir = ROOT_DIR / "build-release"

    if cmd in ("cfg", "configure"):
        configure(debug_dir, debug_type)
    elif cmd in ("build", "b"):
        build(debug_dir, debug_type)
    elif cmd in ("rebuild", "re"):
        remove_path(debug_dir)
        remove_path(COMPILE_COMMANDS_LINK)
        configure(debug_dir, debug_type)
        build(debug_dir, debug_type)
    elif cmd == "release":
        configure(release_dir, "Release")
        build(release_dir, "Release", update_link=False)
    elif cmd in ("run", "r"):
        binary = build(debug_dir, debug_type)
        extra = [a for a in args.extra if a != "--"]
        os.execv(str(binary), [str(binary), *extra])
    elif cmd in ("gdb", "debug"):
        binary = build(debug_dir, debug_type)
        extra = [a for a in args.extra if a != "--"]
        os.execvp("gdb", ["gdb", "--args", str(binary), *extra])
    elif cmd == "check":
        build(debug_dir, debug_type)
        run(["clangd", f"--check={args.file}"])
    elif cmd in ("nvim", "edit"):
        build(debug_dir, debug_type)
        extra = [a for a in args.extra if a != "--"]
        os.execvp("nvim", ["nvim", *extra])
    elif cmd == "clean":
        remove_path(debug_dir)
        remove_path(release_dir)
        remove_path(COMPILE_COMMANDS_LINK)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.returncode)

