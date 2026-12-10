"""AttackScout agent: a Go binary shipped inside the wheel."""
import os
import subprocess
import sys

__all__ = ["binary_path", "main"]


def binary_path():
    name = "attackscout-agent.exe" if sys.platform == "win32" else "attackscout-agent"
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", name)


def main():
    path = binary_path()
    if not os.path.exists(path):
        sys.stderr.write("attackscout: binary not found (%s); reinstall the package\n" % path)
        return 1
    if sys.platform != "win32" and not os.access(path, os.X_OK):
        try:
            os.chmod(path, 0o755)
        except OSError:
            pass
    args = [path] + sys.argv[1:]
    if sys.platform == "win32":
        return subprocess.call(args)
    os.execv(path, args)


if __name__ == "__main__":
    sys.exit(main())
