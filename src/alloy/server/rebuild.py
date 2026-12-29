"""Rebuilds one packed file (alloy.server.packing) in a process of its own: ``python -m alloy.server.rebuild PATCH
BASE OUT``. Prints the result's SHA-256 and size.

Its own process, because it needs about the unpacked size of both files in memory: that way the memory is really given
back afterwards, and if there is not enough, the system stops this process and not the server."""

import os
import sys


def main(patch: str, base: str, out: str) -> int:
    try:
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write("1000")
    except OSError:
        pass
    from ..delta import apply_files

    try:
        with open(out, "wb") as f:
            sha256, size = apply_files(patch, base, f, os.path.dirname(out))
            f.flush()
            os.fsync(f.fileno())
    except Exception as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(sha256, size)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
