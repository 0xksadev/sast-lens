"""Allow running the package with `python3 -m sast_lens`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
