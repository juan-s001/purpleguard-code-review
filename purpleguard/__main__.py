"""Allow running PurpleGuard via `python3 -m purpleguard`."""

from purpleguard.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
