"""Allow ``python -m redoscan``."""

import sys

from redoscan.cli import main

if __name__ == "__main__":
    sys.exit(main())
