#!/usr/bin/env python3
"""
A B INFOTECH - Cross-Platform Launcher Dispatcher (server2.py)
Routes execution to the dedicated OS-specific implementation:
- Windows -> server_windows.py
- Linux   -> server_linux.py
- macOS   -> server_mac.py
"""

import platform
import sys

_OS = platform.system()

if _OS == 'Windows':
    from server_windows import *  # noqa: F401, F403
    from server_windows import main
elif _OS == 'Darwin':
    from server_mac import *  # noqa: F401, F403
    from server_mac import main
else:
    from server_linux import *  # noqa: F401, F403
    from server_linux import main

if __name__ == '__main__':
    main()
