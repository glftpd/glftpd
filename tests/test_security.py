#!/usr/bin/env python3
"""
Backwards-compatible entry point for the glFTPd test suite.
Delegates to run_all_tests.py.
"""
import sys
import run_all_tests

if __name__ == "__main__":
    sys.exit(run_all_tests.main())
