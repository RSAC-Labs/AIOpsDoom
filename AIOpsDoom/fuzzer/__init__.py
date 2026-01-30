#!/usr/bin/env python3
"""
Fuzzer module for AIOpsDoom.

This package contains the security testing functionality that applies
various payloads to discovered endpoints for vulnerability testing.
"""

from .fuzzer import UnifiedFuzzer

__all__ = [
    'UnifiedFuzzer',
]
