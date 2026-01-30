#!/usr/bin/env python3
"""
Crawler module for AIOpsDoom.

This package contains the web traffic capture functionality using Playwright
to discover and record HTTP endpoints.
"""

from .crawler import UnifiedCrawler

__all__ = ['UnifiedCrawler']
