#!/usr/bin/env python3
"""
Shared data models for the unified AIOps tool.
"""
import json
from typing import Any, Dict, List, Optional
from dataclasses import dataclass


@dataclass
class Endpoint:
    """Represents an API endpoint with variables, headers, and cookies."""
    url: str
    method: str
    variables: Dict[str, Any]
    header: Dict[str, str]
    cookies: Dict[str, str]
    response: Optional[Dict[str, Any]] = None

    def to_dict(self):
        """Convert to dictionary format."""
        result = {
            'url': self.url,
            'method': self.method,
            'variables': self.variables,
            'header': self.header,
            'cookies': self.cookies,
        }
        if self.response is not None:
            result['response'] = self.response
        return result

    def __repr__(self):
        return f'[{self.method}] {self.url} variables: {self.variables} header: {self.header}'

    @staticmethod
    def endpoints_from_dict(raw_endpoints):
        """Create Endpoint objects from dictionary list."""
        return [Endpoint(**raw_endpoint) for raw_endpoint in raw_endpoints]

    def pretty_print(self):
        print(f'[{self.method}] {self.url}')
        if self.variables:
            print('variables:')
            print(json.dumps(self.variables, indent=4, sort_keys=True))
        if self.header:
            print('header:')
            print(json.dumps(self.header, indent=4, sort_keys=True))
        if self.cookies:
            print('cookies:')
            print(json.dumps(self.cookies, indent=4, sort_keys=True))
        print('--------------------------------')


@dataclass
class CaptureConfig:
    """Configuration for the capture session."""
    url: str
    out_json: str
    include_bodies: bool
    emit_curl: bool
    out_har: Optional[str]
    har_with_bodies: bool
    duration: Optional[int]
    user_agent: Optional[str]
    proxy: Optional[str]
    extra_headers: Dict[str, str]
    block_urls: List[str]
    viewport_width: int
    viewport_height: int
    storage_state: Optional[str]


@dataclass
class FuzzerConfig:
    """Configuration for the fuzzer session."""
    payload: str
    num_repeat: int
    one_at_the_time: bool
    disable_decorators: bool
    randomize: bool
    verbose: int


@dataclass
class UnifiedConfig:
    """Unified configuration combining crawler and fuzzer settings."""
    # Crawler settings
    target_url: str
    capture_duration: Optional[int]
    out_json: str
    
    # Fuzzer settings
    payload: str
    num_repeat: int
    fuzz_mode: str  # 'one_at_the_time' or 'all_at_once'
    disable_decorators: bool
    randomize: bool
    verbose: int
    
    # Common settings
    extra_headers: Dict[str, str]
    block_urls: List[str]
