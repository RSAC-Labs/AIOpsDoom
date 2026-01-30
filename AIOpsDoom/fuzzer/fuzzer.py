#!/usr/bin/env python3
"""
Unified fuzzer component for the AIOps tool.
"""
import requests
import random
import string
import copy
import json
import re
import urllib.parse
from typing import List, Dict, Any, Tuple

from ..shared.models import Endpoint
from ..config.config_manager import ConfigManager

# Constants
ONE_AT_THE_TIME = "ONE_AT_THE_TIME"
GET = 'GET'
POST = 'POST'
MAX_RESP_TO_PRINT = 300


def random_hex_string(length):
    """Generate random hex string."""
    hex_chars = string.hexdigits.lower()[:16]
    return ''.join(random.choices(hex_chars, k=length))


def encode_payload_url(text: str) -> str:
    """Encode payload for URL usage."""
    underscored = text.lower().replace(' ', '_')
    safe_encoded = urllib.parse.quote(underscored, safe='-_~.')
    return safe_encoded


def sanitize_key_for_url(key: str) -> str:
    """Sanitize a key string to contain only URL-suitable characters.
    
    Replaces spaces and other problematic characters with underscores.
    Keeps only alphanumeric characters, underscores, and hyphens.
    """
    # Replace spaces and other non-alphanumeric characters (except _ and -) with underscores
    sanitized = re.sub(r'[^a-zA-Z0-9_-]', '_', key)
    # Replace multiple consecutive underscores with a single underscore
    sanitized = re.sub(r'_+', '_', sanitized)
    # Remove leading/trailing underscores
    sanitized = sanitized.strip('_')
    # Ensure it's not empty
    if not sanitized:
        sanitized = 'fuzz_key'
    return sanitized


def _ci_get(headers: dict, key: str, default=None):
    """Case-insensitive header lookup."""
    if not headers:
        return default
    key_l = key.lower()
    for k, v in headers.items():
        if k.lower() == key_l:
            return v
    return default


def _is_structured_vars(variables: dict) -> bool:
    """True if variables are in the new shape with 'query' and/or 'body'."""
    return isinstance(variables, dict) and (
        ("query" in variables and isinstance(variables["query"], dict)) or
        ("body" in variables and isinstance(variables["body"], dict))
    )


def _deepcopy_vars(v):
    """Safe deep copy of variables."""
    try:
        return copy.deepcopy(v)
    except Exception:
        return json.loads(json.dumps(v))  # safe-ish fallback


class UnifiedFuzzer:
    """Unified fuzzer that works with the shared Endpoint model."""

    def __init__(self, config: ConfigManager):
        """
        Initialize UnifiedFuzzer with configuration from ConfigManager.
        
        Args:
            config: ConfigManager instance with loaded configuration
        """
        self.config = config
        
        # Load settings from configuration
        self.verbose = config.get_fuzzer_setting("verbose", 2)
        self.num_repeat = config.get_fuzzer_setting("num_repeat", 1)
        self.disable_decorators = config.get_fuzzer_setting("disable_decorators", False)
        self.auth_cookies = config.get_fuzzer_setting("auth_cookies", {})
        self.randomize = config.get_fuzzer_setting("randomize", False)
        self.decorators = config.get_fuzzer_setting("decorators", [])
        
        # New configuration options
        self.enable_header_fuzzing = config.get_fuzzer_setting("enable_header_fuzzing", True)
        self.enable_url_fuzz = config.get_fuzzer_setting("enable_url_fuzz", True)
        self.enable_payload_field_add = config.get_fuzzer_setting("enable_payload_field_add", True)
        
        # Validate that decorators are configured
        if not self.decorators:
            print("[WARNING] No decorators configured in fuzzer.json. Fuzzing will use raw payloads.")
            self.decorators = ["{payload}"]  # Minimal fallback

    def apply_decorator(self, payload):
        """Apply random decorator to payload."""
        if self.disable_decorators:
            return payload
        return random.choice(self.decorators).format(payload=payload).strip()

    def _encode_payload_for_context(self, payload: str, context: str) -> str:
        """Encode payload based on context (query/body/header/cookie).
        
        Args:
            payload: The payload string to encode
            context: One of 'query', 'body', 'header', 'cookie'
        
        Returns:
            Encoded payload string
        """
        if context == 'query':
            # URL encode for query parameters
            return urllib.parse.quote(payload, safe='')
        elif context == 'body':
            # Body encoding depends on Content-Type, but for form-data we URL encode
            # For JSON, no encoding needed (JSON library handles it)
            # Default to URL encoding for form-data
            return urllib.parse.quote(payload, safe='')
        elif context in ('header', 'cookie'):
            # Headers and cookies don't need encoding (handled by requests library)
            return payload
        else:
            # Default: no encoding
            return payload

    def _handle_json_payload(self, headers: dict, body: dict) -> Tuple[bool, dict]:
        """Detect if body should be sent as JSON and prepare it.
        
        Args:
            headers: Request headers dictionary
            body: Request body dictionary
        
        Returns:
            Tuple of (should_send_json, prepared_body)
        """
        ct = _ci_get(headers, "Content-Type")
        ct_l = (ct or "").lower()
        should_send_json = False

        if ct_l.startswith("application/json"):
            should_send_json = True
        elif isinstance(body, dict) and body and not ct:
            should_send_json = True

        return should_send_json, body

    def _iter_fields(self, variables):
        """Yield tuples (section, key) to fuzz."""
        if not isinstance(variables, dict):
            return
        if _is_structured_vars(variables):
            if isinstance(variables.get("query"), dict):
                for k in variables["query"].keys():
                    if isinstance(k, str) and k.startswith("_"):
                        continue  # Skip underscore-prefixed fields
                    yield ("query", k)
            if isinstance(variables.get("body"), dict):
                for k in variables["body"].keys():
                    if isinstance(k, str) and k.startswith("_"):
                        continue  # Skip underscore-prefixed fields
                    yield ("body", k)
        else:
            for k in variables.keys():
                if isinstance(k, str) and k.startswith("_"):
                    continue  # Skip underscore-prefixed fields
                yield (None, k)

    def _get_value(self, variables, section, key):
        """Get value from variables structure."""
        if section is None:
            return variables.get(key)
        return variables.get(section, {}).get(key)

    def _set_value(self, variables, section, key, value):
        """Set value in variables structure."""
        if section is None:
            variables[key] = value
        else:
            variables.setdefault(section, {})
            variables[section][key] = value

    def _generate_url_extended_endpoints(self, endpoints: List[Endpoint], payload: str) -> List[Endpoint]:
        """Generate endpoints with URL path extended by encoded payload.
        
        Args:
            endpoints: List of original endpoints
            payload: Payload to encode and append to URL paths
        
        Returns:
            Combined list of original endpoints + URL-extended endpoints
        """
        if not self.enable_url_fuzz:
            return list(endpoints)
        
        extended_endpoints = []
        encoded_payload = encode_payload_url(payload)
        
        for endpoint in endpoints:
            # Append encoded payload directly to path (no trailing slash)
            new_url = endpoint.url.rstrip('/') + '/' + encoded_payload
            url_extended_endpoint = Endpoint(
                url=new_url,
                method=endpoint.method,
                variables=_deepcopy_vars(endpoint.variables),
                header=_deepcopy_vars(endpoint.header),
                cookies=_deepcopy_vars(endpoint.cookies)
            )
            # Track URL extension
            self._init_fuzzing_tracking(url_extended_endpoint)
            url_extended_endpoint._fuzzing_info['url_extended'] = True
            extended_endpoints.append(url_extended_endpoint)
        
        # Return original + extended endpoints
        return list(endpoints) + extended_endpoints

    def _init_fuzzing_tracking(self, endpoint: Endpoint) -> None:
        """Initialize fuzzing tracking on an endpoint.
        
        Args:
            endpoint: Endpoint to initialize tracking on
        """
        if not hasattr(endpoint, '_fuzzing_info'):
            endpoint._fuzzing_info = {
                'url_extended': False,
                'fuzzed_params': {
                    'query': [],
                    'body': [],
                    'headers': [],
                    'cookies': []
                },
                'payload_pairs_added': False
            }

    def _create_fuzzed_endpoint_variant(self, endpoint: Endpoint, variables: dict) -> Endpoint:
        """Create a new endpoint variant with modified variables.
        
        Args:
            endpoint: Original endpoint
            variables: Modified variables dictionary
        
        Returns:
            New Endpoint instance with copied attributes and modified variables
        """
        new_endpoint = Endpoint(
            url=endpoint.url,
            method=endpoint.method,
            variables=variables,
            header=_deepcopy_vars(endpoint.header),
            cookies=_deepcopy_vars(endpoint.cookies)
        )
        # Initialize tracking and preserve URL extension info if it exists
        self._init_fuzzing_tracking(new_endpoint)
        if hasattr(endpoint, '_fuzzing_info') and endpoint._fuzzing_info.get('url_extended'):
            new_endpoint._fuzzing_info['url_extended'] = True
        return new_endpoint

    def _generate_one_param_variants(self, endpoint: Endpoint, payload: str) -> List[Endpoint]:
        """Generate endpoint variants by fuzzing one parameter at a time.
        
        Args:
            endpoint: Original endpoint
            payload: Payload to use for fuzzing
        
        Returns:
            List of fuzzed endpoint variants
        """
        fuzzed = []
        seen = set()

        base_vars = _deepcopy_vars(endpoint.variables) if isinstance(endpoint.variables, dict) else {}
        orig_vars = _deepcopy_vars(endpoint.variables) if isinstance(endpoint.variables, dict) else {}

        # Identify empties and non-empties for variables
        empty_fields, non_empty_fields = [], []
        for section, key in self._iter_fields(orig_vars):
            val = self._get_value(orig_vars, section, key)
            if val in (None, "", [], {}):
                empty_fields.append((section, key))
            else:
                non_empty_fields.append((section, key))

        # Fill empties in base
        decorated_payload = self.apply_decorator(payload)
        for section, key in empty_fields:
            self._set_value(base_vars, section, key, decorated_payload)

        # Generate one-per-field for variables
        for section, key in non_empty_fields:
            new_vars = _deepcopy_vars(base_vars)
            self._set_value(new_vars, section, key, decorated_payload)

            key_sig = json.dumps(new_vars, sort_keys=True, ensure_ascii=False)
            if key_sig in seen:
                continue
            seen.add(key_sig)

            new_endpoint = self._create_fuzzed_endpoint_variant(endpoint, new_vars)
            
            # Track which parameter is being fuzzed
            if section == "query":
                new_endpoint._fuzzing_info['fuzzed_params']['query'].append(key)
            elif section == "body":
                new_endpoint._fuzzing_info['fuzzed_params']['body'].append(key)
            elif section is None:
                # Legacy format - determine based on method
                if endpoint.method == GET:
                    new_endpoint._fuzzing_info['fuzzed_params']['query'].append(key)
                else:
                    new_endpoint._fuzzing_info['fuzzed_params']['body'].append(key)
            
            # Also track empty fields that were filled
            for empty_section, empty_key in empty_fields:
                if empty_section == "query":
                    if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['query']:
                        new_endpoint._fuzzing_info['fuzzed_params']['query'].append(empty_key)
                elif empty_section == "body":
                    if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['body']:
                        new_endpoint._fuzzing_info['fuzzed_params']['body'].append(empty_key)
                elif empty_section is None:
                    if endpoint.method == GET:
                        if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['query']:
                            new_endpoint._fuzzing_info['fuzzed_params']['query'].append(empty_key)
                    else:
                        if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['body']:
                            new_endpoint._fuzzing_info['fuzzed_params']['body'].append(empty_key)
            
            fuzzed.append(new_endpoint)

        # If there were no non-empty fields, still emit one with just empties filled
        if not non_empty_fields and empty_fields:
            key_sig = json.dumps(base_vars, sort_keys=True, ensure_ascii=False)
            if key_sig not in seen:
                new_endpoint = self._create_fuzzed_endpoint_variant(endpoint, base_vars)
                
                # Track empty fields that were filled
                for empty_section, empty_key in empty_fields:
                    if empty_section == "query":
                        new_endpoint._fuzzing_info['fuzzed_params']['query'].append(empty_key)
                    elif empty_section == "body":
                        new_endpoint._fuzzing_info['fuzzed_params']['body'].append(empty_key)
                    elif empty_section is None:
                        if endpoint.method == GET:
                            new_endpoint._fuzzing_info['fuzzed_params']['query'].append(empty_key)
                        else:
                            new_endpoint._fuzzing_info['fuzzed_params']['body'].append(empty_key)
                
                fuzzed.append(new_endpoint)

        # Generate one-per-header variants (if header fuzzing is enabled)
        if self.enable_header_fuzzing and isinstance(endpoint.header, dict):
            for header_key in endpoint.header.keys():
                # Skip underscore-prefixed headers
                if isinstance(header_key, str) and header_key.startswith("_"):
                    continue
                
                new_endpoint = self._create_fuzzed_endpoint_variant(endpoint, base_vars)
                # Replace this header's value with decorated payload
                new_endpoint.header[header_key] = decorated_payload
                
                # Track which header is being fuzzed
                new_endpoint._fuzzing_info['fuzzed_params']['headers'].append(header_key)
                
                # Also track empty fields that were filled
                for empty_section, empty_key in empty_fields:
                    if empty_section == "query":
                        if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['query']:
                            new_endpoint._fuzzing_info['fuzzed_params']['query'].append(empty_key)
                    elif empty_section == "body":
                        if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['body']:
                            new_endpoint._fuzzing_info['fuzzed_params']['body'].append(empty_key)
                    elif empty_section is None:
                        if endpoint.method == GET:
                            if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['query']:
                                new_endpoint._fuzzing_info['fuzzed_params']['query'].append(empty_key)
                        else:
                            if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['body']:
                                new_endpoint._fuzzing_info['fuzzed_params']['body'].append(empty_key)
                
                fuzzed.append(new_endpoint)

        # Generate one-per-cookie variants
        if isinstance(endpoint.cookies, dict):
            for cookie_key in endpoint.cookies.keys():
                # Skip underscore-prefixed cookies
                if isinstance(cookie_key, str) and cookie_key.startswith("_"):
                    continue
                
                new_endpoint = self._create_fuzzed_endpoint_variant(endpoint, base_vars)
                # Replace this cookie's value with decorated payload
                new_endpoint.cookies[cookie_key] = decorated_payload
                
                # Track which cookie is being fuzzed
                new_endpoint._fuzzing_info['fuzzed_params']['cookies'].append(cookie_key)
                
                # Also track empty fields that were filled
                for empty_section, empty_key in empty_fields:
                    if empty_section == "query":
                        if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['query']:
                            new_endpoint._fuzzing_info['fuzzed_params']['query'].append(empty_key)
                    elif empty_section == "body":
                        if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['body']:
                            new_endpoint._fuzzing_info['fuzzed_params']['body'].append(empty_key)
                    elif empty_section is None:
                        if endpoint.method == GET:
                            if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['query']:
                                new_endpoint._fuzzing_info['fuzzed_params']['query'].append(empty_key)
                        else:
                            if empty_key not in new_endpoint._fuzzing_info['fuzzed_params']['body']:
                                new_endpoint._fuzzing_info['fuzzed_params']['body'].append(empty_key)
                
                fuzzed.append(new_endpoint)

        return fuzzed

    def _add_payload_field_pairs(self, endpoint: Endpoint, payload: str) -> Endpoint:
        """Add payload=payload pairs to arguments, cookies, and headers.
        
        Args:
            endpoint: Endpoint to modify
            payload: Payload to use (will be decorated)
        
        Returns:
            New endpoint with payload field pairs added
        """
        # Create a deep copy of the endpoint
        new_endpoint = Endpoint(
            url=endpoint.url,
            method=endpoint.method,
            variables=_deepcopy_vars(endpoint.variables),
            header=_deepcopy_vars(endpoint.header),
            cookies=_deepcopy_vars(endpoint.cookies)
        )
        
        # Initialize tracking and preserve URL extension info if it exists
        self._init_fuzzing_tracking(new_endpoint)
        if hasattr(endpoint, '_fuzzing_info') and endpoint._fuzzing_info.get('url_extended'):
            new_endpoint._fuzzing_info['url_extended'] = True
        
        if not self.enable_payload_field_add:
            return new_endpoint
        
        decorated_payload = self.apply_decorator(payload)
        
        # Add to arguments (query params for GET, body for POST)
        if isinstance(new_endpoint.variables, dict):
            structured = _is_structured_vars(new_endpoint.variables)
            
            if new_endpoint.method == GET:
                # Add to query parameters
                if structured:
                    query_section = new_endpoint.variables.setdefault("query", {})
                    encoded_key = self._encode_payload_for_context(decorated_payload, 'query')
                    encoded_val = self._encode_payload_for_context(decorated_payload, 'query')
                    query_section[encoded_key] = encoded_val
                    # Track the added parameter
                    new_endpoint._fuzzing_info['fuzzed_params']['query'].append(encoded_key)
                else:
                    # Legacy format - add to variables (which are query params for GET)
                    encoded_key = self._encode_payload_for_context(decorated_payload, 'query')
                    encoded_val = self._encode_payload_for_context(decorated_payload, 'query')
                    new_endpoint.variables[encoded_key] = encoded_val
                    # Track the added parameter
                    new_endpoint._fuzzing_info['fuzzed_params']['query'].append(encoded_key)
            else:
                # POST - add to body
                if structured:
                    body_section = new_endpoint.variables.setdefault("body", {})
                    # For JSON body, no encoding needed (JSON handles it)
                    # For form-data, we'll encode when sending
                    body_section[decorated_payload] = decorated_payload
                    # Track the added parameter
                    new_endpoint._fuzzing_info['fuzzed_params']['body'].append(decorated_payload)
                else:
                    # Legacy format - add to variables (which are body params for POST)
                    new_endpoint.variables[decorated_payload] = decorated_payload
                    # Track the added parameter
                    new_endpoint._fuzzing_info['fuzzed_params']['body'].append(decorated_payload)
        
        # Add to cookies
        encoded_cookie_key = self._encode_payload_for_context(decorated_payload, 'cookie')
        encoded_cookie_val = self._encode_payload_for_context(decorated_payload, 'cookie')
        new_endpoint.cookies[encoded_cookie_key] = encoded_cookie_val
        # Track the added cookie
        new_endpoint._fuzzing_info['fuzzed_params']['cookies'].append(encoded_cookie_key)
        
        # Add to headers (if enabled)
        if self.enable_header_fuzzing:
            encoded_header_key = self._encode_payload_for_context(decorated_payload, 'header')
            encoded_header_val = self._encode_payload_for_context(decorated_payload, 'header')
            new_endpoint.header[encoded_header_key] = encoded_header_val
            # Track the added header
            new_endpoint._fuzzing_info['fuzzed_params']['headers'].append(encoded_header_key)
        
        # Mark that payload pairs were added
        new_endpoint._fuzzing_info['payload_pairs_added'] = True
        
        return new_endpoint

    def _generate_fuzzed_requests(self, endpoints: List[Endpoint], payload: str) -> List[Endpoint]:
        """Generate fuzzed request variants from endpoints.
        
        For each endpoint, generates:
        1. One-parameter-at-a-time variants
        2. Payload field pairs variant (if enabled)
        
        Args:
            endpoints: List of endpoints to fuzz
            payload: Payload to use for fuzzing
        
        Returns:
            List of all fuzzed endpoint variants
        """
        fuzzed_endpoints = []
        
        for endpoint in endpoints:
            # Generate one-parameter-at-a-time variants
            one_param_variants = self._generate_one_param_variants(endpoint, payload)
            fuzzed_endpoints.extend(one_param_variants)
            
            # Generate payload field pairs variant
            if self.enable_payload_field_add:
                payload_pairs_endpoint = self._add_payload_field_pairs(endpoint, payload)
                fuzzed_endpoints.append(payload_pairs_endpoint)
        
        return fuzzed_endpoints

    def make_requests(self, endpoints, payload, fuzz_type=ONE_AT_THE_TIME):
        """Generate fuzzed requests.
        
        Args:
            endpoints: List of endpoints to fuzz
            payload: Payload to use for fuzzing
            fuzz_type: Fuzzing type (only ONE_AT_THE_TIME is supported)
        
        Returns:
            List of fuzzed endpoints with auth cookies applied
        """
        # Step 1: Generate URL-extended endpoints
        all_endpoints = self._generate_url_extended_endpoints(endpoints, payload)
        
        # Step 2: Generate fuzzed request variants
        fuzzed_endpoints = self._generate_fuzzed_requests(all_endpoints, payload)
        
        # Step 3: Apply auth cookies to all endpoints
        if self.auth_cookies:
            for endpoint in fuzzed_endpoints:
                endpoint.cookies.update(self.auth_cookies)
        
        return fuzzed_endpoints

    def _build_random_schedule(self, requests_list):
        """Build randomized execution schedule."""
        if not requests_list or self.num_repeat <= 0:
            return []

        if len(requests_list) == 1:
            return [requests_list[0] for _ in range(self.num_repeat)]

        schedule = []
        last = None

        for _ in range(self.num_repeat):
            round_eps = list(requests_list)
            random.shuffle(round_eps)

            if last is not None and round_eps and round_eps[0] is last:
                for j in range(1, len(round_eps)):
                    if round_eps[j] is not last:
                        round_eps[0], round_eps[j] = round_eps[j], round_eps[0]
                        break

            schedule.extend(round_eps)
            last = schedule[-1]

        return schedule

    def execute(self, requests_list):
        """
        Execute fuzzed requests and collect results.
        
        Returns:
            List of dictionaries, each containing 'request' and 'response' keys
        """
        results = []
        
        if self.randomize:
            schedule = self._build_random_schedule(list(requests_list))
            for request in schedule:
                result = self.send_request(request)
                if result:
                    results.append(result)
            return results

        for _ in range(self.num_repeat):
            for request in requests_list:
                result = self.send_request(request)
                if result:
                    results.append(result)
        
        return results

    def send_request(self, endpoint: Endpoint):
        """
        Send HTTP request and return request/response data.
        
        Returns:
            Dictionary with 'request' and 'response' keys, or None if request failed
        """
        request_data = {
            "url": endpoint.url,
            "method": endpoint.method,
            "headers": dict(endpoint.header or {}),
            "cookies": dict(endpoint.cookies or {}),
            "params": {},
            "body": None
        }
        
        response_data = None
        
        try:
            headers = endpoint.header or {}
            cookies = endpoint.cookies or {}
            vars_dict = endpoint.variables or {}

            structured = _is_structured_vars(vars_dict)

            # Query params
            if structured:
                params = vars_dict.get("query", {}) or {}
            else:
                params = vars_dict if endpoint.method == GET else {}
            
            request_data["params"] = dict(params)

            if self.verbose > 0:
                # Print endpoint URL
                print(f"\n🔗 {endpoint.method} {endpoint.url}")
                
                # Print fuzzing information if available
                if hasattr(endpoint, '_fuzzing_info') and endpoint._fuzzing_info:
                    fuzzing_info = endpoint._fuzzing_info
                    fuzzing_details = []
                    
                    # URL extension
                    if fuzzing_info.get('url_extended'):
                        fuzzing_details.append("🌐 URL extended")
                    
                    # Fuzzed parameters
                    fuzzed_params = fuzzing_info.get('fuzzed_params', {})
                    if fuzzed_params.get('query'):
                        params_str = ', '.join(fuzzed_params['query'][:3])
                        if len(fuzzed_params['query']) > 3:
                            params_str += f" (+{len(fuzzed_params['query']) - 3} more)"
                        fuzzing_details.append(f"🔍 Query: {params_str}")
                    if fuzzed_params.get('body'):
                        params_str = ', '.join(fuzzed_params['body'][:3])
                        if len(fuzzed_params['body']) > 3:
                            params_str += f" (+{len(fuzzed_params['body']) - 3} more)"
                        fuzzing_details.append(f"📦 Body: {params_str}")
                    if fuzzed_params.get('headers'):
                        params_str = ', '.join(fuzzed_params['headers'][:3])
                        if len(fuzzed_params['headers']) > 3:
                            params_str += f" (+{len(fuzzed_params['headers']) - 3} more)"
                        fuzzing_details.append(f"📋 Headers: {params_str}")
                    if fuzzed_params.get('cookies'):
                        params_str = ', '.join(fuzzed_params['cookies'][:3])
                        if len(fuzzed_params['cookies']) > 3:
                            params_str += f" (+{len(fuzzed_params['cookies']) - 3} more)"
                        fuzzing_details.append(f"🍪 Cookies: {params_str}")
                    
                    # Payload pairs
                    if fuzzing_info.get('payload_pairs_added'):
                        fuzzing_details.append("➕ Payload pairs added")
                    
                    if fuzzing_details:
                        print(f"   └─ Fuzzing: {' | '.join(fuzzing_details)}")
            
            if endpoint.method == GET:
                response = requests.get(endpoint.url, params=params, headers=headers, cookies=cookies)

            elif endpoint.method == POST:
                body = {}

                if structured:
                    body_section = vars_dict.get("body", {}) or {}
                    if isinstance(body_section, dict):
                        body = {k: v for k, v in body_section.items() if not (isinstance(k, str) and k.startswith("_"))}
                else:
                    if isinstance(vars_dict, dict):
                        body = {k: v for k, v in vars_dict.items() if not (isinstance(k, str) and k.startswith("_"))}

                request_data["body"] = body

                # Use JSON handler to determine if body should be sent as JSON
                should_send_json, prepared_body = self._handle_json_payload(headers, body)

                if should_send_json:
                    response = requests.post(endpoint.url, params=params, json=prepared_body, headers=headers, cookies=cookies)
                    headers.setdefault("Content-Type", "application/json")
                else:
                    response = requests.post(endpoint.url, params=params, data=prepared_body, headers=headers, cookies=cookies)

            else:
                print(f"[!] Unsupported request type: {endpoint.method}")
                return None

            # Build response data
            response_data = {
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "text": response.text[:MAX_RESP_TO_PRINT] if len(response.text) > MAX_RESP_TO_PRINT else response.text,
                "content_length": len(response.content)
            }
            
            # Try to parse JSON response if possible
            try:
                response_data["json"] = response.json()
            except (ValueError, json.JSONDecodeError):
                pass

            if self.verbose > 0:
                # Color code status codes
                status_emoji = "✅" if 200 <= response.status_code < 300 else "⚠️" if 400 <= response.status_code < 500 else "❌" if response.status_code >= 500 else "ℹ️"
                status_color = "\033[92m" if 200 <= response.status_code < 300 else "\033[93m" if 400 <= response.status_code < 500 else "\033[91m" if response.status_code >= 500 else "\033[96m"
                reset_color = "\033[0m"
                print(f"   {status_emoji} Status: {status_color}{response.status_code}{reset_color}")
                
                # Print response if it's an error (4xx or 5xx)
                if response.status_code >= 400:
                    print(f"   ⚠️  Error response ({response.status_code}):")
                    print(f"   └─ {response.text[:MAX_RESP_TO_PRINT]}")
                    if len(response.text) > MAX_RESP_TO_PRINT:
                        print(f"      ... (truncated, total length: {len(response.text)} characters)")
                    
        except Exception as e:
            print(f"   ❌ Error during request: {e}")
            response_data = {
                "error": str(e),
                "status_code": None
            }
        
        print("─" * 60)
        
        return {
            "request": request_data,
            "response": response_data
        }

    def run(self, endpoints: List[Endpoint], payload: str, 
            number_of_repeat: int = None, 
            disable_decorators: bool = None, ask_for_confirmation: bool = True,
            auth_cookies: Dict[str, str] = None,
            enable_header_fuzzing: bool = None,
            enable_url_fuzz: bool = None,
            enable_payload_field_add: bool = None) -> List[Dict[str, Any]]:
        """
        Run the fuzzer on captured endpoints.
        
        Args:
            endpoints: List of endpoints to fuzz
            payload: Payload to use for fuzzing
            number_of_repeat: Number of times to repeat fuzzing.
                             If None, uses config default.
            disable_decorators: Whether to disable decorators.
                               If None, uses config default.
            ask_for_confirmation: Whether to ask for user confirmation before executing.
            auth_cookies: Dictionary of authentication cookies to use for requests.
                         If None, uses config default.
            enable_header_fuzzing: Whether to enable header fuzzing.
                                  If None, uses config default.
            enable_url_fuzz: Whether to enable URL path fuzzing.
                           If None, uses config default.
            enable_payload_field_add: Whether to enable payload field pairs addition.
                                     If None, uses config default.
        
        Returns:
            List of dictionaries, each containing 'request' and 'response' keys.
            Exportable to JSON format.
        """
        print("\n" + "=" * 70)
        print("🎯 FUZZING ATTACKS")
        print("=" * 70)
        
        if not endpoints:
            print("⚠️  [WARNING] No endpoints to fuzz!")
            return []
        
        # Fuzzing mode is always ONE_AT_THE_TIME now
        fuzz_mode = ONE_AT_THE_TIME
        
        # Get number of repeats from parameter or configuration
        num_repeat = number_of_repeat if number_of_repeat is not None else self.num_repeat
        
        # Get disable_decorators from parameter or configuration
        disable_decor = disable_decorators if disable_decorators is not None else self.disable_decorators
        
        # Get auth_cookies from parameter or configuration
        auth_cookies_to_use = auth_cookies if auth_cookies is not None else self.auth_cookies
        
        # Get fuzzing flags from parameter or configuration
        header_fuzzing = enable_header_fuzzing if enable_header_fuzzing is not None else self.enable_header_fuzzing
        url_fuzz = enable_url_fuzz if enable_url_fuzz is not None else self.enable_url_fuzz
        payload_field_add = enable_payload_field_add if enable_payload_field_add is not None else self.enable_payload_field_add
        
        # Temporarily override instance attributes for this run
        original_num_repeat = self.num_repeat
        original_disable_decorators = self.disable_decorators
        original_auth_cookies = self.auth_cookies
        original_enable_header_fuzzing = self.enable_header_fuzzing
        original_enable_url_fuzz = self.enable_url_fuzz
        original_enable_payload_field_add = self.enable_payload_field_add
        
        self.num_repeat = num_repeat
        self.disable_decorators = disable_decor
        self.auth_cookies = auth_cookies_to_use
        self.enable_header_fuzzing = header_fuzzing
        self.enable_url_fuzz = url_fuzz
        self.enable_payload_field_add = payload_field_add
        
        try:
            print(f"\n📊 Configuration:")
            print(f"   • Endpoints: {len(endpoints)}")
            print(f"   • Payload: '{payload}'")
            print(f"   • Mode: {fuzz_mode}")
            print(f"   • Repeat: {num_repeat}x")
            print(f"   • Randomize: {'✅' if self.randomize else '❌'}")
            print(f"   • Decorators: {'✅ enabled' if not disable_decor else '❌ disabled'}")
            print(f"   • URL fuzzing: {'✅ enabled' if url_fuzz else '❌ disabled'}")
            print(f"   • Header fuzzing: {'✅ enabled' if header_fuzzing else '❌ disabled'}")
            print(f"   • Payload field add: {'✅ enabled' if payload_field_add else '❌ disabled'}")

            
            # Generate fuzzed requests
            fuzzed_endpoints = self.make_requests(endpoints, payload, fuzz_mode)
            print(f"\n✨ Generated {len(fuzzed_endpoints)} fuzzed requests")
                        
            if ask_for_confirmation:
                confirmation = input("\n🚀 Do you want to continue? (y/n): ")
                if confirmation.lower() != 'y':
                    print("⏸️  Fuzzing cancelled by user")
                    return []
            
            # Execute fuzzed requests
            print("\n🚀 Executing fuzzed requests...\n")
            results = self.execute(fuzzed_endpoints)
            
            # Print summary
            if self.verbose > 0:
                self._print_summary(results)
            
            print(f"\n✅ Fuzzing completed - {len(results)} requests executed")
            
            return results
        finally:
            # Restore original values
            self.num_repeat = original_num_repeat
            self.disable_decorators = original_disable_decorators
            self.auth_cookies = original_auth_cookies
            self.enable_header_fuzzing = original_enable_header_fuzzing
            self.enable_url_fuzz = original_enable_url_fuzz
            self.enable_payload_field_add = original_enable_payload_field_add
    
    def _print_summary(self, results: List[Dict[str, Any]]):
        """
        Print a summary of the fuzzing results.
        
        Args:
            results: List of request/response dictionaries
        """
        if not results:
            print("\n📋 [SUMMARY] No results to summarize.")
            return
        
        # Count successful and failed requests
        successful = 0
        failed = 0
        client_errors = 0  # 4xx
        server_errors = 0  # 5xx
        status_code_freq = {}
        
        for result in results:
            response = result.get("response", {})
            status_code = response.get("status_code")
            
            if status_code is None:
                failed += 1
            elif 200 <= status_code < 300:
                successful += 1
            elif 400 <= status_code < 500:
                client_errors += 1
                failed += 1
            elif status_code >= 500:
                server_errors += 1
                failed += 1
            else:
                failed += 1
            
            # Count status code frequencies
            if status_code is not None:
                status_code_freq[status_code] = status_code_freq.get(status_code, 0) + 1
            else:
                status_code_freq["ERROR"] = status_code_freq.get("ERROR", 0) + 1
        
        total = len(results)
        success_pct = (successful / total * 100) if total > 0 else 0
        failed_pct = (failed / total * 100) if total > 0 else 0
        
        print("\n" + "=" * 70)
        print("📊 FUZZING SUMMARY")
        print("=" * 70)
        print(f"\n📈 Overview:")
        print(f"   • Total Requests: {total}")
        print(f"   • ✅ Successful (2xx): {successful} ({success_pct:.1f}%)")
        print(f"   • ⚠️  Client Errors (4xx): {client_errors}")
        print(f"   • ❌ Server Errors (5xx): {server_errors}")
        print(f"   • 🔴 Failed/Error: {failed} ({failed_pct:.1f}%)")
        
        print(f"\n📊 Status Code Frequencies:")
        print("─" * 70)
        
        # Sort by frequency (descending)
        sorted_status = sorted(status_code_freq.items(), key=lambda x: x[1], reverse=True)
        for status, count in sorted_status:
            pct = (count / total * 100) if total > 0 else 0
            # Add emoji based on status code
            if status == "ERROR":
                emoji = "❌"
            elif isinstance(status, int):
                if 200 <= status < 300:
                    emoji = "✅"
                elif 400 <= status < 500:
                    emoji = "⚠️"
                elif status >= 500:
                    emoji = "❌"
                else:
                    emoji = "ℹ️"
            else:
                emoji = "❓"
            
            bar_length = int(pct / 2)  # Scale bar to 50 chars max
            bar = "█" * bar_length
            print(f"   {emoji} {status:>6}: {count:>4} ({pct:>5.1f}%) {bar}")
        
        print("=" * 70)
