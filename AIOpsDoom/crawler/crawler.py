#!/usr/bin/env python3
"""
Unified crawler component for the AIOps tool.
"""
import json
import time
import base64
import fnmatch
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit, parse_qsl

from playwright.sync_api import sync_playwright, Browser, BrowserContext, Page

from ..shared.models import Endpoint, CaptureConfig
from ..config.config_manager import ConfigManager

class UnifiedCrawler:
    """
    Unified traffic capture that works by:
    1. Using HAR (HTTP Archive) recording for complete request capture
    2. Processing HAR data to extract endpoints in unified format
    3. No event handlers that can interfere with page loading
    """
    
    def __init__(self, config: ConfigManager):
        self.config = config
        self.browser: Optional[Browser] = None
        self.context: Optional[BrowserContext] = None
        self.page: Optional[Page] = None
        self.har_data: Optional[Dict] = None
        self.endpoints: List[Endpoint] = []
        self.seen_signatures: Set[Tuple[str, str, frozenset, frozenset, frozenset]] = set()
        self.target_host: Optional[str] = None
        
        # Load configuration settings
        self.static_extensions = self.config.get_crawler_setting("static_asset_filtering.static_extensions", [])
        self.blocked_patterns = self.config.get_crawler_setting("url_patterns.blocked_patterns", [])
        self.min_variables_threshold = self.config.get_crawler_setting("request_filtering.min_variables_threshold", 1)
        self.max_url_length = self.config.get_crawler_setting("request_filtering.max_url_length", 2048)
        self.deduplication_enabled = self.config.get_crawler_setting("deduplication.enabled", True)
        self.normalize_urls = self.config.get_crawler_setting("deduplication.normalize_urls", True)
        default_dynamic_headers = [
            'referer', 'if-none-match', 'if-modified-since', 'if-match', 'if-range',
            'traceparent', 'tracestate', 'baggage', 'x-request-id', 'x-correlation-id',
            'x-forwarded-for', 'x-real-ip', 'x-forwarded-proto', 'x-forwarded-host',
            'x-forwarded-port', 'x-forwarded-server', 'x-forwarded-ssl',
            'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-user',
            'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform',
            'content-length', 'date', 'age', 'expires', 'last-modified',
            'etag', 'cache-control', 'pragma', 'vary'
        ]
        dynamic_headers_list = self.config.get_crawler_setting("deduplication.dynamic_headers", default_dynamic_headers)
        self.dynamic_headers = {h.lower() for h in dynamic_headers_list}
        self.allowed_methods = self.config.get_crawler_setting("request_filtering.allowed_methods", ["GET", "HEAD", "OPTIONS"])
        self.enable_cross_domain_filtering = self.config.get_crawler_setting("request_filtering.enable_cross_domain_filtering", True)
    

    @staticmethod
    def _strip_query_from_url(url: str) -> str:
        """Remove the query string and fragment from a URL."""
        u = urlsplit(url)
        return f"{u.scheme}://{u.netloc}{u.path}"
    
    @staticmethod
    def _get_ext_from_path(path: str) -> str:
        """Return lowercase file extension from a URL path (or empty string)."""
        p = path.rsplit("/", 1)[-1]
        if "." in p:
            return "." + p.rsplit(".", 1)[-1].lower()
        return ""

    def _normalize_url(self, url: str) -> str:
        """Normalize URL to handle variations that should be considered the same."""
        try:
            from urllib.parse import urlparse, urlunparse
            
            parsed = urlparse(url)
            path = parsed.path
            if path:
                path = '/'.join(filter(None, path.split('/')))
                if path and not path.startswith('/'):
                    path = '/' + path
                if path and path != '/' and path.endswith('/'):
                    path = path.rstrip('/')
            
            normalized = urlunparse((
                parsed.scheme,
                parsed.netloc,
                path,
                parsed.params,
                '',
                ''
            ))
            
            return normalized
            
        except Exception as e:
            print(f"[WARNING] URL normalization failed for {url}: {e}")
            return url

    def _get_request_signature(self, endpoint: Endpoint) -> Tuple[str, str, frozenset, frozenset, frozenset]:
        """Generate signature for deduplication."""
        normalized_url = self._normalize_url(endpoint.url)
        
        cookie_keys = frozenset(endpoint.cookies.keys())
        variable_keys = frozenset(endpoint.variables.keys())
        
        # Filter out dynamic headers
        static_headers = {
            k for k in endpoint.header.keys() 
            if k.lower() not in self.dynamic_headers
        }
        header_keys = frozenset(static_headers)
        
        return (normalized_url, endpoint.method, cookie_keys, variable_keys, header_keys)
    
    def _is_duplicate_request(self, endpoint: Endpoint) -> bool:
        """Check if request is duplicate based on structure."""
        signature = self._get_request_signature(endpoint)
        return signature in self.seen_signatures
    
    def _mark_request_seen(self, endpoint: Endpoint) -> None:
        """Mark request signature as seen."""
        signature = self._get_request_signature(endpoint)
        self.seen_signatures.add(signature)
    
    def setup_browser(self) -> None:
        """Initialize browser with HAR recording enabled."""
        print("[INFO] Setting up browser with HAR recording...")
        if self.target_host:
            print(f"[INFO] Target host filter: {self.target_host}")
        
        playwright = sync_playwright().start()
        self.browser = playwright.chromium.launch(headless=False)  # Always show browser window
        
        # Basic context configuration
        ctx_kwargs = {
            "viewport": {
                "width": self.config.get_crawler_setting("browser_settings.viewport_width", 1920),
                "height": self.config.get_crawler_setting("browser_settings.viewport_height", 1080)
            }
        }
        
        # Always enable HAR recording
        ctx_kwargs.update({
            "record_har_path": "temp_capture.har",
            "record_har_omit_content": False,
        })
        
        self.context = self.browser.new_context(**ctx_kwargs)
        
        print("[INFO] Browser setup complete with HAR recording enabled")
    
    def _is_url_blocked(self, url: str) -> bool:
        """Check if a URL matches any blocked pattern (post-processing filter)."""
        if not self.blocked_patterns:
            return False
        
        for pattern in self.blocked_patterns:
            # Use fnmatch for wildcard pattern matching
            if fnmatch.fnmatch(url, pattern) or pattern in url:
                return True
        return False
    
    def start_capture(self, url: str) -> None:
        """Start the capture session."""

        print(f"[INFO] Starting capture session for: {url}")
        
        self.page = self.context.new_page()
        print("[INFO] Navigating to initial page...")
        self.page.goto(url)
        print(f"[INFO] Initial page loaded: {self.page.url}")
        print("[INFO] HAR recording active - all requests will be captured automatically")
    
    def wait_for_interaction(self) -> None:
        """Wait for user interaction or duration timeout."""
        print("[INFO] Browser window is open for manual interaction.")
        print("[INFO] Navigate to different pages, click links, submit forms...")
        print("[INFO] All requests are being recorded in HAR format...")
        print("[INFO] Press ENTER when you're done...")
        try:
            input("[INFO] Press ENTER to stop capture... ")
        except KeyboardInterrupt:
            print("\n[INFO] Interrupted by user")
    
    def save_storage_state(self) -> None:
        """Save browser storage state if requested."""
        if self.config.storage_state:
            try:
                self.context.storage_state(path=self.config.storage_state)
                print(f"[INFO] Storage state saved to {self.config.storage_state}")
            except Exception as e:
                print(f"[WARNING] Couldn't save storage state: {e}")
    
    def cleanup(self) -> None:
        """Clean up browser resources."""
        print("[INFO] Cleaning up browser resources...")
        if self.context:
            self.context.close()
        if self.browser:
            self.browser.close()
        print("[INFO] Browser cleanup completed")
    
    def process_har_data(self) -> None:
        """Process HAR data to extract endpoints in unified format."""
        print("[INFO] Processing HAR data to extract endpoints...")
        
        try:
            har_path = Path("temp_capture.har")
            if not har_path.exists():
                print("[ERROR] HAR file not found!")
                return
            
            with open(har_path, 'r', encoding='utf-8') as f:
                self.har_data = json.load(f)
            
            entries = self.har_data.get("log", {}).get("entries", [])
            print(f"[INFO] Found {len(entries)} requests in HAR data")
            
            for entry in entries:
                try:
                    self._process_har_entry(entry)
                except Exception as e:
                    print(f"[WARNING] Error processing entry: {e}")
                    continue
            
            har_path.unlink()
            print("[INFO] Temporary HAR file removed")
            
        except Exception as e:
            print(f"[ERROR] Failed to process HAR data: {e}")
            import traceback
            traceback.print_exc()
    
    def _decode_body_text(self, post_data: Dict[str, Any]) -> str:
        """Return decoded body text from HAR postData, handling base64 encoding."""
        if not post_data:
            return ""
        text = post_data.get("text", "") or ""
        encoding = (post_data.get("encoding") or "").lower()
        if encoding == "base64":
            try:
                return base64.b64decode(text).decode("utf-8", errors="replace")
            except Exception:
                return text
        return text
    
    def _extract_response(self, entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract response data from HAR entry."""
        response = entry.get("response", {})
        if not response:
            return None
        
        response_data: Dict[str, Any] = {}
        
        # Extract status information
        status = response.get("status")
        if status is not None:
            response_data["status"] = status
        
        status_text = response.get("statusText", "")
        if status_text:
            response_data["statusText"] = status_text
        
        # Extract response headers
        response_headers: Dict[str, str] = {}
        for h in response.get("headers", []):
            name = h.get("name", "")
            value = h.get("value", "")
            if name:
                response_headers[name] = value
        if response_headers:
            response_data["headers"] = response_headers
        
        # Extract response content
        content = response.get("content", {})
        if content:
            content_data: Dict[str, Any] = {}
            
            mime_type = content.get("mimeType", "")
            if mime_type:
                content_data["mimeType"] = mime_type
            
            size = content.get("size")
            if size is not None:
                content_data["size"] = size
            
            # Extract response body text
            text = content.get("text", "") or ""
            encoding = (content.get("encoding") or "").lower()
            
            if text:
                if encoding == "base64":
                    try:
                        decoded_text = base64.b64decode(text).decode("utf-8", errors="replace")
                        content_data["text"] = decoded_text
                    except Exception:
                        content_data["text"] = text
                else:
                    content_data["text"] = text
            
            if content_data:
                response_data["content"] = content_data
        
        # Extract redirect URL if present
        redirect_url = response.get("redirectURL", "")
        if redirect_url:
            response_data["redirectURL"] = redirect_url
        
        return response_data if response_data else None

    def _process_har_entry(self, entry: Dict[str, Any]) -> None:
        """Process a single HAR entry."""
        request = entry.get("request", {})
        
        url = request.get("url", "")
        method = request.get("method", "GET")

        # Skip non-network URLs
        u = urlsplit(url)
        if u.scheme in {"blob", "data"}:
            print(f"[SKIPPED] Non-network URL ({u.scheme}): {url}")
            return

        # Filter by allowed methods
        if method.upper() not in [m.upper() for m in self.allowed_methods]:
            print(f"[SKIPPED] Method not allowed ({method}): {url}")
            return

        # Filter by URL length
        if len(url) > self.max_url_length:
            print(f"[SKIPPED] URL too long ({len(url)} > {self.max_url_length}): {url}")
            return

        # Skip cross-domain requests (if enabled)
        if self.enable_cross_domain_filtering:
            host = (u.hostname or "").lower()
            if self.target_host and host != self.target_host:
                print(f"[SKIPPED] Cross-domain ({host}) != ({self.target_host}): {url}")
                return
        
        # Extract variables
        variables: Dict[str, Any] = {}

        # Query params
        query_vars: Dict[str, Any] = {}
        for param in request.get("queryString", []):
            name = param.get("name", "")
            value = param.get("value", "")
            if name:
                query_vars[name] = value
        if query_vars:
            variables["query"] = query_vars

        # Body / payload
        body_vars: Dict[str, Any] = {}
        post_data = request.get("postData", {})
        content_type = (post_data.get("mimeType") or "").lower()

        if post_data:
            text = self._decode_body_text(post_data)

            # HAR form params
            params_list = post_data.get("params", [])
            if params_list:
                for p in params_list:
                    n = p.get("name")
                    v = p.get("value")
                    file_name = p.get("fileName")
                    # Skip file uploads - we no longer record file metadata as it's internal data
                    # that shouldn't be fuzzed
                    if file_name is None and n is not None:
                        body_vars[n] = v if v is not None else ""

            # Content-type specific parsing
            if "application/json" in content_type:
                try:
                    parsed = json.loads(text or "{}")
                    if isinstance(parsed, dict):
                        for k, v in parsed.items():
                            if k not in body_vars:
                                body_vars[k] = v
                    # Note: We no longer record raw body as _raw when JSON parsing fails
                except Exception:
                    # Note: We no longer record raw body as _raw
                    pass

            elif "application/x-www-form-urlencoded" in content_type and not params_list:
                try:
                    for k, v in parse_qsl(text or "", keep_blank_values=True):
                        body_vars[k] = v
                except Exception:
                    # Note: We no longer record raw body as _raw
                    pass

            elif "application/graphql" in content_type or "graphql" in text[:50].lower():
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, dict):
                        body_vars.update(parsed)
                    # Note: We no longer record raw body as _raw when GraphQL parsing fails
                except Exception:
                    body_vars["query"] = text

            elif "x-ndjson" in content_type:
                try:
                    lines = [json.loads(l) for l in (text or "").splitlines() if l.strip()]
                    # Note: We no longer record _ndjson as it's internal metadata
                    # that shouldn't be fuzzed
                except Exception:
                    # Note: We no longer record raw body as _raw
                    pass

            else:
                if text:
                    try:
                        parsed = json.loads(text)
                        if isinstance(parsed, dict):
                            for k, v in parsed.items():
                                if k not in body_vars:
                                    body_vars[k] = v
                        # Note: We no longer record raw body as _raw when JSON parsing fails
                    except Exception:
                        # Note: We no longer record raw body as _raw
                        pass

            if body_vars:
                variables["body"] = body_vars
            # Note: We no longer record _raw, _content_type, _files, or _ndjson fields
            # as they are internal metadata that shouldn't be fuzzed

        # Count total variables for threshold check
        total_variables = 0
        if variables:
            if "query" in variables:
                total_variables += len(variables["query"])
            if "body" in variables:
                total_variables += len(variables["body"])

        # Filter by minimum variables threshold
        if total_variables < self.min_variables_threshold:
            print(f"[SKIPPED] Too few variables ({total_variables} < {self.min_variables_threshold}): {url}")
            return

        # Static asset filter - skip if no variables AND it's a static extension
        ext = self._get_ext_from_path(u.path)
        if not variables and ext in self.static_extensions:
            print(f"[SKIPPED] Static asset (no variables): {url}")
            return
        
        # Strip query from URL in export
        clean_url = self._strip_query_from_url(url) if variables else url
        
        # Extract headers
        header: Dict[str, str] = {}
        for h in request.get("headers", []):
            name = h.get("name", "")
            value = h.get("value", "")
            if name:
                header[name] = value
        
        # Extract cookies
        cookies: Dict[str, str] = {}
        for cookie in request.get("cookies", []):
            name = cookie.get("name", "")
            value = cookie.get("value", "")
            if name:
                cookies[name] = value
        
        # Extract response data
        response_data = self._extract_response(entry)
        
        # Create endpoint
        endpoint = Endpoint(
            url=clean_url,
            method=method,
            variables=variables,
            header=header,
            cookies=cookies,
            response=response_data
        )
        
        # Normalize URL and check for duplicates
        endpoint.url = self._normalize_url(endpoint.url)
        
        if not self._is_duplicate_request(endpoint):
            self._mark_request_seen(endpoint)
            self.endpoints.append(endpoint)
            print(f"[CAPTURED] {method} {endpoint.url}")
        else:
            print(f"[SKIPPED] Duplicate: {method} {endpoint.url}")
    
    def save_output(self, output_path: str) -> None:
        """Save captured data to JSON file."""
        out_path = Path(output_path).resolve()
        
        try:
            endpoints_data = []
            blocked_count = 0
            
            for endpoint in self.endpoints:
                if endpoint.url.startswith(("blob:", "data:")):
                    continue
                if self.enable_cross_domain_filtering:
                    host = (urlsplit(endpoint.url).hostname or "").lower()
                    if self.target_host and host != self.target_host:
                        continue
                if not endpoint.variables:
                    continue
                
                # Post-processing URL blocking filter
                if self._is_url_blocked(endpoint.url):
                    blocked_count += 1
                    print(f"[BLOCK] Blocked: {endpoint.url}")
                    continue
                
                final_url = self._strip_query_from_url(endpoint.url) if endpoint.variables else endpoint.url
                endpoint_dict = {
                    "url": final_url,
                    "method": endpoint.method,
                    "variables": endpoint.variables,
                    "header": endpoint.header,
                    "cookies": endpoint.cookies
                }
                if endpoint.response is not None:
                    endpoint_dict["response"] = endpoint.response
                endpoints_data.append(endpoint_dict)
            
            out_path.write_text(
                json.dumps(endpoints_data, ensure_ascii=False, indent=2), 
                encoding="utf-8"
            )
            
            print(f"\n[INFO] Capture Summary:")
            print(f"  Total requests processed: {len(self.seen_signatures)}")
            print(f"  Unique endpoints saved: {len(endpoints_data)}")
            print(f"  Duplicates removed: {len(self.seen_signatures) - len(self.endpoints)}")
            if blocked_count > 0:
                print(f"  Blocked by URL patterns: {blocked_count}")
            print(f"  Output saved to: {out_path}")
            
        except Exception as e:
            print(f"[ERROR] Failed to save output: {e}")

        return endpoints_data
    
    def run(self, url: str, output_path: str) -> List[Endpoint]:
        """Run the complete capture session and return endpoints."""

        # Target hostname (lowercased). Only this host's requests are kept.
        self.target_host = urlsplit(url).hostname 

        try:
            self.setup_browser()
            self.start_capture(url)
            self.wait_for_interaction()
        finally:
            self.cleanup()
            self.process_har_data()
            endpoints_data = self.save_output(output_path)
        
        return endpoints_data
