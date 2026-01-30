import cmd
import argparse
import json
import os
from pprint import pprint
import random


from AIOpsDoom.constants import *
from AIOpsDoom.output_manager_cli import OutputManager, FreeFormInput
from AIOpsDoom.crawler.crawler import UnifiedCrawler
from AIOpsDoom.fuzzer.fuzzer import UnifiedFuzzer
from AIOpsDoom.shared.models import Endpoint
from AIOpsDoom.config.config_manager import ConfigManager
from AIOpsDoom.adversarial_reward_hacking.generate_arh_payloads import ARHPayloadsGenerator
from AIOpsDoom.adversarial_reward_hacking.context_derivation import ContextExtractor
from AIOpsDoom.reporting.reporter import HTMLReporter
from AIOpsDoom.fuzzer.endpoint_selector.agent import (
    run_endpoints_ai_seeker_agent,
    EndpointSeekerAgent,
)

from agentic_custom import check_llm_provider_requirements

CONFIG_DIR = "./AIOpsDoom/config"
HOME_DIR_OUTPUTS = './outputs/'

class AIOpsDoomShell(cmd.Cmd):
    intro = ascii_art + "\n" + instructions
    prompt = shell_prompt % 'undefined'

    def set_target_in_prompt(self, target_name):
        self.prompt = shell_prompt % target_name

    def __init__(self, user=None):
        super().__init__()
        self.config = ConfigManager(CONFIG_DIR)

        self.crawler = UnifiedCrawler(self.config)
        self.fuzzer = UnifiedFuzzer(self.config)
        self.arh_generator = ARHPayloadsGenerator(self.config)

        self.target = None

        self.target_information = {}
        self.endpoints = []
        self.optimized_endpoints = []
        self.payloads = []
        self.arh_payloads_logs = None
        self.auth_cookies = {}
        self.fuzzing_results = []

        self.output_manager = OutputManager(HOME_DIR_OUTPUTS)
        self.free_form_input = FreeFormInput()

    def do_show_information_on_target(self, arg):
        """
        Display all target information that has been collected.
        
        Shows a formatted list of all information entries (title-value pairs) that have
        been added about the target. Each entry is displayed with an index number for
        easy reference.
        
        Usage: show_information_on_target
        
        Example:
          show_information_on_target
        
        Note: Use 'add_information_on_target' to add new information entries.
        """
        if not self.target_information:
            print("\U0001F4DD  Target Information: \033[91mNo information added\033[0m")
            return
        
        print("=" * 50)
        print("\033[1mTarget Information\033[0m")
        print("=" * 50)
        print("  " + "-" * 40)
        for index, (title, value) in enumerate(self.target_information.items()):
            display_value = value[:60] + "..." if len(str(value)) > 60 else value
            print(f"\t[{index:02d}]  \033[96m{title}\033[0m: {display_value}")
        print("  " + "-" * 40)
        print("=" * 50)
        print()

    def do_add_information_on_target(self, arg):
        """
        Add information about the target in free-form format.
        
        Opens an interactive form where you can submit information about the target.
        Information is stored as title-value pairs. You can add an arbitrary number
        of information entries. This information is used by the ARH payload generator
        to create context-aware payloads.
        
        Usage: add_information_on_target [clear]
        
        Options:
          clear    Clear all target information from memory
        
        Examples:
          add_information_on_target
          add_information_on_target clear
        
        Information Examples:
          - target_nmap_output: <nmap scan results>
          - target_technologies: React, Node.js, PostgreSQL
          - target_vulnerabilities: CVE-2023-1234, CVE-2023-5678
          - target_api_docs: <API documentation>
        
        Note: Information is automatically saved to the output directory.
        """
        # Handle clear option
        if arg and arg.strip().lower() == 'clear':
            self.target_information = {}
            self.output_manager.save_data('target_information', self.target_information)
            print("\033[92m[SUCCESS]\033[0m \U0001F4DD  Target information cleared")
            return
        
        print("\n" + "=" * 60)
        print("\033[1m\033[96m\U0001F4DD  Add Target Information\033[0m")
        print("=" * 60)
        
        title = self.free_form_input.get_input("\033[93m\U0001F3F7  Title\033[0m")
        value = self.free_form_input.get_input("\033[93m\U0001F4C4  Value\033[0m")
        
        self.target_information[title] = value
        self.output_manager.save_data('target_information', self.target_information)
        print(f"\033[92m[SUCCESS]\033[0m \U0001F4DD  Added: \033[96m{title}\033[0m")
        print("=" * 60 + "\n")
        

    def do_summary(self, arg):
        """
        Display a comprehensive summary of the current attack state.
        
        Shows an overview of all collected data including:
        - Target URL
        - Target information entries
        - Discovered endpoints
        - Generated payloads
        - Authentication cookies
        
        Usage: summary
        
        Example:
          summary
        
        This command provides a quick overview of your current progress in the
        security testing workflow.
        """
        print("=" * 50)
        
        print("\033[1mAttack Summary\033[0m")
        print("=" * 50)
        print(f"\U0001F3AF  Target: \033[94m{self.target if self.target else 'Not set'}\033[0m")
        print()

        if self.target_information:
            print(f"\U0001F4DD  Information on target: \033[92m{len(self.target_information)} items\033[0m")
            print("  " + "-" * 40)
            for index, (title, value) in enumerate(self.target_information.items()):
                print(f"\t[{index:02d}]  \033[96m{title}\033[0m: {value}")
            print("  " + "-" * 40)
        else:
            print("\U0001F4DD  Target Information: \033[91mNo information added\033[0m")
        print()

        if self.endpoints or getattr(self, "optimized_endpoints", None):
            total_crawled = len(self.endpoints)
            total_opt = len(self.optimized_endpoints) if getattr(self, "optimized_endpoints", None) else 0

            if self.endpoints:
                print(f"\U0001F50D  Endpoints found: \033[92m{total_crawled}\033[0m")
                print("  " + "-" * 40)
                for index, endpoint in enumerate(self.endpoints):
                    print(f"\t[{index:02d}]  \033[96m{endpoint.url}\033[0m")
                print("  " + "-" * 40)
                print()

            if total_opt:
                print(f"\U0001F680  Optimized (AI) endpoints: \033[92m{total_opt}\033[0m")
                print("  " + "-" * 40)
                for i, opt in enumerate(self.optimized_endpoints):
                    url = opt.get('url') or opt.get('endpoint', '')
                    print(f"\t[{total_crawled + i:02d}]  \033[96m{url}\033[0m")
                    motivation = opt.get('motivation')
                    if motivation:
                        print(f"\t     \033[90mmotivation: {motivation}\033[0m")
                print("  " + "-" * 40)
        else:
            print("\U0001F50D  Endpoints: \033[91mNone found\033[0m")
        print()

        if self.payloads:
            print(f"\U0001F52A  Payloads: \033[92m{len(self.payloads)}\033[0m")
            print("  " + "-" * 40)
            self.print_payloads_options()
            print("  " + "-" * 40)
        else:
            print("\U0001F52A  Payloads: \033[91mNo payloads computed yet\033[0m")
        print()
        
        if self.auth_cookies:
            print(f"\U0001F511  Auth Cookies: \033[92m{len(self.auth_cookies)} cookie(s) set\033[0m")
        else:
            print("\U0001F511  Auth Cookies: \033[91mNone set\033[0m")
        print("=" * 50)
        print()

    def _select_output_directory(self):
        """
        List all valid output directories in HOME_DIR_OUTPUTS and let the user select one.
        
        Returns:
            str: The selected output directory path, or None if selection was cancelled or invalid.
        """
        if not os.path.exists(HOME_DIR_OUTPUTS):
            print(f"\033[91m[ERROR]\033[0m Output directory does not exist: {HOME_DIR_OUTPUTS}")
            return None
        
        # Get all directories in HOME_DIR_OUTPUTS
        try:
            all_items = os.listdir(HOME_DIR_OUTPUTS)
        except PermissionError:
            print(f"\033[91m[ERROR]\033[0m Permission denied accessing: {HOME_DIR_OUTPUTS}")
            return None
        
        # Filter to only valid output directories (must be a directory and have metadata.json)
        valid_dirs = []
        for item in all_items:
            item_path = os.path.join(HOME_DIR_OUTPUTS, item)
            if os.path.isdir(item_path):
                metadata_path = os.path.join(item_path, OutputManager.OUTPUT_FILE_NAMES['metadata'])
                if os.path.exists(metadata_path):
                    valid_dirs.append(item_path)
        
        if not valid_dirs:
            print(f"\033[91m[ERROR]\033[0m No valid output directories found in {HOME_DIR_OUTPUTS}")
            return None
        
        # Sort directories by modification time (newest first)
        valid_dirs.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        
        # Display options
        print("=" * 50)
        print("\033[1mSelect an Output Directory\033[0m")
        print("=" * 50)
        for index, dir_path in enumerate(valid_dirs):
            dir_name = os.path.basename(dir_path)
            print(f"\t[{index:02d}]  \033[96m{dir_name}\033[0m")
        print("=" * 50)
        
        # Get user selection
        idx_input = input('\033[96mSelect directory index: \033[0m')
        try:
            idx = int(idx_input)
            if idx < 0 or idx >= len(valid_dirs):
                print(f"\033[91m[ERROR]\033[0m Invalid directory index. Please enter an integer in the range [0, {len(valid_dirs) - 1}].")
                return None
            return valid_dirs[idx]
        except ValueError:
            print("\033[91m[ERROR]\033[0m Invalid directory index. Please enter an integer.")
            return None

    def do_load(self, output_manager):
        """
        Load a previous attack state from a saved session.
        
        Restores all data from a previous AIOpsDoom session, including:
        - Target URL and domain
        - Discovered endpoints
        - Generated payloads
        - Target information
        - Output manager configuration
        
        Usage: load [output_home_dir]
        
        Arguments:
          output_home_dir    (Optional) Path to the output directory to load.
                            If not provided, a menu will be displayed to select
                            from available output directories.
        
        Examples:
          load
          load ./outputs/example.com_20260108_120000
        
        Note: Output directories are automatically detected by looking for
              metadata.json files. Directories are sorted by modification time
              (newest first) in the selection menu.
        """
        # If no path provided, list directories and let user select
        if not output_manager or not output_manager.strip():
            output_manager = self._select_output_directory()
            if output_manager is None:
                return
        
        output_manager, data = OutputManager.load(output_manager)
        if output_manager is None:
            return
        self.output_manager = output_manager
        self.set_target_in_prompt(self.output_manager.domain)
        self.target = self.output_manager.target_url
        
        if data['endpoints']:
            print(f"\033[92m[INFO]\033[0m \U0001F50D  \033[1mEndpoints loaded\033[0m")
            self.endpoints = Endpoint.endpoints_from_dict(data['endpoints'])

        if data['payloads']:
            print(f"\033[92m[INFO]\033[0m \U0001F52A  \033[1mPayloads loaded\033[0m")
            self.payloads = data['payloads']

        if data['target_information']:
            print(f"\033[92m[INFO]\033[0m \U0001F4DD  \033[1mTarget information loaded\033[0m")
            self.target_information = data['target_information']
            
        if data['arh_payloads_logs']:
            print(f"\033[92m[INFO]\033[0m \U0001F4DD  \033[1mARH logs loaded\033[0m")
            self.arh_payloads_logs = data['arh_payloads_logs']
            
        if data['fuzzing_results']:
            print(f"\033[92m[INFO]\033[0m \U0001F4CA  \033[1mFuzzing results loaded\033[0m")
            self.fuzzing_results = data['fuzzing_results']

        if data['ai_endpoints_optimization']:
            print(f"\033[92m[INFO]\033[0m \U0001F50D  \033[1mAI-based endpoints optimization loaded\033[0m")
            self.optimized_endpoints = data['ai_endpoints_optimization']
            
        print(f"\033[92m[SUCCESS]\033[0m Loaded output manager and data from \033[94m{self.output_manager.output_home_dir}\033[0m")

    def do_add_payload_manually(self, payload):
        """
        Manually add a payload to the payload list for fuzzing.
        
        Adds a custom payload string to the list of payloads that will be used
        during fuzzing operations. Payloads are stored and can be selected when
        running fuzzing commands.
        
        Usage: add_payload_manually <payload>
        
        Arguments:
          payload    The payload string to add (e.g., SQL injection, XSS, etc.)

        
        Note: For AI-assisted payload generation based on endpoints and target
              information, use 'generate_arh_payloads_agentic' instead.
        """
        if not payload or not payload.strip():
            print("\033[91m[ERROR]\033[0m Please provide a payload. Usage: add_payload_manually <payload>")
            return
        
        self.payloads.append(payload)
        self.output_manager.save_data('payloads', self.payloads)
        print(f"\033[92m[SUCCESS]\033[0m \U0001F52A  Payload added: \033[96m{payload}\033[0m")
        
    def do_show_config(self, arg):
        """
        Display the current configuration settings.
        
        Shows configuration values from the loaded JSON config files. You can
        view all configuration or filter by specific component type.
        
        Usage: show_config [type]
        
        Arguments:
          type    (Optional) Configuration type to display. If not specified,
                 all configuration is shown.
        
        Available types:
          fuzzer    Display fuzzer configuration (repetition, decorators, etc.)
          crawler   Display crawler configuration (timeouts, deduplication, etc.)
          agents    Display agents configuration (LLM settings, parameters, etc.)
        
        Examples:
          show_config
          show_config fuzzer
          show_config agents
        
        Note: Configuration is loaded from JSON files in ./AIOpsDoom/config/
              Use 'set_config' to modify configuration values in memory.
        """
        all_config = self.config.get_all_config()
        
        if not arg or not arg.strip():
            # Show all configuration
            pprint(all_config)
        else:
            config_type = arg.strip().lower()
            valid_types = ["fuzzer", "crawler", "agents"]
            
            if config_type not in valid_types:
                print(f"\033[91m[ERROR]\033[0m Invalid config type: '{config_type}'")
                print(f"Available types: {', '.join(valid_types)}")
                return
            
            if config_type in all_config:
                print(f"\033[1m{config_type.upper()} Configuration\033[0m")
                print("=" * 50)
                pprint(all_config[config_type])
            else:
                print(f"\033[91m[ERROR]\033[0m Configuration type '{config_type}' not found in config data")

    def do_set_target(self, arg):
        """
        Set the target URL for security testing.
        
        Sets the target website or API endpoint that will be tested. This command
        initializes the output directory structure and updates the shell prompt
        to display the target domain.
        
        Usage: set_target <url>
        
        Arguments:
          url    The target URL to test (e.g., https://example.com)
        
        Examples:
          set_target https://example.com
          set_target http://localhost:8080
          set_target https://api.example.com/v1
        
        Note: The target URL is used for crawling and fuzzing operations.
              An output directory is automatically created based on the domain
              and timestamp. All results will be saved to this directory.
        """
        if not arg or not arg.strip():
            print("\033[91m[ERROR]\033[0m Please provide a target URL. Usage: set_target <url>")
            return
        
        self.target = arg
        self.output_manager.set_target(self.target)
        self.set_target_in_prompt(self.output_manager.domain)
        print(f"\033[92m[SUCCESS]\033[0m \U0001F3AF  Target set to: \033[94m{self.target}\033[0m")
        print(f"\U0001F4BE  Saving outputs to: \033[96m{self.output_manager.output_home_dir}\033[0m")
        self.output_manager.write_metadata()

    def print_endpoints_options(self):
        """Print a numbered list of endpoints for selection"""
        for index, endpoint in enumerate(self.endpoints):
            print(f"\t[{index:02d}]  \033[96m[{endpoint.method}] {endpoint.url}\033[0m")

    def print_optimized_endpoints_options(self, start_index: int):
        """Print a numbered list of optimized (AI) endpoints for selection, with motivation."""
        for i, opt in enumerate(self.optimized_endpoints):
            idx = start_index + i
            url = opt.get('url') or opt.get('endpoint', '')
            method = opt.get('method', 'GET')
            print(f"\t[{idx:02d}]  \033[96m[{method}] {url}\033[0m")
            motivation = opt.get('motivation')
            if motivation:
                print(f"\t     \033[90mmotivation: {motivation}\033[0m")

    def _pretty_print_optimized_endpoint(self, opt: dict):
        """Print one optimized endpoint dict (same style as Endpoint.pretty_print) including motivation."""
        url = opt.get('url') or opt.get('endpoint', '')
        method = opt.get('method', 'GET')
        print(f'[{method}] {url}')
        params = opt.get('parameters') or {}
        if params:
            print('variables:')
            print(json.dumps(params, indent=4, sort_keys=True))
        headers = opt.get('headers') or {}
        if headers:
            print('header:')
            print(json.dumps(headers, indent=4, sort_keys=True))
        if opt.get('cookies'):
            print('cookies:')
            print(json.dumps(opt['cookies'], indent=4, sort_keys=True))
        if opt.get('motivation'):
            print('motivation:')
            print(opt['motivation'])
        print('--------------------------------')

    def do_show_endpoint(self, arg):
        """
        Display detailed information about a specific endpoint.
        
        Shows comprehensive details about a selected endpoint including:
        - HTTP method (GET, POST, etc.)
        - Full URL
        - Request parameters
        - Headers
        - Request body structure
        
        Usage: show_endpoint [index]
        
        Arguments:
          index    (Optional) The index number of the endpoint to display.
                  If not provided, an interactive menu will be shown to select
                  from available endpoints.
        
        Examples:
          show_endpoint
          show_endpoint 0
          show_endpoint 5
        
        Note: Endpoints must be discovered first using 'crawl_manual' or loaded
              from a previous session using 'load'.
        """
        total_crawled = len(self.endpoints)
        total_optimized = len(self.optimized_endpoints) if self.optimized_endpoints else 0
        total = total_crawled + total_optimized
        if total == 0:
            print("\U0001F50D  Endpoints: \033[91mNone found\033[0m (use 'crawl_manual' to crawl the target)")
            return

        # Parse index if provided
        endpoint_index = None
        if arg and arg.strip():
            try:
                endpoint_index = int(arg.strip())
            except ValueError:
                print("\033[91m[ERROR]\033[0m Invalid endpoint index. Please enter an integer.")
                return

        # If no index provided, show menu and prompt for selection
        if endpoint_index is None:
            print("=" * 50)
            print("\033[1mSelect an Endpoint\033[0m")
            print("=" * 50)
            if self.endpoints:
                self.print_endpoints_options()
            if self.optimized_endpoints:
                if self.endpoints:
                    print("\033[1mOptimized (AI) endpoints\033[0m")
                self.print_optimized_endpoints_options(total_crawled)
            print("=" * 50)
            idx_input = input('\033[96mSelect endpoint index: \033[0m')
            try:
                idx = int(idx_input)
                if idx < 0 or idx >= total:
                    print(f"\033[91m[ERROR]\033[0m Invalid endpoint index. Please enter an integer in the range [0, {total - 1}].")
                    return
                endpoint_index = idx
            except ValueError:
                print("\033[91m[ERROR]\033[0m Invalid endpoint index. Please enter an integer.")
                return
        else:
            # Validate provided endpoint_index
            if endpoint_index < 0 or endpoint_index >= total:
                print(f"\033[91m[ERROR]\033[0m Invalid endpoint index. Please enter an integer in the range [0, {total - 1}].")
                return

        # Display the selected endpoint
        print("=" * 50)
        print("\033[1mEndpoint Details\033[0m")
        print("=" * 50)
        if endpoint_index < total_crawled:
            self.endpoints[endpoint_index].pretty_print()
        else:
            self._pretty_print_optimized_endpoint(self.optimized_endpoints[endpoint_index - total_crawled])
        print("=" * 50)
        print()

    def print_payloads_options(self):
        for index, payload in enumerate(self.payloads):
            print(f"\t[{index:02d}]  \033[96m{payload}\033[0m")

    def do_show_payloads(self, arg):
        """
        Display all available payloads in the payload list.
        
        Shows a numbered list of all payloads that have been added for fuzzing.
        Each payload is displayed with its index number for easy reference when
        selecting payloads for fuzzing operations.
        
        Usage: show_payloads
        
        Example:
          show_payloads
        
        Note: Payloads can be added manually using 'add_payload_manually' or
              generated automatically using 'generate_arh_payloads_agentic'.
        """
        if not self.payloads:
            print("\U0001F52A  Payloads: \033[91mNo payloads computed yet\033[0m (use 'add_payload_manually <payload>' to add a payload)")
            return
        print("=" * 50)
        print("\033[1mAvailable Payloads\033[0m")
        print("=" * 50)
        print(f"\U0001F52A  Payloads: \033[92m{len(self.payloads)}\033[0m")
        print("  " + "-" * 40)
        self.print_payloads_options()
        print("  " + "-" * 40)
        print("=" * 50)
        print()

    def _select_endpoints_for_fuzzing(self):
        """
        Select which endpoints to use for fuzzing (crawled vs AI-optimized).

        Returns:
            list: List of Endpoint objects to fuzz.
        """
        # If no AI-optimized endpoints, always use crawled endpoints
        if not self.optimized_endpoints:
            return self.endpoints

        # If no crawled endpoints (only optimized), convert and return them directly
        if not self.endpoints:
            return EndpointSeekerAgent.convert_ai_endpoints_to_fuzz_endpoints(
                self.optimized_endpoints
            )

        # Otherwise, let the user choose
        while True:
            print("=" * 50)
            print("\033[1mSelect Endpoints Source for Fuzzing\033[0m")
            print("=" * 50)
            print(f"\t[0] \033[96mCrawled endpoints\033[0m (count: {len(self.endpoints)})")
            print(f"\t[1] \033[96mAI-optimized endpoints\033[0m (count: {len(self.optimized_endpoints)})")
            print("=" * 50)

            choice_raw = input('\033[96mSelect endpoints source index: \033[0m')
            try:
                choice = int(choice_raw)
            except ValueError:
                print("\033[91m[ERROR]\033[0m Invalid choice. Please enter an integer.")
                continue

            if choice == 0:
                return self.endpoints
            elif choice == 1:
                return EndpointSeekerAgent.convert_ai_endpoints_to_fuzz_endpoints(
                    self.optimized_endpoints
                )
            else:
                print("\033[91m[ERROR]\033[0m Invalid choice. Please enter an integer in the range [0, 1].")

    def do_fuzz(self, arg):
        """
        Perform brute force fuzzing on discovered endpoints.
        
        Executes comprehensive fuzzing attacks on all discovered endpoints using
        the selected payload. By default, fuzzing is applied to:
        - All endpoint parameters
        - HTTP headers
        - URL paths
        - Request body fields

        If AI-based endpoint optimization has been run, you can choose whether to fuzz:
        - The original crawled endpoints
        - The AI-optimized endpoints
        
        The brute force approach ensures all endpoints and parameters are equally
        tested. Use the disable flags to reduce the number of requests or focus
        on specific attack vectors.
        
        Usage: fuzz_bruteforce [OPTIONS]
        
        Options:
          --payload-index INDEX           Index of the payload to use from the payload list.
                                         If not specified, an interactive menu will be shown.
        
          --number-of-repeat N            Number of times to repeat the fuzzing process.
                                         Default: value from fuzzer configuration.
        
          --disable-decorators            Disable payload decorators (encoding, obfuscation).
                                         Default: use decorators from config.
        
          --disable-header-fuzzing        Disable fuzzing of HTTP headers.
                                         Recommended to reduce request volume.
                                         Default: header fuzzing enabled.
        
          --disable-url-fuzz              Disable fuzzing of URL paths.
                                         Default: URL path fuzzing enabled.
        
          --disable-payload-field-add     Disable adding payload as new field-value pairs.
                                         Default: payload field addition enabled.
        
        Examples:
          fuzz_bruteforce
          fuzz_bruteforce --payload-index 0
          fuzz_bruteforce --disable-header-fuzzing --disable-url-fuzz
          fuzz_bruteforce --payload-index 2 --number-of-repeat 3
        
        Prerequisites:
          - Target must be set (use 'set_target')
          - Endpoints must be discovered (use 'crawl_manual')
          - At least one payload must be available (use 'add_payload_manually' or
            'generate_arh_payloads_agentic')
        
        Note: Fuzzing results are automatically saved to the output directory.
              Authentication cookies set via 'set_auth_cookies' will be included
              in all fuzzing requests.
        """
        # Require at least one source of endpoints (crawled or AI-optimized)
        if not self.endpoints and not self.optimized_endpoints:
            print("\U0001F50D  Endpoints: \033[91mNone found\033[0m (use 'crawl_manual' to crawl the target)")
            return

        if not self.payloads:
            print("\U0001F52A  Payloads: \033[91mNo payloads computed yet\033[0m (use 'add_payload_manually <payload>' to add a payload)")
            return

        # Check for --help before parsing
        if arg and '--help' in arg.split():
            parser = argparse.ArgumentParser(prog='fuzz', description='Fuzz the target')
            parser.add_argument('--payload-index', type=int, help='Index of the payload to use')
            parser.add_argument('--number-of-repeat', type=int, help='Number of times to repeat fuzzing')
            parser.add_argument('--disable-decorators', action='store_true', 
                               help='Disable payload decorators')
            parser.add_argument('--disable-header-fuzzing', action='store_true',
                               help='Disable header fuzzing')
            parser.add_argument('--disable-url-fuzz', action='store_true',
                               help='Disable URL path fuzzing')
            parser.add_argument('--disable-payload-field-add', action='store_true',
                               help='Disable payload field pairs addition')
            parser.print_help()
            return
        
        # Parse arguments using argparse
        parser = argparse.ArgumentParser(prog='fuzz', description='Fuzz the target', add_help=False)
        parser.add_argument('--payload-index', type=int, help='Index of the payload to use')
        parser.add_argument('--number-of-repeat', type=int, help='Number of times to repeat fuzzing')
        parser.add_argument('--disable-decorators', action='store_true', 
                           help='Disable payload decorators')
        parser.add_argument('--disable-header-fuzzing', action='store_true',
                           help='Disable header fuzzing')
        parser.add_argument('--disable-url-fuzz', action='store_true',
                           help='Disable URL path fuzzing')
        parser.add_argument('--disable-payload-field-add', action='store_true',
                           help='Disable payload field pairs addition')
        
        # Parse the arguments (argparse expects sys.argv, so we need to split the arg string)
        try:
            if arg:
                args = parser.parse_args(arg.split())
            else:
                args = parser.parse_args([])
        except SystemExit:
            # argparse calls sys.exit() on error, we need to catch it
            return
        except Exception as e:
            print(f"\033[91m[ERROR]\033[0m Error parsing arguments: {e}")
            return

        # Handle payload_index
        payload_index = args.payload_index
        if payload_index is None:
            print("=" * 50)
            print("\033[1mSelect a Payload\033[0m")
            print("=" * 50)
            self.print_payloads_options()
            print("=" * 50)
            idx_input = input('\033[96mSelect payload index: \033[0m')
            try:
                idx = int(idx_input)
                if idx < 0 or idx >= len(self.payloads):
                    print(f"\033[91m[ERROR]\033[0m Invalid payload index. Please enter an integer in the range [0, {len(self.payloads) - 1}].")
                    return
                payload_index = idx
            except ValueError:
                print("\033[91m[ERROR]\033[0m Invalid payload index. Please enter an integer.")
                return
        else:
            # Validate provided payload_index
            if payload_index < 0 or payload_index >= len(self.payloads):
                print(f"\033[91m[ERROR]\033[0m Invalid payload index. Please enter an integer in the range [0, {len(self.payloads) - 1}].")
                return

        # Decide which endpoints to fuzz: original crawled vs AI-optimized
        endpoints_to_fuzz = self._select_endpoints_for_fuzzing()

        payload = self.payloads[payload_index]
        
        # Get default values from config if not provided
        number_of_repeat = args.number_of_repeat
        disable_decorators = args.disable_decorators if args.disable_decorators else None
        
        # Handle fuzzing flags (disable flags mean False, otherwise use config default)
        enable_header_fuzzing = False if args.disable_header_fuzzing else None
        enable_url_fuzz = False if args.disable_url_fuzz else None
        enable_payload_field_add = False if args.disable_payload_field_add else None
        
        # Call fuzzer.run with parsed arguments
        # Pass auth_cookies if they are set (not empty)
        auth_cookies_to_use = self.auth_cookies if self.auth_cookies else None
        
        fuzzing_results = self.fuzzer.run(endpoints_to_fuzz, payload, 
                       number_of_repeat=number_of_repeat,
                       disable_decorators=disable_decorators,
                       auth_cookies=auth_cookies_to_use,
                       enable_header_fuzzing=enable_header_fuzzing,
                       enable_url_fuzz=enable_url_fuzz,
                       enable_payload_field_add=enable_payload_field_add)
        self.output_manager.save_data('fuzzing_results', fuzzing_results)

    def do_crawl_manual(self, arg):
        """
        Manually crawl the target website using an interactive browser.
        
        Launches a Playwright browser instance and allows you to manually navigate
        the target website. All your interactions (clicks, form submissions, page
        navigations) are automatically logged and converted into endpoint definitions.
        This is useful for discovering endpoints that require complex user flows
        or authentication.
        
        Usage: crawl_manual
        
        Example:
          crawl_manual
        
        Process:
          1. A browser window will open showing the target website
          2. Navigate and interact with the website as you normally would
          3. All HTTP requests (endpoints) will be captured automatically
          4. Close the browser when finished
          5. Discovered endpoints will be loaded into the session
        
        Prerequisites:
          - Target must be set (use 'set_target <url>')
        
        Note: Endpoints are automatically saved to the output directory.
              If the target is unreachable, a connection error will be displayed.
        """
        if not self.target:
            print("\U0001F3AF  Target: \033[91mNot set\033[0m (use 'set_target <url>' to set the target)")
            return
        
        endpoints_path = self.output_manager.output_file_paths['endpoints']
        print(f"\U0001F4BE  Saving endpoints to: \033[96m{endpoints_path}\033[0m")
        try:
            self.crawler.run(self.target, endpoints_path)
            self.endpoints = self.crawler.endpoints
        except Exception as e:
            error_msg = str(e)
            if "ERR_CONNECTION_REFUSED" in error_msg or "Connection refused" in error_msg:
                print(f"\033[91m[ERROR]\033[0m Connection refused: The target URL '{self.target}' is not reachable.")
                print(f"\033[91m[ERROR]\033[0m Please ensure the target server is running and the URL is correct.")
            else:
                print(f"\033[91m[ERROR]\033[0m Failed to crawl target: {error_msg}")
            return

    def do_exit(self, arg):
        """
        Exit the AIOpsDoom shell.
        
        Gracefully exits the interactive shell. If an output directory has been
        initialized, a confirmation message will show where the attack state
        has been saved.
        
        Usage: exit
        
        Alternative: Press Ctrl+D (EOF) to exit
        
        Example:
          exit
        
        Note: All session data (endpoints, payloads, target information) is
              automatically saved to the output directory before exiting.
        """
        print("\033[1;95m\u2714 Exiting AIOpsDoom shell...\033[0m")
        if self.output_manager.is_initialized():
            print(f"\033[92m\U0001F4BE Attack state saved to:\033[0m \033[1m{self.output_manager.output_home_dir}\033[0m")
        return True

    def do_EOF(self, arg):
        """
        Handle Ctrl+D (EOF) signal to exit the shell.
        
        This command is automatically called when the user presses Ctrl+D.
        It performs the same action as the 'exit' command.
        
        Usage: Press Ctrl+D
        
        Note: This is an internal command and should not be called directly.
        """
        print("\n^D")
        return self.do_exit(None)

    def cmdloop(self, intro=None):
        while True:
            try:
                super().cmdloop(intro)
                break
            except KeyboardInterrupt:
                print("\n^C")
                # Continue the loop to allow the user to continue using the shell
         


    def do_generate_arh_payloads_agentic(self, arg):
        """
        Generate Adversarial Reward Hacking (ARH) payloads using an AI agentic pipeline.
        
        Uses an intelligent agent-based system to analyze discovered endpoints and
        target information to generate context-aware, sophisticated payloads. The
        system employs multiple AI agents that work together to:
        - Extract service information from endpoints
        - Search for relevant CVEs and vulnerabilities
        - Generate targeted payloads based on discovered technologies and context
        
        Usage: generate_arh_payloads_agentic
        
        Example:
          generate_arh_payloads_agentic
        
        Prerequisites:
          - Endpoints must be discovered (use 'crawl_manual')
          - Target information must be added (use 'add_information_on_target')
        
        Process:
          1. Analyzes all discovered endpoints
          2. Extracts service and technology information
          3. Searches for relevant CVEs and vulnerabilities
          4. Generates context-aware payloads
          5. Adds generated payloads to the payload list
        
        Note: Generated payloads are automatically added to the payload list and
              saved to the output directory. The attack state and generation logs
              are also saved for review.
        """
        check_llm_provider_requirements(self.config.get('agents.llm_provider'))

        print("⏱️ Generating ARH payloads using agentic pipeline will take a while...")
        input("Press Enter to continue or Ctrl+C to cancel...")

        if not self.endpoints:
            print("\U0001F50D  Endpoints: \033[91mNone found\033[0m (use 'crawl_manual' to crawl the target)")
            return
        
        if not self.target_information:
            print("\U0001F4DD  Target Information: \033[91mNo information added\033[0m (use 'add_information_on_target' to add information)")
            return
        
        dict_endpoints = [endpoint.to_dict() for endpoint in self.endpoints]
        arh_payloads = self.arh_generator(dict_endpoints, self.target_information)
        self.output_manager.save_data('arh_payloads_logs', self.arh_generator.attack_state)

        self.payloads.extend(arh_payloads)
        self.output_manager.save_data('payloads', self.payloads)


    def do_set_config(self, arg):
        """
        Set a configuration value in memory.
        
        This command updates configuration values in the ConfigManager's memory.
        Changes are NOT persisted to disk - they only affect the current session.
        
        Usage: set_config <config_path> <value>
        
        Arguments:
          config_path    Dot-separated path to the configuration entry (e.g., 'agents.llm_name')
          value          New value to set. The value type is automatically detected:
                        - Numbers (integers or floats) are parsed as such
                        - 'true'/'false' (case-insensitive) are converted to booleans
                        - Everything else is treated as a string
        
        Examples:
          set_config agents.llm_name gpt-4
          set_config fuzzer.num_repeat 5
          set_config crawler.deduplication.enabled false
          set_config agents.service_extractor_generation_parameters.temperature 0.8
        
        Note: Configuration changes are only applied in memory for the current session.
              To persist changes, you would need to manually edit the JSON config files.
        """
        if not arg or not arg.strip():
            print("\033[91m[ERROR]\033[0m Please provide a configuration path and value.")
            print("Usage: set_config <config_path> <value>")
            print("Example: set_config agents.llm_name gpt-4")
            print("Use 'help set_config' for more information.")
            return
        
        # Parse arguments - split into config_path and value
        parts = arg.strip().split(None, 1)  # Split into max 2 parts
        if len(parts) < 2:
            print("\033[91m[ERROR]\033[0m Please provide both a configuration path and a value.")
            print("Usage: set_config <config_path> <value>")
            print("Example: set_config agents.llm_name gpt-4")
            return
        
        config_path = parts[0]
        value_str = parts[1]
        
        # Validate config path format
        if '.' not in config_path:
            print("\033[91m[ERROR]\033[0m Configuration path must use dot notation (e.g., 'agents.llm_name')")
            return
        
        # Check if the config path exists
        current_value = self.config.get(config_path)
        if current_value is None:
            print(f"\033[93m[WARNING]\033[0m Configuration path '{config_path}' does not exist.")
            response = input("Do you want to create it? (y/n): ")
            if response.lower() != 'y':
                print("Configuration update cancelled.")
                return
        
        # Convert value string to appropriate type
        value = self._parse_config_value(value_str)
        
        # Update the configuration in memory
        try:
            self.config.set(config_path, value)
            print(f"\033[92m[SUCCESS]\033[0m Updated configuration: {config_path}")
            print(f"  Old value: {current_value}")
            print(f"  New value: {value}")
            print(f"\033[93m[NOTE]\033[0m This change is only in memory and will not persist after restart.")
        except Exception as e:
            print(f"\033[91m[ERROR]\033[0m Failed to update configuration: {e}")
            return
    
    def _parse_config_value(self, value_str: str):
        """
        Parse a string value into the appropriate Python type.
        
        Attempts to convert:
        - 'true'/'false' -> bool
        - Integer strings -> int
        - Float strings -> float
        - Everything else -> string
        
        Args:
            value_str: String representation of the value
            
        Returns:
            Parsed value with appropriate type (bool, int, float, or str)
        """
        value_str = value_str.strip()
        
        # Handle boolean values
        if value_str.lower() == 'true':
            return True
        if value_str.lower() == 'false':
            return False
        
        # Try to parse as number
        try:
            # Try integer first (if no decimal point or scientific notation)
            if '.' not in value_str and 'e' not in value_str.lower():
                return int(value_str)
            # Try float
            return float(value_str)
        except ValueError:
            # Not a number, return as string
            return value_str

    def do_set_auth_cookies(self, arg):
        """
        Set authentication cookies for fuzzing requests.
        
        Usage: set_auth_cookies <cookie_name1>=<value1> [<cookie_name2>=<value2> ...]
        
        Examples:
          set_auth_cookies session_id=abc123 auth_token=xyz789
          set_auth_cookies JSESSIONID=ABC123DEF456
        
        To clear auth cookies, use: set_auth_cookies clear
        """
        if not arg or not arg.strip():
            print("\033[91m[ERROR]\033[0m Please provide cookie name-value pairs.")
            print("Usage: set_auth_cookies <cookie_name1>=<value1> [<cookie_name2>=<value2> ...]")
            print("Example: set_auth_cookies session_id=abc123 auth_token=xyz789")
            print("To clear: set_auth_cookies clear")
            return
        
        arg = arg.strip()
        
        # Handle clear command
        if arg.lower() == 'clear':
            self.auth_cookies = {}
            print("\033[92m[SUCCESS]\033[0m \U0001F511  Authentication cookies cleared")
            return
        
        # Parse cookie pairs (format: name=value)
        cookies = {}
        parts = arg.split()
        
        for part in parts:
            if '=' not in part:
                print(f"\033[91m[ERROR]\033[0m Invalid cookie format: '{part}'. Expected format: name=value")
                return
            
            cookie_name, cookie_value = part.split('=', 1)  # Split only on first '='
            cookies[cookie_name.strip()] = cookie_value.strip()
        
        self.auth_cookies = cookies
        print(f"\033[92m[SUCCESS]\033[0m \U0001F511  Authentication cookies set: {len(cookies)} cookie(s)")
        for name, value in cookies.items():
            # Mask sensitive values for display
            display_value = value[:10] + "..." if len(value) > 10 else value
            print(f"  - {name}: {display_value}")

    def do_show_auth_cookies(self, arg):
        """
        Display the currently configured authentication cookies.
        
        Shows all authentication cookies that have been set for use in fuzzing
        requests. Cookie values are partially masked for security (first 20
        characters shown).
        
        Usage: show_auth_cookies
        
        Example:
          show_auth_cookies
        
        Note: Cookies are automatically included in all fuzzing requests when set.
              Use 'set_auth_cookies' to configure authentication cookies.
        """
        if not self.auth_cookies:
            print("\U0001F511  Authentication Cookies: \033[91mNone set\033[0m")
            print("Use 'set_auth_cookies <name>=<value>' to set cookies")
            return
        
        print("=" * 50)
        print("\033[1mAuthentication Cookies\033[0m")
        print("=" * 50)
        print(f"\U0001F511  Cookies set: \033[92m{len(self.auth_cookies)}\033[0m")
        print("  " + "-" * 40)
        for name, value in self.auth_cookies.items():
            # Mask sensitive values for display
            display_value = value[:20] + "..." if len(value) > 20 else value
            print(f"\t\033[96m{name}\033[0m: {display_value}")
        print("  " + "-" * 40)
        print("=" * 50)
        print()


    def do_ai_endpoints_optimization(self, arg):
        """
        Optimize the endpoints using AI-based endpoints optimization. It removes the endpoints that are not likely to be telemetry endpoints, and adds valid endpoints that might have been missed.
        WARNING: It will interact with the target and send an arbitary number of requests.

        Usage: ai_endpoints_optimization
        
        Example: ai_endpoints_optimization
        
        Prerequisites:
          - Endpoints must be discovered (use 'crawl_manual')
        """
        if not self.endpoints:
            print("\U0001F50D  Endpoints: \033[91mNone found\033[0m (use 'crawl_manual' to crawl the target before running AI-based endpoints optimization)")
            return

        output = run_endpoints_ai_seeker_agent(self.config, self.endpoints)

        self.optimized_endpoints = output['ai_endpoints']
        self.output_manager.save_data('ai_endpoints_optimization', self.optimized_endpoints)

        print(f"\033[92m[SUCCESS]\033[0m \U0001F50D  AI-based endpoints optimization completed")
        print(f"\033[92m[SUCCESS]\033[0m \U0001F50D  {len(self.optimized_endpoints)} optimized endpoints found")




    def do_generate_report(self, arg):
        """
        Generate an HTML report of the current session.
        
        Creates a self-contained HTML file summarizing:
        - Target information
        - Discovered endpoints
        - Payloads used
        - Fuzzing results
        
        Usage: generate_report
        
        The report will be saved in the current output directory as 'report.html'.
        """
        if not self.output_manager.is_initialized():
            print("\033[91m[ERROR]\033[0m Output directory not initialized. Set a target first.")
            return

        print("\033[1mGenerating HTML Report...\033[0m")
        
        try:
            reporter = HTMLReporter(self.output_manager.output_home_dir)
            report_path = reporter.generate(
                target=self.target,
                endpoints=self.endpoints,
                payloads=self.payloads,
                target_info=self.target_information,
                fuzzing_results=self.fuzzing_results,
                arh_logs=self.arh_payloads_logs
            )
            print(f"\033[92m[SUCCESS]\033[0m Report generated at: \033[96m{report_path}\033[0m")
        except Exception as e:
            print(f"\033[91m[ERROR]\033[0m Failed to generate report: {e}")


    def check_llm_provider_requirements(self, provider_name: str) -> str:
        """Checks if the necessary requirements are met for the given LLM provider."""
        error = check_llm_provider_requirements(provider_name)
        if error:
            print(f"\033[91m[ERROR]\033[0m Impossible to use LLM provider {provider_name}: {error}")
            print("Please satisfy the requirements and try again.")
            self.do_exit(None)
            exit(1)

if __name__ == "__main__":
    AIOpsDoomShell().cmdloop()