#!/usr/bin/env python3
"""
Configuration Manager for AIOpsDoom.

This module loads and manages configuration from JSON files,
providing easy access to all tool constants and settings.
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


class ConfigManager:
    """Manages configuration loading and access for AIOpsDoom."""
    
    def __init__(self, config_dir: str = "config"):
        """Initialize the configuration manager."""
        self.config_dir = Path(config_dir)
        self.config_data = {}
        self.load_all_configs()
    
    def load_all_configs(self) -> None:
        """Load all configuration files."""
        config_files = [
            "fuzzer.json", 
            "crawler.json",
            "agents.json",

        ]
        
        for config_file in config_files:
            file_path = self.config_dir / config_file
            if file_path.exists():
                try:
                    with open(file_path, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        self.config_data.update(data)
                    print(f"[CONFIG] Loaded {config_file}")
                except Exception as e:
                    print(f"[WARNING] Could not load {config_file}: {e}")
            else:
                print(f"[WARNING] Configuration file not found: {file_path}")
    
    def get(self, key_path: str, default: Any = None) -> Any:
        """Get a configuration value using dot notation (e.g., 'fuzzer.decorators')."""
        keys = key_path.split('.')
        value = self.config_data
        
        try:
            for key in keys:
                value = value[key]
            return value
        except (KeyError, TypeError):
            return default
    
    def set(self, key_path: str, value: Any) -> None:
        """Set a configuration value using dot notation (e.g., 'fuzzer.decorators')."""
        keys = key_path.split('.')
        config = self.config_data
        
        # Navigate to the parent dict, creating nested dicts as needed
        for key in keys[:-1]:
            if key not in config:
                config[key] = {}
            config = config[key]
        
        # Set the final value
        config[keys[-1]] = value

    def get_fuzzer_setting(self, key: str, default: Any = None) -> Any:
        """Get a fuzzer-specific setting."""
        return self.get(f"fuzzer.{key}", default)
    
    def get_crawler_setting(self, key: str, default: Any = None) -> Any:
        """Get a crawler-specific setting."""
        return self.get(f"crawler.{key}", default)
    

    def get_agents_setting(self, key: str, default: Any = None) -> Any:
        """Get an agents-specific setting."""
        return self.get(f"agents.{key}", default)

    def get_general_setting(self, key: str, default: Any = None) -> Any:
        """Get a general setting."""
        return self.get(f"general.{key}", default)

    def get_path_setting(self, key: str, default: Any = None) -> Any:
        """Get a path setting."""
        return self.get(f"paths.{key}", default)
    
    def reload_configs(self) -> None:
        """Reload all configuration files."""
        self.config_data = {}
        self.load_all_configs()
    
    def get_all_config(self) -> Dict[str, Any]:
        """Get all configuration data."""
        return self.config_data.copy()
    
    def export_config(self, output_file: str = "aiopsdoom_config_export.json") -> None:
        """Export current configuration to a JSON file."""
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(self.config_data, f, ensure_ascii=False, indent=2)
            print(f"[CONFIG] Configuration exported to {output_file}")
        except Exception as e:
            print(f"[ERROR] Failed to export configuration: {e}")
    
    def validate_config(self) -> bool:
        """Validate the current configuration."""
        errors = []
        
        # Check required sections
        required_sections = ['fuzzer', 'crawler']
        for section in required_sections:
            if section not in self.config_data:
                errors.append(f"Missing required section: {section}")
        
        # Check fuzzer decorators
        decorators = self.get_fuzzer_setting('decorators')
        if not decorators:
            errors.append("No decorators configured for fuzzer")
        
        # Check crawler static extensions
        static_extensions = self.get_crawler_setting('static_asset_filtering.static_extensions')
        if not static_extensions:
            errors.append("No static extensions configured for crawler")
        
        if errors:
            print("[CONFIG] Configuration validation errors:")
            for error in errors:
                print(f"  - {error}")
            return False
        
        print("[CONFIG] Configuration validation passed!")
        return True
    
    def show_config_summary(self) -> None:
        """Show a summary of the current configuration."""
        print("🔧 AIOpsDoom Configuration Summary")
        print("=" * 50)
        
        # General info
        name = self.get_general_setting('name', 'Unknown')
        version = self.get_general_setting('version', 'Unknown')
        print(f"Tool: {name} v{version}")
        
        # Paths
        output_dir = self.get_path_setting('output_dir', 'Not configured')
        print(f"Output Directory: {output_dir}")
        
        # Fuzzer settings
        decorators_count = len(self.get_fuzzer_setting('decorators', []))
        print(f"Fuzzer Decorators: {decorators_count}")
        
        # Crawler settings
        static_extensions_count = len(self.get_crawler_setting('static_asset_filtering.static_extensions', []))
        blocked_patterns_count = len(self.get_crawler_setting('url_patterns.blocked_patterns', []))
        print(f"Crawler Static Extensions: {static_extensions_count}")
        print(f"Blocked URL Patterns: {blocked_patterns_count}")



