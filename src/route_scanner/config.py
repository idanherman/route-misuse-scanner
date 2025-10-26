"""
Configuration management for Route Misuse Scanner.

Handles loading, validation, and merging of YAML configuration files
with CLI argument overrides.
"""

import os
import yaml
from typing import Dict, Any, Optional, List
from pathlib import Path


class ConfigError(Exception):
    """Raised when configuration is invalid or missing required values."""
    pass


class Config:
    """Configuration manager for the route scanner."""
    
    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize configuration.
        
        Args:
            config_path: Path to YAML config file. If None, uses default location.
        """
        self.config_path = config_path or self._find_config_file()
        self._config = self._load_config()
        self._validate_config()
    
    def _find_config_file(self) -> str:
        """Find the configuration file in standard locations."""
        possible_paths = [
            "config/rules.yml",
            "./config/rules.yml",
            os.path.expanduser("~/.route-scanner/rules.yml"),
            "/etc/route-scanner/rules.yml"
        ]
        
        for path in possible_paths:
            if os.path.exists(path):
                return path
        
        # Return default path even if it doesn't exist
        return "config/rules.yml"
    
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from YAML file."""
        if not os.path.exists(self.config_path):
            raise ConfigError(f"Configuration file not found: {self.config_path}")
        
        try:
            with open(self.config_path, 'r') as f:
                config = yaml.safe_load(f)
                return config or {}
        except yaml.YAMLError as e:
            raise ConfigError(f"Invalid YAML in config file: {e}")
        except Exception as e:
            raise ConfigError(f"Error reading config file: {e}")
    
    def _validate_config(self):
        """Validate configuration and set defaults."""
        # Set defaults for missing sections
        defaults = {
            'loki': {
                'gateway_url': '',
                'tenant': 'network',
                'auth': {'method': 'cookie', 'cookie': '', 'token': '', 'username': '', 'password': ''},
                'timeout': 30,
                'insecure': False,
                'retry_attempts': 3,
                'retry_delay': 1
            },
            'patterns': {
                'route_patterns': {
                    'apps_domain': '*.apps.{domain}',
                    'additional_patterns': ['*.apps.{domain}'],
                    'custom_regex': []
                },
                'allowed_patterns': ['*.internal.{domain}', '*.cluster.local', 'localhost', '127.0.0.1'],
                'blocked_patterns': ['*.apps.{domain}']
            },
            'scope': {
                'namespaces': {'include': [], 'exclude': ['kube-system', 'openshift-*', 'default'], 'mode': 'all'},
                'deployments': {'include': [], 'exclude': [], 'label_selectors': {'include': {}, 'exclude': {}}}
            },
            'scanning': {
                'resources': {'deployments': True, 'configmaps': True, 'secrets': True, 'services': False, 'routes': False},
                'secrets': {'max_size_bytes': 65536, 'decode_base64': True, 'decode_nested_base64': True, 'printable_threshold': 0.80},
                'containers': {'scan_env_vars': True, 'scan_args': True, 'scan_commands': True, 'scan_volumes': True}
            },
            'flow_analysis': {
                'vip': {'required': '', 'patterns': []},
                'time_range': 600,
                'limit': 10000,
                'filters': {'min_flows': 1, 'dstaddr_patterns': [], 'dstaddr_exclude': []}
            },
            'severity': {
                'levels': {
                    'critical': ['FOUND_IN_CONFIG', 'HARDCODED_IN_SECRET'],
                    'warning': ['LIKELY_HARDCODED', 'SUSPICIOUS_PATTERN'],
                    'info': ['FOUND_IN_LOGS', 'PATTERN_DETECTED']
                },
                'thresholds': {'critical_count': 1, 'warning_count': 3, 'info_count': 10}
            },
            'output': {
                'format': 'json',
                'files': {'directory': '.', 'pattern': 'route_audit_{namespace}_{timestamp}.{format}', 'include_timestamp': True},
                'console': {'verbose': True, 'show_progress': True, 'show_summary': True, 'dump_first_n': 0},
                'content': {'include_flows': False, 'include_matches': True, 'include_context': True, 'context_window': 80}
            },
            'advanced': {
                'regex_flags': {'case_insensitive': False, 'multiline': False, 'dotall': False},
                'performance': {'parallel_processing': True, 'max_workers': 4, 'batch_size': 100, 'max_memory_mb': 512},
                'debug': {'enabled': False, 'level': 'INFO', 'save_intermediate': False, 'intermediate_dir': './debug'}
            }
        }
        
        # Merge defaults with loaded config
        self._config = self._deep_merge(defaults, self._config)
        
        # Validate required fields
        self._validate_required_fields()
    
    def _deep_merge(self, base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        """Deep merge two dictionaries."""
        result = base.copy()
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._deep_merge(result[key], value)
            else:
                result[key] = value
        return result
    
    def _validate_required_fields(self):
        """Validate that required configuration fields are present."""
        required_fields = [
            'loki.gateway_url',
            'loki.auth.method'
        ]
        
        for field in required_fields:
            if not self._get_nested_value(field):
                raise ConfigError(f"Required configuration field missing: {field}")
    
    def _get_nested_value(self, key_path: str) -> Any:
        """Get a nested value from config using dot notation."""
        keys = key_path.split('.')
        value = self._config
        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return None
        return value
    
    def get(self, key_path: str, default: Any = None) -> Any:
        """
        Get a configuration value using dot notation.
        
        Args:
            key_path: Dot-separated path to the config value
            default: Default value if key not found
            
        Returns:
            Configuration value or default
        """
        value = self._get_nested_value(key_path)
        return value if value is not None else default
    
    def set(self, key_path: str, value: Any):
        """
        Set a configuration value using dot notation.
        
        Args:
            key_path: Dot-separated path to the config value
            value: Value to set
        """
        keys = key_path.split('.')
        config = self._config
        for key in keys[:-1]:
            if key not in config:
                config[key] = {}
            config = config[key]
        config[keys[-1]] = value
    
    def update_from_cli(self, cli_args: Dict[str, Any]):
        """
        Update configuration from CLI arguments.
        
        Args:
            cli_args: Dictionary of CLI arguments
        """
        # Map CLI arguments to config paths
        cli_mappings = {
            'gateway_url': 'loki.gateway_url',
            'tenant': 'loki.tenant',
            'cookie': 'loki.auth.cookie',
            'token': 'loki.auth.token',
            'username': 'loki.auth.username',
            'password': 'loki.auth.password',
            'insecure': 'loki.insecure',
            'timeout': 'loki.timeout',
            'projects': 'scope.namespaces.include',
            'vip': 'flow_analysis.vip.required',
            'time_range': 'flow_analysis.time_range',
            'limit': 'flow_analysis.limit',
            'out_prefix': 'output.files.pattern',
            'quiet': 'output.console.verbose',
            'dump_first': 'output.console.dump_first_n'
        }
        
        for cli_key, config_path in cli_mappings.items():
            if cli_key in cli_args and cli_args[cli_key] is not None:
                # Handle special cases
                if cli_key == 'quiet':
                    self.set(config_path, not cli_args[cli_key])
                elif cli_key == 'projects':
                    # Handle 'all' projects
                    if cli_args[cli_key] == 'all':
                        self.set('scope.namespaces.mode', 'all')
                    else:
                        projects = [p.strip() for p in cli_args[cli_key].split(',') if p.strip()]
                        self.set(config_path, projects)
                        self.set('scope.namespaces.mode', 'include')
                else:
                    self.set(config_path, cli_args[cli_key])
    
    def get_loki_config(self) -> Dict[str, Any]:
        """Get Loki-specific configuration."""
        return self.get('loki', {})
    
    def get_patterns_config(self) -> Dict[str, Any]:
        """Get pattern matching configuration."""
        return self.get('patterns', {})
    
    def get_scope_config(self) -> Dict[str, Any]:
        """Get scope configuration."""
        return self.get('scope', {})
    
    def get_scanning_config(self) -> Dict[str, Any]:
        """Get scanning configuration."""
        return self.get('scanning', {})
    
    def get_flow_analysis_config(self) -> Dict[str, Any]:
        """Get flow analysis configuration."""
        return self.get('flow_analysis', {})
    
    def get_severity_config(self) -> Dict[str, Any]:
        """Get severity configuration."""
        return self.get('severity', {})
    
    def get_output_config(self) -> Dict[str, Any]:
        """Get output configuration."""
        return self.get('output', {})
    
    def get_advanced_config(self) -> Dict[str, Any]:
        """Get advanced configuration."""
        return self.get('advanced', {})
    
    def is_verbose(self) -> bool:
        """Check if verbose output is enabled."""
        return self.get('output.console.verbose', True)
    
    def get_namespaces_to_scan(self) -> List[str]:
        """
        Get list of namespaces to scan based on configuration.
        
        Returns:
            List of namespace names to scan
        """
        mode = self.get('scope.namespaces.mode', 'all')
        include = self.get('scope.namespaces.include', [])
        exclude = self.get('scope.namespaces.exclude', [])
        
        if mode == 'all':
            # This would need to be resolved by calling the K8s API
            # For now, return empty list to indicate "all"
            return []
        elif mode == 'include':
            return include
        else:
            # This would need to be resolved by calling the K8s API
            # and filtering out excluded namespaces
            return []
    
    def should_scan_resource(self, resource_type: str) -> bool:
        """
        Check if a resource type should be scanned.
        
        Args:
            resource_type: Type of resource (deployments, configmaps, secrets, etc.)
            
        Returns:
            True if resource should be scanned
        """
        return self.get(f'scanning.resources.{resource_type}', False)
    
    def get_route_patterns(self) -> List[str]:
        """Get all route patterns to detect."""
        patterns = []
        
        # Add apps domain pattern
        apps_domain = self.get('patterns.route_patterns.apps_domain', '*.apps.{domain}')
        patterns.append(apps_domain)
        
        # Add additional patterns
        additional = self.get('patterns.route_patterns.additional_patterns', [])
        patterns.extend(additional)
        
        # Add custom regex patterns
        custom = self.get('patterns.route_patterns.custom_regex', [])
        patterns.extend(custom)
        
        return patterns
    
    def get_allowed_patterns(self) -> List[str]:
        """Get patterns that are allowed (not violations)."""
        return self.get('patterns.allowed_patterns', [])
    
    def get_blocked_patterns(self) -> List[str]:
        """Get patterns that are always violations."""
        return self.get('patterns.blocked_patterns', [])
    
    def get_severity_level(self, status: str) -> str:
        """
        Get severity level for a given status.
        
        Args:
            status: Status string (e.g., 'FOUND_IN_CONFIG')
            
        Returns:
            Severity level (critical, warning, info)
        """
        levels = self.get('severity.levels', {})
        for level, statuses in levels.items():
            if status in statuses:
                return level
        return 'info'  # Default to info level
    
    def save_config(self, path: Optional[str] = None):
        """
        Save current configuration to file.
        
        Args:
            path: Path to save config. If None, uses original path.
        """
        save_path = path or self.config_path
        with open(save_path, 'w') as f:
            yaml.dump(self._config, f, default_flow_style=False, indent=2)
