"""
Command-line interface for Route Misuse Scanner.

Handles argument parsing and configuration override logic.
"""

import argparse
import sys
from typing import Dict, Any, Optional


class CLI:
    """Command-line interface for the route scanner."""
    
    def __init__(self):
        """Initialize CLI parser."""
        self.parser = self._create_parser()
    
    def _create_parser(self) -> argparse.ArgumentParser:
        """Create argument parser with all options."""
        parser = argparse.ArgumentParser(
            description="Route Misuse Scanner - Detect improper route usage in OpenShift applications",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  # Basic usage with config file
  python main.py --config config/rules.yml

  # Override specific settings
  python main.py --gateway-url https://loki.example.com --vip 10.0.0.1 --projects ns1,ns2

  # Use all namespaces with custom output
  python main.py --projects all --out-prefix my_audit --format yaml

  # Quiet mode with specific time range
  python main.py --quiet --time-range 3600 --limit 5000
            """
        )
        
        # Configuration file
        parser.add_argument(
            '--config', '-c',
            type=str,
            default='config/rules.yml',
            help='Path to configuration file (default: config/rules.yml)'
        )
        
        # Loki settings
        loki_group = parser.add_argument_group('Loki Configuration')
        loki_group.add_argument(
            '--gateway-url',
            type=str,
            help='Loki gateway URL (overrides config)'
        )
        loki_group.add_argument(
            '--tenant',
            type=str,
            help='Loki tenant (overrides config)'
        )
        loki_group.add_argument(
            '--cookie',
            type=str,
            help='Cookie header value for authentication'
        )
        loki_group.add_argument(
            '--token',
            type=str,
            help='Bearer token for authentication'
        )
        loki_group.add_argument(
            '--username',
            type=str,
            help='Username for basic authentication'
        )
        loki_group.add_argument(
            '--password',
            type=str,
            help='Password for basic authentication'
        )
        loki_group.add_argument(
            '--insecure',
            action='store_true',
            help='Skip TLS verification'
        )
        loki_group.add_argument(
            '--timeout',
            type=int,
            help='Request timeout in seconds'
        )
        
        # Scope settings
        scope_group = parser.add_argument_group('Scope Configuration')
        scope_group.add_argument(
            '--projects',
            type=str,
            help='Namespaces to scan (comma-separated) or "all" for all namespaces'
        )
        scope_group.add_argument(
            '--vip',
            type=str,
            help='VIP address to filter flows (required)'
        )
        
        # Flow analysis
        flow_group = parser.add_argument_group('Flow Analysis')
        flow_group.add_argument(
            '--time-range',
            type=int,
            help='Time range in seconds to look back (default: 600)'
        )
        flow_group.add_argument(
            '--limit',
            type=int,
            help='Maximum number of results from Loki (default: 10000)'
        )
        
        # Output settings
        output_group = parser.add_argument_group('Output Configuration')
        output_group.add_argument(
            '--out-prefix',
            type=str,
            help='Output file prefix (overrides config pattern)'
        )
        output_group.add_argument(
            '--format',
            choices=['json', 'yaml', 'csv'],
            help='Output format (json, yaml, csv)'
        )
        output_group.add_argument(
            '--output-dir',
            type=str,
            help='Output directory for reports'
        )
        output_group.add_argument(
            '--quiet',
            action='store_true',
            help='Reduce console output (opposite of verbose)'
        )
        output_group.add_argument(
            '--verbose',
            action='store_true',
            help='Enable verbose output (overrides quiet)'
        )
        output_group.add_argument(
            '--dump-first',
            type=int,
            help='Dump first N parsed records for debugging'
        )
        
        # Pattern settings
        pattern_group = parser.add_argument_group('Pattern Configuration')
        pattern_group.add_argument(
            '--apps-domain',
            type=str,
            help='Apps domain for pattern matching'
        )
        pattern_group.add_argument(
            '--allowed-patterns',
            type=str,
            help='Comma-separated list of allowed patterns (not violations)'
        )
        pattern_group.add_argument(
            '--blocked-patterns',
            type=str,
            help='Comma-separated list of blocked patterns (always violations)'
        )
        
        # Scanning settings
        scan_group = parser.add_argument_group('Scanning Configuration')
        scan_group.add_argument(
            '--scan-deployments',
            action='store_true',
            help='Scan deployments (default: true)'
        )
        scan_group.add_argument(
            '--scan-configmaps',
            action='store_true',
            help='Scan configmaps (default: true)'
        )
        scan_group.add_argument(
            '--scan-secrets',
            action='store_true',
            help='Scan secrets (default: true)'
        )
        scan_group.add_argument(
            '--no-scan-deployments',
            action='store_true',
            help='Skip deployment scanning'
        )
        scan_group.add_argument(
            '--no-scan-configmaps',
            action='store_true',
            help='Skip configmap scanning'
        )
        scan_group.add_argument(
            '--no-scan-secrets',
            action='store_true',
            help='Skip secret scanning'
        )
        
        # Advanced settings
        advanced_group = parser.add_argument_group('Advanced Configuration')
        advanced_group.add_argument(
            '--max-secret-size',
            type=int,
            help='Maximum secret size to scan in bytes'
        )
        advanced_group.add_argument(
            '--decode-nested-base64',
            action='store_true',
            help='Decode nested base64 in secrets'
        )
        advanced_group.add_argument(
            '--no-decode-nested-base64',
            action='store_true',
            help='Skip nested base64 decoding'
        )
        advanced_group.add_argument(
            '--context-window',
            type=int,
            help='Context window size for snippets'
        )
        
        # Debug settings
        debug_group = parser.add_argument_group('Debug Configuration')
        debug_group.add_argument(
            '--debug',
            action='store_true',
            help='Enable debug mode'
        )
        debug_group.add_argument(
            '--test-connection',
            action='store_true',
            help='Test Loki connection and exit'
        )
        debug_group.add_argument(
            '--validate-config',
            action='store_true',
            help='Validate configuration and exit'
        )
        debug_group.add_argument(
            '--list-namespaces',
            action='store_true',
            help='List available namespaces and exit'
        )
        
        return parser
    
    def parse_args(self, args: Optional[list] = None) -> argparse.Namespace:
        """
        Parse command line arguments.
        
        Args:
            args: Optional list of arguments (default: sys.argv[1:])
            
        Returns:
            Parsed arguments namespace
        """
        if args is None:
            args = sys.argv[1:]
        
        parsed_args = self.parser.parse_args(args)
        
        # Handle verbose/quiet logic
        if parsed_args.verbose and parsed_args.quiet:
            print("Warning: Both --verbose and --quiet specified, using verbose mode")
            parsed_args.quiet = False
        
        return parsed_args
    
    def args_to_dict(self, args: argparse.Namespace) -> Dict[str, Any]:
        """
        Convert parsed arguments to dictionary.
        
        Args:
            args: Parsed arguments namespace
            
        Returns:
            Dictionary of arguments
        """
        return vars(args)
    
    def get_config_overrides(self, args: argparse.Namespace) -> Dict[str, Any]:
        """
        Get configuration overrides from CLI arguments.
        
        Args:
            args: Parsed arguments namespace
            
        Returns:
            Dictionary of configuration overrides
        """
        overrides = {}
        
        # Loki settings
        if args.gateway_url:
            overrides['loki.gateway_url'] = args.gateway_url
        if args.tenant:
            overrides['loki.tenant'] = args.tenant
        if args.cookie:
            overrides['loki.auth.cookie'] = args.cookie
        if args.token:
            overrides['loki.auth.token'] = args.token
        if args.username:
            overrides['loki.auth.username'] = args.username
        if args.password:
            overrides['loki.auth.password'] = args.password
        if args.insecure is not None:
            overrides['loki.insecure'] = args.insecure
        if args.timeout:
            overrides['loki.timeout'] = args.timeout
        
        # Scope settings
        if args.projects:
            if args.projects.lower() == 'all':
                overrides['scope.namespaces.mode'] = 'all'
            else:
                projects = [p.strip() for p in args.projects.split(',') if p.strip()]
                overrides['scope.namespaces.include'] = projects
                overrides['scope.namespaces.mode'] = 'include'
        
        if args.vip:
            overrides['flow_analysis.vip.required'] = args.vip
        
        # Flow analysis
        if args.time_range:
            overrides['flow_analysis.time_range'] = args.time_range
        if args.limit:
            overrides['flow_analysis.limit'] = args.limit
        
        # Output settings
        if args.out_prefix:
            overrides['output.files.pattern'] = args.out_prefix
        if args.format:
            overrides['output.format'] = args.format
        if args.output_dir:
            overrides['output.files.directory'] = args.output_dir
        if args.quiet is not None:
            overrides['output.console.verbose'] = not args.quiet
        if args.verbose is not None:
            overrides['output.console.verbose'] = args.verbose
        if args.dump_first:
            overrides['output.console.dump_first_n'] = args.dump_first
        
        # Pattern settings
        if args.apps_domain:
            overrides['patterns.route_patterns.apps_domain'] = args.apps_domain
        if args.allowed_patterns:
            patterns = [p.strip() for p in args.allowed_patterns.split(',') if p.strip()]
            overrides['patterns.allowed_patterns'] = patterns
        if args.blocked_patterns:
            patterns = [p.strip() for p in args.blocked_patterns.split(',') if p.strip()]
            overrides['patterns.blocked_patterns'] = patterns
        
        # Scanning settings
        if args.scan_deployments or args.no_scan_deployments:
            overrides['scanning.resources.deployments'] = args.scan_deployments and not args.no_scan_deployments
        if args.scan_configmaps or args.no_scan_configmaps:
            overrides['scanning.resources.configmaps'] = args.scan_configmaps and not args.no_scan_configmaps
        if args.scan_secrets or args.no_scan_secrets:
            overrides['scanning.resources.secrets'] = args.scan_secrets and not args.no_scan_secrets
        
        # Advanced settings
        if args.max_secret_size:
            overrides['scanning.secrets.max_size_bytes'] = args.max_secret_size
        if args.decode_nested_base64 or args.no_decode_nested_base64:
            overrides['scanning.secrets.decode_nested_base64'] = args.decode_nested_base64 and not args.no_decode_nested_base64
        if args.context_window:
            overrides['output.content.context_window'] = args.context_window
        
        # Debug settings
        if args.debug:
            overrides['advanced.debug.enabled'] = True
        
        return overrides
    
    def print_help(self):
        """Print help message."""
        self.parser.print_help()
    
    def print_version(self):
        """Print version information."""
        try:
            from . import __version__
            print(f"Route Misuse Scanner version {__version__}")
        except ImportError:
            print("Route Misuse Scanner version unknown")
    
    def validate_args(self, args: argparse.Namespace) -> List[str]:
        """
        Validate command line arguments.
        
        Args:
            args: Parsed arguments namespace
            
        Returns:
            List of validation errors
        """
        errors = []
        
        # Check required arguments
        if not args.vip and not args.config:
            errors.append("Either --vip or --config must be specified")
        
        # Check mutually exclusive options
        if args.verbose and args.quiet:
            errors.append("--verbose and --quiet are mutually exclusive")
        
        if args.scan_deployments and args.no_scan_deployments:
            errors.append("--scan-deployments and --no-scan-deployments are mutually exclusive")
        
        if args.scan_configmaps and args.no_scan_configmaps:
            errors.append("--scan-configmaps and --no-scan-configmaps are mutually exclusive")
        
        if args.scan_secrets and args.no_scan_secrets:
            errors.append("--scan-secrets and --no-scan-secrets are mutually exclusive")
        
        if args.decode_nested_base64 and args.no_decode_nested_base64:
            errors.append("--decode-nested-base64 and --no-decode-nested-base64 are mutually exclusive")
        
        # Check value ranges
        if args.time_range and args.time_range <= 0:
            errors.append("--time-range must be positive")
        
        if args.limit and args.limit <= 0:
            errors.append("--limit must be positive")
        
        if args.timeout and args.timeout <= 0:
            errors.append("--timeout must be positive")
        
        if args.dump_first and args.dump_first < 0:
            errors.append("--dump-first must be non-negative")
        
        if args.context_window and args.context_window <= 0:
            errors.append("--context-window must be positive")
        
        if args.max_secret_size and args.max_secret_size <= 0:
            errors.append("--max-secret-size must be positive")
        
        return errors
