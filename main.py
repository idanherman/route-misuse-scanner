#!/usr/bin/env python3
"""
Route Misuse Scanner - Main Entry Point

A tool for detecting improper route usage in OpenShift applications.
Scans network flows and Kubernetes resources for hardcoded routes.
"""

import sys
import os
from pathlib import Path

# Add src directory to Python path
src_path = Path(__file__).parent / 'src'
sys.path.insert(0, str(src_path))

from route_scanner.config import Config, ConfigError
from route_scanner.cli import CLI
from route_scanner.loki_client import LokiClient, LokiError
from route_scanner.k8s_scanner import K8sScanner, K8sError
from route_scanner.pattern_matcher import create_pattern_matcher_from_config
from route_scanner.reporter import ReportGenerator


def main():
    """Main entry point for the route scanner."""
    try:
        # Parse command line arguments
        cli = CLI()
        args = cli.parse_args()
        
        # Validate arguments
        validation_errors = cli.validate_args(args)
        if validation_errors:
            print("Error: Invalid arguments:")
            for error in validation_errors:
                print(f"  - {error}")
            sys.exit(1)
        
        # Handle special commands
        if args.test_connection:
            return test_connection(args)
        elif args.validate_config:
            return validate_config(args)
        elif args.list_namespaces:
            return list_namespaces(args)
        
        # Load configuration
        try:
            config = Config(args.config)
        except ConfigError as e:
            print(f"Configuration error: {e}")
            sys.exit(1)
        
        # Apply CLI overrides
        overrides = cli.get_config_overrides(args)
        for key, value in overrides.items():
            config.set(key, value)
        
        # Validate required settings
        if not config.get('loki.gateway_url'):
            print("Error: Loki gateway URL is required")
            print("Set it via --gateway-url or in config file")
            sys.exit(1)
        
        if not config.get('flow_analysis.vip.required'):
            print("Error: VIP address is required")
            print("Set it via --vip or in config file")
            sys.exit(1)
        
        # Run the scanner
        return run_scanner(config, args)
        
    except KeyboardInterrupt:
        print("\nOperation cancelled by user")
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e}")
        if args.debug if 'args' in locals() else False:
            import traceback
            traceback.print_exc()
        sys.exit(1)


def test_connection(args):
    """Test Loki connection."""
    print("Testing Loki connection...")
    
    try:
        config = Config(args.config)
        overrides = CLI().get_config_overrides(args)
        for key, value in overrides.items():
            config.set(key, value)
        
        loki_config = config.get_loki_config()
        loki_client = LokiClient(loki_config)
        
        if loki_client.test_connection(verbose=True):
            print("✓ Connection successful")
            return 0
        else:
            print("✗ Connection failed")
            return 1
            
    except Exception as e:
        print(f"✗ Connection test failed: {e}")
        return 1


def validate_config(args):
    """Validate configuration file."""
    print("Validating configuration...")
    
    try:
        config = Config(args.config)
        print("✓ Configuration is valid")
        return 0
    except ConfigError as e:
        print(f"✗ Configuration error: {e}")
        return 1


def list_namespaces(args):
    """List available namespaces."""
    print("Listing namespaces...")
    
    try:
        config = Config(args.config)
        k8s_scanner = K8sScanner(config.get_scanning_config(), None)
        namespaces = k8s_scanner.get_namespaces()
        
        if namespaces:
            print("Available namespaces:")
            for ns in sorted(namespaces):
                print(f"  {ns}")
        else:
            print("No namespaces found")
        
        return 0
    except Exception as e:
        print(f"Error listing namespaces: {e}")
        return 1


def run_scanner(config, args):
    """Run the main scanning process."""
    verbose = config.is_verbose()
    
    if verbose:
        print("Route Misuse Scanner")
        print("=" * 50)
    
    # Initialize components
    try:
        # Loki client
        loki_config = config.get_loki_config()
        loki_client = LokiClient(loki_config)
        
        # Pattern matcher
        pattern_config = config.get_patterns_config()
        pattern_matcher = create_pattern_matcher_from_config(pattern_config)
        
        # K8s scanner
        scanning_config = config.get_scanning_config()
        k8s_scanner = K8sScanner(scanning_config, pattern_matcher)
        
        # Reporter
        output_config = config.get_output_config()
        reporter = ReportGenerator(output_config)
        
    except Exception as e:
        print(f"Error initializing components: {e}")
        return 1
    
    # Get namespaces to scan
    namespaces = get_namespaces_to_scan(config, k8s_scanner, verbose)
    if not namespaces:
        print("No namespaces to scan")
        return 0
    
    if verbose:
        print(f"Scanning {len(namespaces)} namespaces: {', '.join(namespaces)}")
    
    # Get flow analysis settings
    flow_config = config.get_flow_analysis_config()
    vip_required = flow_config.get('vip', {}).get('required', '')
    time_range = flow_config.get('time_range', 600)
    limit = flow_config.get('limit', 10000)
    
    # Process each namespace
    all_reports = []
    
    for i, namespace in enumerate(namespaces):
        if verbose:
            print(f"\nProcessing namespace: {namespace} ({i+1}/{len(namespaces)})")
        
        try:
            # Query Loki for flows
            if verbose:
                print("Querying Loki for flows...")
            
            loki_data = loki_client.query_namespace_flows(
                namespace, time_range, limit, verbose
            )
            
            # Analyze flows
            if verbose:
                print("Analyzing flows...")
            
            deployment_to_pods, flow_stats = loki_client.analyze_flows(
                loki_data, namespace, vip_required, verbose
            )
            
            # Print flow summary
            reporter.print_flow_summary(flow_stats)
            
            # Get DstAddr summary
            if verbose:
                print("Getting DstAddr summary...")
            
            dstaddr_summary = loki_client.get_dstaddr_summary(
                loki_data, namespace, verbose, 
                config.get('output.console.dump_first_n', 0)
            )
            flow_stats.update(dstaddr_summary)
            
            # Scan deployments
            if deployment_to_pods:
                if verbose:
                    print(f"Scanning {len(deployment_to_pods)} deployments...")
                
                deployment_results = []
                for deployment_name in sorted(deployment_to_pods.keys()):
                    if verbose:
                        print(f"  Scanning deployment: {deployment_name}")
                    
                    result = k8s_scanner.scan_deployment(namespace, deployment_name, verbose)
                    deployment_results.append(result.to_dict())
                
                # Create namespace report
                report = reporter.create_namespace_report(
                    namespace, deployment_results, flow_stats, loki_data
                )
                
                # Print results
                reporter.print_deployment_results(deployment_results)
                reporter.print_summary(report)
                
                # Save report
                output_path = reporter.save_report(report, namespace)
                if verbose:
                    print(f"Report saved: {output_path}")
                
                all_reports.append(report)
            else:
                if verbose:
                    print("No deployments with VIP flows found")
                
                # Create empty report
                report = reporter.create_namespace_report(
                    namespace, [], flow_stats, loki_data
                )
                all_reports.append(report)
        
        except Exception as e:
            print(f"Error processing namespace {namespace}: {e}")
            if verbose:
                import traceback
                traceback.print_exc()
            continue
    
    # Create combined report if multiple namespaces
    if len(all_reports) > 1:
        if verbose:
            print(f"\nCreating combined report for {len(all_reports)} namespaces...")
        
        combined_report = reporter.create_multi_namespace_report(all_reports)
        reporter.print_combined_summary(combined_report)
        
        # Save combined report
        combined_path = reporter.save_combined_report(combined_report)
        if verbose:
            print(f"Combined report saved: {combined_path}")
    
    if verbose:
        print("\nScan complete!")
    
    return 0


def get_namespaces_to_scan(config, k8s_scanner, verbose):
    """Get list of namespaces to scan based on configuration."""
    scope_config = config.get_scope_config()
    mode = scope_config.get('namespaces', {}).get('mode', 'all')
    include = scope_config.get('namespaces', {}).get('include', [])
    exclude = scope_config.get('namespaces', {}).get('exclude', [])
    
    if mode == 'all':
        # Get all namespaces
        all_namespaces = k8s_scanner.get_namespaces()
        if not all_namespaces:
            print("Warning: Could not retrieve namespaces from cluster")
            return []
        
        # Filter out excluded namespaces
        import fnmatch
        filtered_namespaces = []
        for ns in all_namespaces:
            excluded = False
            for pattern in exclude:
                if fnmatch.fnmatch(ns, pattern):
                    excluded = True
                    break
            if not excluded:
                filtered_namespaces.append(ns)
        
        if verbose:
            print(f"Found {len(filtered_namespaces)} namespaces (excluding: {exclude})")
        
        return filtered_namespaces
    
    elif mode == 'include':
        if verbose:
            print(f"Using specified namespaces: {include}")
        return include
    
    else:
        print(f"Unknown namespace mode: {mode}")
        return []


if __name__ == '__main__':
    sys.exit(main())
