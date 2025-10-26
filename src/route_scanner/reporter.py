"""
Report generation and output formatting.

Handles report creation, formatting, and file output.
"""

import json
import yaml
import csv
import time
from typing import Dict, Any, List, Optional
from pathlib import Path


class ReportGenerator:
    """Generates reports from scan results."""
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize report generator with configuration.
        
        Args:
            config: Output configuration
        """
        self.config = config
        self.output_config = config.get('output', {})
        self.files_config = self.output_config.get('files', {})
        self.console_config = self.output_config.get('console', {})
        self.content_config = self.output_config.get('content', {})
        
        # Output settings
        self.format = self.output_config.get('format', 'json')
        self.directory = self.files_config.get('directory', '.')
        self.pattern = self.files_config.get('pattern', 'route_audit_{namespace}_{timestamp}.{format}')
        self.include_timestamp = self.files_config.get('include_timestamp', True)
        
        # Console settings
        self.verbose = self.console_config.get('verbose', True)
        self.show_progress = self.console_config.get('show_progress', True)
        self.show_summary = self.console_config.get('show_summary', True)
        self.dump_first_n = self.console_config.get('dump_first_n', 0)
        
        # Content settings
        self.include_flows = self.content_config.get('include_flows', False)
        self.include_matches = self.content_config.get('include_matches', True)
        self.include_context = self.content_config.get('include_context', True)
        self.context_window = self.content_config.get('context_window', 80)
    
    def log(self, *args):
        """Log message if verbose mode is enabled."""
        if self.verbose:
            print(*args)
    
    def hr(self, title: str = ""):
        """Print horizontal rule with optional title."""
        if self.verbose:
            if title:
                print("=" * 10, title, "=" * 10)
            else:
                print("=" * 50)
    
    def create_namespace_report(self, namespace: str, deployment_results: List[Dict[str, Any]], 
                              flow_stats: Dict[str, Any], loki_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Create a report for a single namespace.
        
        Args:
            namespace: Namespace name
            deployment_results: List of deployment scan results
            flow_stats: Flow analysis statistics
            loki_data: Raw Loki data (optional)
            
        Returns:
            Report dictionary
        """
        report = {
            'namespace': namespace,
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'summary': self._create_summary(deployment_results, flow_stats),
            'deployments': deployment_results,
            'flow_analysis': flow_stats
        }
        
        # Add raw flow data if requested
        if self.include_flows and loki_data:
            report['raw_flows'] = loki_data
        
        return report
    
    def _create_summary(self, deployment_results: List[Dict[str, Any]], 
                       flow_stats: Dict[str, Any]) -> Dict[str, Any]:
        """Create summary statistics."""
        total_deployments = len(deployment_results)
        deployments_with_findings = sum(1 for result in deployment_results if result.get('findings'))
        total_findings = sum(len(result.get('findings', [])) for result in deployment_results)
        
        # Categorize findings by severity
        severity_counts = {'critical': 0, 'warning': 0, 'info': 0}
        for result in deployment_results:
            for finding in result.get('findings', []):
                severity = finding.get('severity', 'info')
                severity_counts[severity] += 1
        
        return {
            'total_deployments': total_deployments,
            'deployments_with_findings': deployments_with_findings,
            'total_findings': total_findings,
            'severity_breakdown': severity_counts,
            'flow_stats': {
                'total_flows': flow_stats.get('total_flows', 0),
                'vip_hits': flow_stats.get('vip_hits', 0),
                'vip_mapped_to_deployments': flow_stats.get('vip_mapped_to_deployments', 0)
            }
        }
    
    def save_report(self, report: Dict[str, Any], namespace: str) -> str:
        """
        Save report to file.
        
        Args:
            report: Report dictionary
            namespace: Namespace name
            
        Returns:
            Path to saved file
        """
        # Generate filename
        timestamp = time.strftime('%Y%m%d_%H%M%S') if self.include_timestamp else ''
        filename = self.pattern.format(
            namespace=namespace,
            timestamp=timestamp,
            format=self.format
        )
        
        # Ensure directory exists
        output_path = Path(self.directory) / filename
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Save based on format
        if self.format == 'json':
            with open(output_path, 'w') as f:
                json.dump(report, f, indent=2)
        elif self.format == 'yaml':
            with open(output_path, 'w') as f:
                yaml.dump(report, f, default_flow_style=False, indent=2)
        elif self.format == 'csv':
            self._save_csv_report(report, output_path)
        else:
            raise ValueError(f"Unsupported output format: {self.format}")
        
        return str(output_path)
    
    def _save_csv_report(self, report: Dict[str, Any], output_path: Path):
        """Save report as CSV."""
        with open(output_path, 'w', newline='') as f:
            writer = csv.writer(f)
            
            # Write header
            writer.writerow(['Namespace', 'Deployment', 'Status', 'Findings_Count', 'Severity', 'Host', 'Source', 'Context'])
            
            # Write data rows
            for deployment in report.get('deployments', []):
                deployment_name = deployment.get('deployment', '')
                status = deployment.get('status', '')
                findings = deployment.get('findings', [])
                
                if findings:
                    for finding in findings:
                        writer.writerow([
                            report.get('namespace', ''),
                            deployment_name,
                            status,
                            len(findings),
                            finding.get('severity', ''),
                            finding.get('host', ''),
                            finding.get('source', ''),
                            finding.get('context', '')
                        ])
                else:
                    writer.writerow([
                        report.get('namespace', ''),
                        deployment_name,
                        status,
                        0,
                        '',
                        '',
                        '',
                        ''
                    ])
    
    def print_summary(self, report: Dict[str, Any]):
        """Print summary to console."""
        if not self.show_summary:
            return
        
        summary = report.get('summary', {})
        namespace = report.get('namespace', '')
        
        self.hr(f"SUMMARY FOR {namespace}")
        print(f"Total deployments: {summary.get('total_deployments', 0)}")
        print(f"Deployments with findings: {summary.get('deployments_with_findings', 0)}")
        print(f"Total findings: {summary.get('total_findings', 0)}")
        
        severity_breakdown = summary.get('severity_breakdown', {})
        if any(severity_breakdown.values()):
            print("Severity breakdown:")
            for severity, count in severity_breakdown.items():
                if count > 0:
                    print(f"  {severity}: {count}")
        
        flow_stats = summary.get('flow_stats', {})
        if flow_stats.get('total_flows', 0) > 0:
            print(f"Flow analysis:")
            print(f"  Total flows: {flow_stats.get('total_flows', 0)}")
            print(f"  VIP hits: {flow_stats.get('vip_hits', 0)}")
            print(f"  VIP mapped to deployments: {flow_stats.get('vip_mapped_to_deployments', 0)}")
        
        self.hr()
    
    def print_deployment_results(self, deployment_results: List[Dict[str, Any]]):
        """Print deployment scan results."""
        if not self.verbose:
            return
        
        for result in deployment_results:
            deployment_name = result.get('deployment', '')
            status = result.get('status', '')
            findings = result.get('findings', [])
            
            print(f"Deployment: {deployment_name}")
            print(f"  Status: {status}")
            print(f"  Findings: {len(findings)}")
            
            if findings and self.include_matches:
                for i, finding in enumerate(findings[:5]):  # Show first 5 findings
                    print(f"    {i+1}. {finding.get('host', '')} ({finding.get('severity', '')})")
                    if self.include_context and finding.get('context'):
                        print(f"       Context: {finding.get('context', '')}")
                
                if len(findings) > 5:
                    print(f"    ... and {len(findings) - 5} more findings")
            print()
    
    def print_flow_summary(self, flow_stats: Dict[str, Any]):
        """Print flow analysis summary."""
        if not self.verbose:
            return
        
        self.hr("FLOW ANALYSIS")
        print(f"Total flows: {flow_stats.get('total_flows', 0)}")
        print(f"VIP hits: {flow_stats.get('vip_hits', 0)}")
        print(f"VIP mapped to deployments: {flow_stats.get('vip_mapped_to_deployments', 0)}")
        
        # Print DstAddr summary
        dstaddr_summary = flow_stats.get('dstaddr_summary', {})
        if dstaddr_summary:
            print("DstAddr summary:")
            for addr, count in sorted(dstaddr_summary.items(), key=lambda x: -x[1]):
                print(f"  {count:>8}  {addr}")
        
        # Print near misses
        near_misses = flow_stats.get('near_misses', [])
        if near_misses:
            print("Near misses:")
            for miss in near_misses[:5]:  # Show first 5
                print(f"  DstAddr={miss.get('dst_addr', '')!r} vs VIP={miss.get('vip_required', '')!r}")
        
        self.hr()
    
    def print_progress(self, current: int, total: int, operation: str = "Processing"):
        """Print progress indicator."""
        if not self.show_progress or not self.verbose:
            return
        
        percentage = (current / total) * 100 if total > 0 else 0
        print(f"{operation}: {current}/{total} ({percentage:.1f}%)")
    
    def create_multi_namespace_report(self, reports: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Create a combined report for multiple namespaces.
        
        Args:
            reports: List of namespace reports
            
        Returns:
            Combined report dictionary
        """
        combined_report = {
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'namespaces': reports,
            'summary': self._create_combined_summary(reports)
        }
        
        return combined_report
    
    def _create_combined_summary(self, reports: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Create summary for multiple namespaces."""
        total_namespaces = len(reports)
        total_deployments = sum(r.get('summary', {}).get('total_deployments', 0) for r in reports)
        total_findings = sum(r.get('summary', {}).get('total_findings', 0) for r in reports)
        
        # Combine severity breakdowns
        combined_severity = {'critical': 0, 'warning': 0, 'info': 0}
        for report in reports:
            severity_breakdown = report.get('summary', {}).get('severity_breakdown', {})
            for severity, count in severity_breakdown.items():
                combined_severity[severity] += count
        
        return {
            'total_namespaces': total_namespaces,
            'total_deployments': total_deployments,
            'total_findings': total_findings,
            'severity_breakdown': combined_severity
        }
    
    def print_combined_summary(self, combined_report: Dict[str, Any]):
        """Print summary for multiple namespaces."""
        if not self.show_summary:
            return
        
        summary = combined_report.get('summary', {})
        
        self.hr("COMBINED SUMMARY")
        print(f"Total namespaces: {summary.get('total_namespaces', 0)}")
        print(f"Total deployments: {summary.get('total_deployments', 0)}")
        print(f"Total findings: {summary.get('total_findings', 0)}")
        
        severity_breakdown = summary.get('severity_breakdown', {})
        if any(severity_breakdown.values()):
            print("Severity breakdown:")
            for severity, count in severity_breakdown.items():
                if count > 0:
                    print(f"  {severity}: {count}")
        
        self.hr()
    
    def save_combined_report(self, combined_report: Dict[str, Any], filename: str = None) -> str:
        """
        Save combined report to file.
        
        Args:
            combined_report: Combined report dictionary
            filename: Optional filename
            
        Returns:
            Path to saved file
        """
        if filename is None:
            timestamp = time.strftime('%Y%m%d_%H%M%S')
            filename = f"route_audit_combined_{timestamp}.{self.format}"
        
        output_path = Path(self.directory) / filename
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        if self.format == 'json':
            with open(output_path, 'w') as f:
                json.dump(combined_report, f, indent=2)
        elif self.format == 'yaml':
            with open(output_path, 'w') as f:
                yaml.dump(combined_report, f, default_flow_style=False, indent=2)
        else:
            raise ValueError(f"Unsupported output format: {self.format}")
        
        return str(output_path)
