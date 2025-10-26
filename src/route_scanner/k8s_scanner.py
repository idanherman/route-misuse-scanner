"""
Kubernetes resource scanner for route detection.

Scans Deployments, ConfigMaps, and Secrets for hardcoded routes.
"""

import json
import base64
import subprocess
import re
from typing import Dict, Any, List, Optional, Set, Tuple
from collections import defaultdict


class K8sError(Exception):
    """Raised when Kubernetes operations fail."""
    pass


class ScanResult:
    """Represents a scan result for a resource."""
    
    def __init__(self, resource_type: str, resource_name: str, namespace: str, 
                 status: str, findings: List[Dict[str, Any]]):
        self.resource_type = resource_type
        self.resource_name = resource_name
        self.namespace = namespace
        self.status = status
        self.findings = findings
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            'resource_type': self.resource_type,
            'resource_name': self.resource_name,
            'namespace': self.namespace,
            'status': self.status,
            'findings': self.findings
        }


class K8sScanner:
    """Scanner for Kubernetes resources."""
    
    def __init__(self, config: Dict[str, Any], pattern_matcher):
        """
        Initialize K8s scanner with configuration.
        
        Args:
            config: Scanner configuration
            pattern_matcher: PatternMatcher instance for route detection
        """
        self.config = config
        self.pattern_matcher = pattern_matcher
        self.scanning_config = config.get('scanning', {})
        self.secrets_config = self.scanning_config.get('secrets', {})
        self.containers_config = self.scanning_config.get('containers', {})
        
        # Secret scanning settings
        self.max_secret_bytes = self.secrets_config.get('max_size_bytes', 65536)
        self.decode_base64 = self.secrets_config.get('decode_base64', True)
        self.decode_nested_base64 = self.secrets_config.get('decode_nested_base64', True)
        self.printable_threshold = self.secrets_config.get('printable_threshold', 0.80)
        
        # Base64 pattern for detection
        self.base64_pattern = re.compile(r'^[A-Za-z0-9+/=\s]+$')
        self.printable_chars = set(chr(i) for i in range(32, 127))
    
    def _run_oc_command(self, *args) -> str:
        """Run oc command and return output."""
        try:
            result = subprocess.run(
                ['oc'] + list(args),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                check=True
            )
            return result.stdout
        except subprocess.CalledProcessError as e:
            raise K8sError(f"oc command failed: {e.stderr}")
        except FileNotFoundError:
            raise K8sError("oc command not found. Please ensure OpenShift CLI is installed.")
    
    def _get_json_resource(self, resource_type: str, name: str, namespace: str) -> Optional[Dict[str, Any]]:
        """Get Kubernetes resource as JSON."""
        try:
            output = self._run_oc_command('get', resource_type, name, '-n', namespace, '-o', 'json')
            return json.loads(output)
        except K8sError:
            return None
    
    def _get_deployment(self, namespace: str, name: str) -> Optional[Dict[str, Any]]:
        """Get deployment resource."""
        return self._get_json_resource('deploy', name, namespace)
    
    def _get_configmap(self, namespace: str, name: str) -> Optional[Dict[str, Any]]:
        """Get configmap resource."""
        return self._get_json_resource('cm', name, namespace)
    
    def _get_secret(self, namespace: str, name: str) -> Optional[Dict[str, Any]]:
        """Get secret resource."""
        return self._get_json_resource('secret', name, namespace)
    
    def _looks_like_base64(self, text: str) -> bool:
        """Check if text looks like base64 content."""
        if not text:
            return False
        return bool(self.base64_pattern.match(text))
    
    def _is_mostly_printable(self, text: str, threshold: float = None) -> bool:
        """Check if text is mostly printable characters."""
        if not text:
            return True
        
        threshold = threshold or self.printable_threshold
        printable_count = sum(1 for char in text if char in self.printable_chars)
        return (printable_count / len(text)) >= threshold
    
    def _decode_base64_content(self, b64_content: str, max_steps: int = 2) -> Tuple[str, int]:
        """
        Decode base64 content with nested decoding support.
        
        Args:
            b64_content: Base64 encoded content
            max_steps: Maximum number of decode steps
            
        Returns:
            Tuple of (decoded_text, decode_steps)
        """
        current_content = b64_content
        decode_steps = 0
        
        for step in range(max_steps):
            try:
                decoded = base64.b64decode(current_content)
                if len(decoded) > self.max_secret_bytes:
                    break
                
                text_content = decoded.decode('utf-8', 'ignore')
                
                # Check if decoded content looks like base64
                if self.decode_nested_base64 and self._looks_like_base64(text_content.strip()):
                    current_content = text_content.strip()
                    decode_steps += 1
                    continue
                
                return text_content, decode_steps + 1
                
            except Exception:
                break
        
        return current_content, decode_steps
    
    def _scan_text_content(self, content: str, source_type: str, source_name: str, 
                          key: str = "") -> List[Dict[str, Any]]:
        """Scan text content for route patterns."""
        if not content:
            return []
        
        matches = self.pattern_matcher.scan_text_content(content, source_type, source_name, key)
        return [match.to_dict() for match in matches]
    
    def _scan_base64_content(self, b64_content: str, source_type: str, source_name: str, 
                           key: str = "") -> List[Dict[str, Any]]:
        """Scan base64 content for route patterns."""
        if not b64_content:
            return []
        
        matches = self.pattern_matcher.scan_base64_content(
            b64_content, source_type, source_name, key, 
            max_decode_steps=2 if self.decode_nested_base64 else 1
        )
        return [match.to_dict() for match in matches]
    
    def scan_configmap(self, namespace: str, name: str, verbose: bool = False) -> List[Dict[str, Any]]:
        """
        Scan ConfigMap for route patterns.
        
        Args:
            namespace: Namespace name
            name: ConfigMap name
            verbose: Enable verbose output
            
        Returns:
            List of findings
        """
        findings = []
        configmap = self._get_configmap(namespace, name)
        
        if not configmap:
            if verbose:
                print(f"    ConfigMap {name} not found")
            return findings
        
        data = configmap.get('data', {})
        for key, value in data.items():
            if not isinstance(value, str):
                continue
            
            matches = self._scan_text_content(value, 'configmap', name, key)
            findings.extend(matches)
        
        if findings and verbose:
            print(f"    ConfigMap {name} -> {len(findings)} hits")
        
        return findings
    
    def scan_secret(self, namespace: str, name: str, verbose: bool = False) -> List[Dict[str, Any]]:
        """
        Scan Secret for route patterns.
        
        Args:
            namespace: Namespace name
            name: Secret name
            verbose: Enable verbose output
            
        Returns:
            List of findings
        """
        findings = []
        secret = self._get_secret(namespace, name)
        
        if not secret:
            if verbose:
                print(f"    Secret {name} not found")
            return findings
        
        data = secret.get('data', {})
        for key, b64_value in data.items():
            if not b64_value:
                continue
            
            try:
                # Decode base64 content
                decoded_content, decode_steps = self._decode_base64_content(b64_value)
                
                # Scan decoded content
                matches = self._scan_text_content(decoded_content, 'secret', name, key)
                
                # Add decode steps info to findings
                for match in matches:
                    match['decode_steps'] = decode_steps
                
                findings.extend(matches)
                
            except Exception as e:
                if verbose:
                    print(f"    Error decoding secret {name}.{key}: {e}")
                continue
        
        if findings and verbose:
            print(f"    Secret {name} -> {len(findings)} hits")
        
        return findings
    
    def _collect_container_refs(self, container: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
        """Collect ConfigMap and Secret references from container."""
        cm_refs = set()
        sec_refs = set()
        
        # envFrom references
        for env_from in container.get('envFrom', []):
            cm_name = env_from.get('configMapRef', {}).get('name')
            sec_name = env_from.get('secretRef', {}).get('name')
            if cm_name:
                cm_refs.add(cm_name)
            if sec_name:
                sec_refs.add(sec_name)
        
        # env valueFrom references
        for env_var in container.get('env', []):
            value_from = env_var.get('valueFrom', {})
            cm_name = value_from.get('configMapKeyRef', {}).get('name')
            sec_name = value_from.get('secretKeyRef', {}).get('name')
            if cm_name:
                cm_refs.add(cm_name)
            if sec_name:
                sec_refs.add(sec_name)
        
        return cm_refs, sec_refs
    
    def _scan_container_content(self, container: Dict[str, Any], container_name: str) -> List[Dict[str, Any]]:
        """Scan container content for route patterns."""
        findings = []
        
        # Scan environment variables
        if self.containers_config.get('scan_env_vars', True):
            for env_var in container.get('env', []):
                value = env_var.get('value')
                if value:
                    matches = self._scan_text_content(value, 'env', container_name, env_var.get('name', ''))
                    findings.extend(matches)
        
        # Scan arguments
        if self.containers_config.get('scan_args', True):
            for arg in container.get('args', []):
                matches = self._scan_text_content(arg, 'arg', container_name)
                findings.extend(matches)
        
        # Scan commands
        if self.containers_config.get('scan_commands', True):
            for cmd in container.get('command', []):
                matches = self._scan_text_content(cmd, 'command', container_name)
                findings.extend(matches)
        
        return findings
    
    def scan_deployment(self, namespace: str, name: str, verbose: bool = False) -> ScanResult:
        """
        Scan Deployment for route patterns.
        
        Args:
            namespace: Namespace name
            name: Deployment name
            verbose: Enable verbose output
            
        Returns:
            ScanResult object
        """
        findings = []
        deployment = self._get_deployment(namespace, name)
        
        if not deployment:
            if verbose:
                print(f"  ! Deployment {name} not found")
            return ScanResult('deployment', name, namespace, 'DEPLOYMENT_NOT_FOUND', [])
        
        # Get pod spec
        spec = deployment.get('spec', {}).get('template', {}).get('spec', {})
        containers = spec.get('containers', []) + spec.get('initContainers', [])
        
        # Scan container content
        for container in containers:
            container_name = container.get('name', '')
            container_findings = self._scan_container_content(container, container_name)
            findings.extend(container_findings)
        
        # Collect references
        cm_refs = set()
        sec_refs = set()
        
        for container in containers:
            container_cm_refs, container_sec_refs = self._collect_container_refs(container)
            cm_refs.update(container_cm_refs)
            sec_refs.update(container_sec_refs)
        
        # Volume references
        if self.containers_config.get('scan_volumes', True):
            for volume in spec.get('volumes', []):
                cm_name = volume.get('configMap', {}).get('name')
                sec_name = volume.get('secret', {}).get('secretName')
                if cm_name:
                    cm_refs.add(cm_name)
                if sec_name:
                    sec_refs.add(sec_name)
        
        # Scan referenced resources
        if cm_refs or sec_refs:
            if verbose:
                print(f"    References: {len(cm_refs)} configmaps, {len(sec_refs)} secrets")
        
        # Scan ConfigMaps
        if self.scanning_config.get('resources', {}).get('configmaps', True):
            for cm_name in sorted(cm_refs):
                cm_findings = self.scan_configmap(namespace, cm_name, verbose)
                findings.extend(cm_findings)
        
        # Scan Secrets
        if self.scanning_config.get('resources', {}).get('secrets', True):
            for sec_name in sorted(sec_refs):
                sec_findings = self.scan_secret(namespace, sec_name, verbose)
                findings.extend(sec_findings)
        
        # Determine status
        if findings:
            status = 'FOUND_IN_CONFIG'
        else:
            status = 'LIKELY_HARDCODED'
        
        if verbose:
            print(f"    Status: {status} | Findings: {len(findings)}")
        
        return ScanResult('deployment', name, namespace, status, findings)
    
    def scan_namespace_resources(self, namespace: str, deployment_names: List[str], 
                               verbose: bool = False) -> List[ScanResult]:
        """
        Scan all specified deployments in a namespace.
        
        Args:
            namespace: Namespace name
            deployment_names: List of deployment names to scan
            verbose: Enable verbose output
            
        Returns:
            List of ScanResult objects
        """
        results = []
        
        for deployment_name in deployment_names:
            if verbose:
                print(f"  Scanning deployment: {deployment_name}")
            
            result = self.scan_deployment(namespace, deployment_name, verbose)
            results.append(result)
        
        return results
    
    def get_namespaces(self) -> List[str]:
        """
        Get list of all namespaces.
        
        Returns:
            List of namespace names
        """
        try:
            output = self._run_oc_command('get', 'ns', '-o', 'json')
            data = json.loads(output)
            return [item['metadata']['name'] for item in data.get('items', [])]
        except K8sError:
            return []
    
    def get_apps_domain(self) -> str:
        """
        Get the apps domain from cluster configuration.
        
        Returns:
            Apps domain string
        """
        try:
            output = self._run_oc_command('get', 'ingresses.config.openshift.io', 'cluster', 
                                        '-o', 'jsonpath={.spec.domain}')
            return output.strip()
        except K8sError:
            return ""
