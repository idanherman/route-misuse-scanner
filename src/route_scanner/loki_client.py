"""
Loki client for querying network flow data.

Handles HTTP requests to Loki gateway, flow analysis, and data processing.
"""

import json
import time
import ssl
from typing import Dict, Any, List, Optional, Tuple
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from collections import defaultdict, Counter


class LokiError(Exception):
    """Raised when Loki operations fail."""
    pass


class FlowData:
    """Represents flow data from Loki."""
    
    def __init__(self, namespace: str, deployment: str, pod: str, dst_addr: str, 
                 src_namespace: str = "", src_owner: str = "", src_name: str = ""):
        self.namespace = namespace
        self.deployment = deployment
        self.pod = pod
        self.dst_addr = dst_addr
        self.src_namespace = src_namespace
        self.src_owner = src_owner
        self.src_name = src_name
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            'namespace': self.namespace,
            'deployment': self.deployment,
            'pod': self.pod,
            'dst_addr': self.dst_addr,
            'src_namespace': self.src_namespace,
            'src_owner': self.src_owner,
            'src_name': self.src_name
        }


class LokiClient:
    """Client for querying Loki gateway."""
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize Loki client with configuration.
        
        Args:
            config: Loki configuration dictionary
        """
        self.config = config
        self.gateway_url = config.get('gateway_url', '')
        self.tenant = config.get('tenant', 'network')
        self.timeout = config.get('timeout', 30)
        self.insecure = config.get('insecure', False)
        self.retry_attempts = config.get('retry_attempts', 3)
        self.retry_delay = config.get('retry_delay', 1)
        
        # Auth configuration
        self.auth_config = config.get('auth', {})
        self.auth_method = self.auth_config.get('method', 'cookie')
        
        if not self.gateway_url:
            raise LokiError("Loki gateway URL is required")
    
    def _get_auth_headers(self) -> Dict[str, str]:
        """Get authentication headers based on configured method."""
        headers = {'Accept': 'application/json'}
        
        if self.auth_method == 'cookie':
            cookie = self.auth_config.get('cookie', '')
            if cookie:
                headers['Cookie'] = cookie
        elif self.auth_method == 'token':
            token = self.auth_config.get('token', '')
            if token:
                headers['Authorization'] = f'Bearer {token}'
        elif self.auth_method == 'basic':
            username = self.auth_config.get('username', '')
            password = self.auth_config.get('password', '')
            if username and password:
                import base64
                credentials = base64.b64encode(f'{username}:{password}'.encode()).decode()
                headers['Authorization'] = f'Basic {credentials}'
        
        return headers
    
    def _build_query_url(self, query: str, start_ns: int, end_ns: int, 
                        limit: int, direction: str = "BACKWARD") -> str:
        """Build Loki query URL."""
        base = self.gateway_url.rstrip("/")
        path = f"/api/logs/v1/{self.tenant}/loki/api/v1/query_range"
        query_encoded = quote(query, safe="{}(),=\":")
        
        return f"{base}{path}?query={query_encoded}&start={start_ns}&end={end_ns}&limit={limit}&direction={direction}"
    
    def _make_request(self, url: str, headers: Dict[str, str], verbose: bool = False) -> Dict[str, Any]:
        """Make HTTP request to Loki with retry logic."""
        last_error = None
        
        for attempt in range(self.retry_attempts):
            try:
                if verbose:
                    print(f"Making request to Loki (attempt {attempt + 1}/{self.retry_attempts})")
                    print(f"URL: {url}")
                    for key, value in headers.items():
                        if key.lower() == 'cookie' and len(value) > 120:
                            print(f"Header: {key}: {value[:120]}...(truncated)")
                        else:
                            print(f"Header: {key}: {value}")
                
                # Create SSL context if needed
                context = None
                if self.insecure:
                    context = ssl._create_unverified_context()
                
                # Make request
                request = Request(url, headers=headers)
                start_time = time.time()
                
                with urlopen(request, context=context, timeout=self.timeout) as response:
                    elapsed = time.time() - start_time
                    
                    if verbose:
                        print(f"Response status: {response.status}")
                        print(f"Elapsed time: {elapsed:.3f}s")
                    
                    # Read response
                    raw_data = response.read()
                    if verbose and len(raw_data) > 0:
                        preview = raw_data[:800]
                        try:
                            print(f"Response preview ({len(preview)} bytes): {preview.decode('utf-8', 'ignore')}")
                        except:
                            print(f"Response preview ({len(preview)} bytes): <binary>")
                    
                    # Parse JSON
                    text_data = raw_data.decode('utf-8', 'ignore')
                    return json.loads(text_data)
                    
            except HTTPError as e:
                last_error = e
                if verbose:
                    print(f"HTTP error: {e.code} {e.reason}")
                    try:
                        error_body = e.read()
                        if error_body:
                            print(f"Error body: {error_body.decode('utf-8', 'ignore')}")
                    except:
                        pass
                
                # Don't retry on client errors (4xx)
                if 400 <= e.code < 500:
                    break
                    
            except URLError as e:
                last_error = e
                if verbose:
                    print(f"URL error: {e.reason}")
                    
            except Exception as e:
                last_error = e
                if verbose:
                    print(f"Unexpected error: {e}")
            
            # Wait before retry
            if attempt < self.retry_attempts - 1:
                time.sleep(self.retry_delay)
        
        # All retries failed
        if last_error:
            raise LokiError(f"Failed to query Loki after {self.retry_attempts} attempts: {last_error}")
        else:
            raise LokiError(f"Failed to query Loki after {self.retry_attempts} attempts")
    
    def query_namespace_flows(self, namespace: str, time_range: int, limit: int, 
                             verbose: bool = False) -> Dict[str, Any]:
        """
        Query flows for a specific namespace.
        
        Args:
            namespace: Namespace to query
            time_range: Time range in seconds
            limit: Maximum number of results
            verbose: Enable verbose output
            
        Returns:
            Loki response data
        """
        # Calculate time window
        end_ns = int(time.time()) * 1000000000
        start_ns = end_ns - int(time_range) * 1000000000
        
        # Build LogQL query
        query = f'{{SrcK8S_Namespace="{namespace}"}}'
        
        if verbose:
            start_s = start_ns // 1000000000
            end_s = end_ns // 1000000000
            print(f"Querying namespace: {namespace}")
            print(f"Time window: {time_range}s ({time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(start_s))} -> {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(end_s))})")
            print(f"Query: {query}")
        
        # Build URL and make request
        url = self._build_query_url(query, start_ns, end_ns, limit)
        headers = self._get_auth_headers()
        
        return self._make_request(url, headers, verbose)
    
    def analyze_flows(self, loki_data: Dict[str, Any], namespace: str, 
                     vip_required: str, verbose: bool = False) -> Tuple[Dict[str, set], Dict[str, Any]]:
        """
        Analyze flows from Loki data.
        
        Args:
            loki_data: Raw Loki response data
            namespace: Target namespace
            vip_required: Required VIP address
            verbose: Enable verbose output
            
        Returns:
            Tuple of (deployment_to_pods, flow_stats)
        """
        deployment_to_pods = defaultdict(set)
        flow_stats = {
            'total_flows': 0,
            'vip_hits': 0,
            'vip_mapped_to_deployments': 0,
            'dstaddr_summary': Counter(),
            'near_misses': []
        }
        
        data = loki_data.get('data', {})
        results = data.get('result', [])
        
        if verbose:
            print(f"Processing {len(results)} result streams")
        
        for stream in results:
            values = stream.get('values', [])
            for pair in values:
                if not isinstance(pair, list) or len(pair) != 2:
                    continue
                
                flow_stats['total_flows'] += 1
                line = pair[1]
                
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                
                # Extract flow information
                src_namespace = (record.get('SrcK8S_Namespace') or '').strip()
                src_owner = (record.get('SrcK8S_OwnerName') or '').strip()
                src_name = (record.get('SrcK8S_Name') or '').strip()
                dst_addr = (record.get('DstAddr') or '').strip()
                
                # Filter by namespace
                if src_namespace != namespace:
                    continue
                
                # Track DstAddr summary
                if dst_addr:
                    flow_stats['dstaddr_summary'][dst_addr] += 1
                
                # Check VIP match
                if dst_addr == vip_required:
                    flow_stats['vip_hits'] += 1
                    if src_namespace and src_owner and src_name:
                        deployment_to_pods[src_owner].add(src_name)
                        flow_stats['vip_mapped_to_deployments'] += 1
                elif dst_addr and vip_required and len(flow_stats['near_misses']) < 5:
                    # Track near misses for debugging
                    flow_stats['near_misses'].append({
                        'dst_addr': dst_addr,
                        'vip_required': vip_required,
                        'src_namespace': src_namespace,
                        'src_owner': src_owner
                    })
        
        if verbose:
            print(f"Flow analysis complete:")
            print(f"  Total flows: {flow_stats['total_flows']}")
            print(f"  VIP hits: {flow_stats['vip_hits']}")
            print(f"  VIP mapped to deployments: {flow_stats['vip_mapped_to_deployments']}")
            print(f"  Deployments with flows: {len(deployment_to_pods)}")
            
            if flow_stats['near_misses']:
                print(f"  Near misses (first 5):")
                for miss in flow_stats['near_misses']:
                    print(f"    DstAddr={miss['dst_addr']!r} vs VIP={miss['vip_required']!r}")
        
        return dict(deployment_to_pods), flow_stats
    
    def get_dstaddr_summary(self, loki_data: Dict[str, Any], namespace: str, 
                           verbose: bool = False, dump_first_n: int = 0) -> Dict[str, Any]:
        """
        Get summary of all DstAddr values (before VIP filtering).
        
        Args:
            loki_data: Raw Loki response data
            namespace: Target namespace
            verbose: Enable verbose output
            dump_first_n: Number of first records to dump
            
        Returns:
            Summary statistics
        """
        dstaddr_counts = Counter()
        dump_records = []
        total_lines = 0
        
        data = loki_data.get('data', {})
        results = data.get('result', [])
        
        for stream in results:
            values = stream.get('values', [])
            for pair in values:
                if not isinstance(pair, list) or len(pair) != 2:
                    continue
                
                total_lines += 1
                line = pair[1]
                
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                
                src_namespace = (record.get('SrcK8S_Namespace') or '').strip()
                dst_addr = (record.get('DstAddr') or '').strip()
                
                if src_namespace != namespace:
                    continue
                
                if dst_addr:
                    dstaddr_counts[dst_addr] += 1
                    
                    if len(dump_records) < dump_first_n:
                        dump_records.append({
                            'SrcK8S_Namespace': src_namespace,
                            'SrcK8S_OwnerName': (record.get('SrcK8S_OwnerName') or '').strip(),
                            'SrcK8S_Name': (record.get('SrcK8S_Name') or '').strip(),
                            'DstAddr': dst_addr
                        })
        
        # Print summary
        if not dstaddr_counts:
            print(f"DstAddr summary (before VIP filter): none ({total_lines} total lines)")
        else:
            print(f"DstAddr summary (before VIP filter) — {total_lines} total lines:")
            for addr, count in dstaddr_counts.most_common():
                print(f"  {count:>8}  {addr}")
        
        # Dump first N records if requested
        if dump_first_n > 0 and dump_records:
            print(f"First {len(dump_records)} parsed records:")
            for record in dump_records:
                print(f"  {record}")
        
        return {
            'total_lines': total_lines,
            'dstaddr_counts': dict(dstaddr_counts),
            'dump_records': dump_records
        }
    
    def test_connection(self, verbose: bool = False) -> bool:
        """
        Test connection to Loki gateway.
        
        Args:
            verbose: Enable verbose output
            
        Returns:
            True if connection successful
        """
        try:
            # Try a simple query with a short time range
            test_data = self.query_namespace_flows("test", 60, 1, verbose)
            return True
        except Exception as e:
            if verbose:
                print(f"Connection test failed: {e}")
            return False
