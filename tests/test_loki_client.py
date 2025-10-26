"""
Unit tests for loki_client module.
"""

import unittest
import json
from unittest.mock import patch, MagicMock, mock_open

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from route_scanner.loki_client import LokiClient, LokiError, FlowData


class TestLokiClient(unittest.TestCase):
    """Test cases for LokiClient class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.config = {
            'gateway_url': 'https://loki.example.com',
            'tenant': 'network',
            'auth': {
                'method': 'cookie',
                'cookie': 'test-cookie=value'
            },
            'timeout': 30,
            'insecure': False,
            'retry_attempts': 3,
            'retry_delay': 1
        }
    
    def test_loki_client_initialization(self):
        """Test LokiClient initialization."""
        client = LokiClient(self.config)
        
        self.assertEqual(client.gateway_url, 'https://loki.example.com')
        self.assertEqual(client.tenant, 'network')
        self.assertEqual(client.timeout, 30)
        self.assertFalse(client.insecure)
    
    def test_loki_client_initialization_missing_url(self):
        """Test LokiClient initialization with missing URL."""
        config = {'tenant': 'network'}
        
        with self.assertRaises(LokiError):
            LokiClient(config)
    
    def test_get_auth_headers_cookie(self):
        """Test getting auth headers for cookie auth."""
        client = LokiClient(self.config)
        headers = client._get_auth_headers()
        
        self.assertIn('Cookie', headers)
        self.assertEqual(headers['Cookie'], 'test-cookie=value')
        self.assertIn('Accept', headers)
        self.assertEqual(headers['Accept'], 'application/json')
    
    def test_get_auth_headers_token(self):
        """Test getting auth headers for token auth."""
        config = self.config.copy()
        config['auth'] = {'method': 'token', 'token': 'bearer-token'}
        
        client = LokiClient(config)
        headers = client._get_auth_headers()
        
        self.assertIn('Authorization', headers)
        self.assertEqual(headers['Authorization'], 'Bearer bearer-token')
    
    def test_get_auth_headers_basic(self):
        """Test getting auth headers for basic auth."""
        config = self.config.copy()
        config['auth'] = {
            'method': 'basic',
            'username': 'user',
            'password': 'pass'
        }
        
        client = LokiClient(config)
        headers = client._get_auth_headers()
        
        self.assertIn('Authorization', headers)
        self.assertTrue(headers['Authorization'].startswith('Basic '))
    
    def test_build_query_url(self):
        """Test building query URL."""
        client = LokiClient(self.config)
        
        url = client._build_query_url(
            query='{SrcK8S_Namespace="test"}',
            start_ns=1640995200000000000,
            end_ns=1640995260000000000,
            limit=1000
        )
        
        self.assertIn('https://loki.example.com/api/logs/v1/network/loki/api/v1/query_range', url)
        self.assertIn('query=', url)
        self.assertIn('start=1640995200000000000', url)
        self.assertIn('end=1640995260000000000', url)
        self.assertIn('limit=1000', url)
    
    @patch('route_scanner.loki_client.urlopen')
    def test_make_request_success(self, mock_urlopen):
        """Test successful HTTP request."""
        # Mock response
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.read.return_value = json.dumps({'status': 'success', 'data': {'result': []}}).encode()
        mock_response.getheaders.return_value = [('Content-Type', 'application/json')]
        mock_urlopen.return_value.__enter__.return_value = mock_response
        
        client = LokiClient(self.config)
        
        result = client._make_request('https://loki.example.com/test', {'Accept': 'application/json'})
        
        self.assertEqual(result['status'], 'success')
        mock_urlopen.assert_called_once()
    
    @patch('route_scanner.loki_client.urlopen')
    def test_make_request_http_error(self, mock_urlopen):
        """Test HTTP error handling."""
        from urllib.error import HTTPError
        
        # Mock HTTP error
        mock_response = MagicMock()
        mock_response.read.return_value = b'{"error": "not found"}'
        mock_response.headers = {}
        
        http_error = HTTPError(
            url='https://loki.example.com/test',
            code=404,
            msg='Not Found',
            hdrs={},
            fp=mock_response
        )
        mock_urlopen.side_effect = http_error
        
        client = LokiClient(self.config)
        
        with self.assertRaises(LokiError):
            client._make_request('https://loki.example.com/test', {'Accept': 'application/json'})
    
    @patch('route_scanner.loki_client.urlopen')
    def test_make_request_retry_logic(self, mock_urlopen):
        """Test retry logic on failures."""
        from urllib.error import URLError
        
        # Mock URL error (network issue)
        url_error = URLError('Connection refused')
        mock_urlopen.side_effect = url_error
        
        client = LokiClient(self.config)
        
        with self.assertRaises(LokiError):
            client._make_request('https://loki.example.com/test', {'Accept': 'application/json'})
        
        # Should have tried 3 times (retry_attempts)
        self.assertEqual(mock_urlopen.call_count, 3)
    
    @patch.object(LokiClient, '_make_request')
    def test_query_namespace_flows(self, mock_make_request):
        """Test querying namespace flows."""
        # Mock response
        mock_response = {
            'status': 'success',
            'data': {
                'result': [
                    {
                        'stream': {'SrcK8S_Namespace': 'test-namespace'},
                        'values': [
                            ['1640995200000000000', '{"SrcK8S_Namespace":"test-namespace","DstAddr":"10.0.0.1"}']
                        ]
                    }
                ]
            }
        }
        mock_make_request.return_value = mock_response
        
        client = LokiClient(self.config)
        
        result = client.query_namespace_flows('test-namespace', 600, 1000, verbose=False)
        
        self.assertEqual(result['status'], 'success')
        mock_make_request.assert_called_once()
    
    def test_analyze_flows(self):
        """Test flow analysis."""
        client = LokiClient(self.config)
        
        # Mock Loki data
        loki_data = {
            'data': {
                'result': [
                    {
                        'stream': {'SrcK8S_Namespace': 'test-namespace'},
                        'values': [
                            ['1640995200000000000', '{"SrcK8S_Namespace":"test-namespace","SrcK8S_OwnerName":"test-deployment","SrcK8S_Name":"test-pod","DstAddr":"10.0.0.1"}'],
                            ['1640995201000000000', '{"SrcK8S_Namespace":"test-namespace","SrcK8S_OwnerName":"test-deployment","SrcK8S_Name":"test-pod","DstAddr":"myapp.apps.example.com"}']
                        ]
                    }
                ]
            }
        }
        
        deployment_to_pods, flow_stats = client.analyze_flows(
            loki_data, 'test-namespace', '10.0.0.1', verbose=False
        )
        
        self.assertEqual(flow_stats['total_flows'], 2)
        self.assertEqual(flow_stats['vip_hits'], 1)
        self.assertEqual(flow_stats['vip_mapped_to_deployments'], 1)
        self.assertIn('test-deployment', deployment_to_pods)
        self.assertIn('test-pod', deployment_to_pods['test-deployment'])
    
    def test_analyze_flows_no_vip_hits(self):
        """Test flow analysis with no VIP hits."""
        client = LokiClient(self.config)
        
        # Mock Loki data with no VIP hits
        loki_data = {
            'data': {
                'result': [
                    {
                        'stream': {'SrcK8S_Namespace': 'test-namespace'},
                        'values': [
                            ['1640995200000000000', '{"SrcK8S_Namespace":"test-namespace","SrcK8S_OwnerName":"test-deployment","SrcK8S_Name":"test-pod","DstAddr":"other-ip"}']
                        ]
                    }
                ]
            }
        }
        
        deployment_to_pods, flow_stats = client.analyze_flows(
            loki_data, 'test-namespace', '10.0.0.1', verbose=False
        )
        
        self.assertEqual(flow_stats['total_flows'], 1)
        self.assertEqual(flow_stats['vip_hits'], 0)
        self.assertEqual(flow_stats['vip_mapped_to_deployments'], 0)
        self.assertEqual(len(deployment_to_pods), 0)
    
    def test_get_dstaddr_summary(self):
        """Test getting DstAddr summary."""
        client = LokiClient(self.config)
        
        # Mock Loki data
        loki_data = {
            'data': {
                'result': [
                    {
                        'stream': {'SrcK8S_Namespace': 'test-namespace'},
                        'values': [
                            ['1640995200000000000', '{"SrcK8S_Namespace":"test-namespace","DstAddr":"10.0.0.1"}'],
                            ['1640995201000000000', '{"SrcK8S_Namespace":"test-namespace","DstAddr":"10.0.0.1"}'],
                            ['1640995202000000000', '{"SrcK8S_Namespace":"test-namespace","DstAddr":"10.0.0.2"}']
                        ]
                    }
                ]
            }
        }
        
        summary = client.get_dstaddr_summary(loki_data, 'test-namespace', verbose=False)
        
        self.assertEqual(summary['total_lines'], 3)
        self.assertEqual(summary['dstaddr_counts']['10.0.0.1'], 2)
        self.assertEqual(summary['dstaddr_counts']['10.0.0.2'], 1)
    
    @patch.object(LokiClient, 'query_namespace_flows')
    def test_test_connection_success(self, mock_query):
        """Test successful connection test."""
        mock_query.return_value = {'status': 'success'}
        
        client = LokiClient(self.config)
        result = client.test_connection(verbose=False)
        
        self.assertTrue(result)
        mock_query.assert_called_once()
    
    @patch.object(LokiClient, 'query_namespace_flows')
    def test_test_connection_failure(self, mock_query):
        """Test failed connection test."""
        mock_query.side_effect = LokiError("Connection failed")
        
        client = LokiClient(self.config)
        result = client.test_connection(verbose=False)
        
        self.assertFalse(result)


class TestFlowData(unittest.TestCase):
    """Test cases for FlowData class."""
    
    def test_flow_data_creation(self):
        """Test FlowData object creation."""
        flow = FlowData(
            namespace='test-namespace',
            deployment='test-deployment',
            pod='test-pod',
            dst_addr='10.0.0.1',
            src_namespace='test-namespace',
            src_owner='test-deployment',
            src_name='test-pod'
        )
        
        self.assertEqual(flow.namespace, 'test-namespace')
        self.assertEqual(flow.deployment, 'test-deployment')
        self.assertEqual(flow.pod, 'test-pod')
        self.assertEqual(flow.dst_addr, '10.0.0.1')
    
    def test_flow_data_to_dict(self):
        """Test converting FlowData to dictionary."""
        flow = FlowData(
            namespace='test-namespace',
            deployment='test-deployment',
            pod='test-pod',
            dst_addr='10.0.0.1'
        )
        
        flow_dict = flow.to_dict()
        
        expected = {
            'namespace': 'test-namespace',
            'deployment': 'test-deployment',
            'pod': 'test-pod',
            'dst_addr': '10.0.0.1',
            'src_namespace': '',
            'src_owner': '',
            'src_name': ''
        }
        
        self.assertEqual(flow_dict, expected)


if __name__ == '__main__':
    unittest.main()
