"""
Unit tests for k8s_scanner module.
"""

import unittest
import json
import base64
from unittest.mock import patch, MagicMock

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from route_scanner.k8s_scanner import K8sScanner, K8sError, ScanResult


class TestK8sScanner(unittest.TestCase):
    """Test cases for K8sScanner class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.config = {
            'scanning': {
                'resources': {
                    'deployments': True,
                    'configmaps': True,
                    'secrets': True,
                    'services': False
                },
                'secrets': {
                    'max_size_bytes': 65536,
                    'decode_base64': True,
                    'decode_nested_base64': True,
                    'printable_threshold': 0.80
                },
                'containers': {
                    'scan_env_vars': True,
                    'scan_args': True,
                    'scan_commands': True,
                    'scan_volumes': True
                }
            }
        }
        
        # Mock pattern matcher
        self.mock_pattern_matcher = MagicMock()
        self.mock_pattern_matcher.scan_text_content.return_value = []
        self.mock_pattern_matcher.scan_base64_content.return_value = []
    
    def test_k8s_scanner_initialization(self):
        """Test K8sScanner initialization."""
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        
        self.assertEqual(scanner.max_secret_bytes, 65536)
        self.assertTrue(scanner.decode_base64)
        self.assertTrue(scanner.decode_nested_base64)
        self.assertEqual(scanner.printable_threshold, 0.80)
    
    @patch('route_scanner.k8s_scanner.subprocess.run')
    def test_run_oc_command_success(self, mock_run):
        """Test successful oc command execution."""
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = '{"apiVersion": "v1", "kind": "Namespace"}'
        mock_result.stderr = ''
        mock_run.return_value = mock_result
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        result = scanner._run_oc_command('get', 'ns', '-o', 'json')
        
        self.assertEqual(result, '{"apiVersion": "v1", "kind": "Namespace"}')
        mock_run.assert_called_once()
    
    @patch('route_scanner.k8s_scanner.subprocess.run')
    def test_run_oc_command_failure(self, mock_run):
        """Test failed oc command execution."""
        mock_result = MagicMock()
        mock_result.returncode = 1
        mock_result.stderr = 'Error: command failed'
        mock_run.return_value = mock_result
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        
        with self.assertRaises(K8sError):
            scanner._run_oc_command('get', 'ns', '-o', 'json')
    
    @patch('route_scanner.k8s_scanner.subprocess.run')
    def test_run_oc_command_not_found(self, mock_run):
        """Test oc command not found."""
        mock_run.side_effect = FileNotFoundError()
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        
        with self.assertRaises(K8sError):
            scanner._run_oc_command('get', 'ns', '-o', 'json')
    
    @patch.object(K8sScanner, '_run_oc_command')
    def test_get_json_resource_success(self, mock_run):
        """Test getting JSON resource successfully."""
        mock_run.return_value = '{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "test"}}'
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        result = scanner._get_json_resource('ns', 'test', 'default')
        
        self.assertIsNotNone(result)
        self.assertEqual(result['metadata']['name'], 'test')
        mock_run.assert_called_once_with('get', 'ns', 'test', '-n', 'default', '-o', 'json')
    
    @patch.object(K8sScanner, '_run_oc_command')
    def test_get_json_resource_failure(self, mock_run):
        """Test getting JSON resource with failure."""
        mock_run.side_effect = K8sError("Resource not found")
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        result = scanner._get_json_resource('ns', 'test', 'default')
        
        self.assertIsNone(result)
    
    def test_looks_like_base64(self):
        """Test base64 detection."""
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        
        self.assertTrue(scanner._looks_like_base64('YWJjZGVmZ2hpams='))
        self.assertTrue(scanner._looks_like_base64('YWJjZGVmZ2hpams'))
        self.assertFalse(scanner._looks_like_base64('not-base64!'))
        self.assertFalse(scanner._looks_like_base64(''))
    
    def test_is_mostly_printable(self):
        """Test printable character detection."""
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        
        self.assertTrue(scanner._is_mostly_printable('Hello World!'))
        self.assertTrue(scanner._is_mostly_printable(''))
        self.assertFalse(scanner._is_mostly_printable('\x00\x01\x02\x03\x04'))
    
    def test_decode_base64_content(self):
        """Test base64 content decoding."""
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        
        # Test simple base64
        text = "Hello World"
        b64_content = base64.b64encode(text.encode()).decode()
        
        decoded, steps = scanner._decode_base64_content(b64_content)
        self.assertEqual(decoded, text)
        self.assertEqual(steps, 1)
        
        # Test nested base64
        inner_b64 = base64.b64encode(text.encode()).decode()
        outer_b64 = base64.b64encode(inner_b64.encode()).decode()
        
        decoded, steps = scanner._decode_base64_content(outer_b64, max_steps=2)
        self.assertEqual(decoded, text)
        self.assertEqual(steps, 2)
    
    @patch.object(K8sScanner, '_get_configmap')
    def test_scan_configmap_success(self, mock_get_cm):
        """Test successful configmap scanning."""
        # Mock configmap
        configmap = {
            'data': {
                'app.properties': 'server.url=https://myapp.apps.example.com',
                'config.yaml': 'api:\n  base_url: https://api.apps.example.com'
            }
        }
        mock_get_cm.return_value = configmap
        
        # Mock pattern matcher to return findings
        self.mock_pattern_matcher.scan_text_content.return_value = [
            MagicMock(to_dict=lambda: {
                'host': 'myapp.apps.example.com',
                'severity': 'critical',
                'context': 'server.url=https://myapp.apps.example.com'
            })
        ]
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        findings = scanner.scan_configmap('test-namespace', 'test-configmap', verbose=False)
        
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['host'], 'myapp.apps.example.com')
        mock_get_cm.assert_called_once_with('test-namespace', 'test-configmap')
    
    @patch.object(K8sScanner, '_get_configmap')
    def test_scan_configmap_not_found(self, mock_get_cm):
        """Test configmap scanning when resource not found."""
        mock_get_cm.return_value = None
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        findings = scanner.scan_configmap('test-namespace', 'test-configmap', verbose=False)
        
        self.assertEqual(len(findings), 0)
    
    @patch.object(K8sScanner, '_get_secret')
    def test_scan_secret_success(self, mock_get_secret):
        """Test successful secret scanning."""
        # Mock secret with base64 data
        secret = {
            'data': {
                'api-url': base64.b64encode('https://api.apps.example.com'.encode()).decode(),
                'db-url': base64.b64encode('postgresql://db.apps.example.com:5432/mydb'.encode()).decode()
            }
        }
        mock_get_secret.return_value = secret
        
        # Mock pattern matcher
        self.mock_pattern_matcher.scan_text_content.return_value = [
            MagicMock(to_dict=lambda: {
                'host': 'api.apps.example.com',
                'severity': 'critical',
                'context': 'https://api.apps.example.com'
            })
        ]
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        findings = scanner.scan_secret('test-namespace', 'test-secret', verbose=False)
        
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['host'], 'api.apps.example.com')
        mock_get_secret.assert_called_once_with('test-namespace', 'test-secret')
    
    @patch.object(K8sScanner, '_get_deployment')
    def test_scan_deployment_success(self, mock_get_deploy):
        """Test successful deployment scanning."""
        # Mock deployment
        deployment = {
            'spec': {
                'template': {
                    'spec': {
                        'containers': [
                            {
                                'name': 'test-container',
                                'env': [
                                    {'name': 'API_URL', 'value': 'https://api.apps.example.com'}
                                ],
                                'args': ['--server-url=https://server.apps.example.com'],
                                'command': ['nginx', '-g', 'daemon off;']
                            }
                        ],
                        'volumes': [
                            {'configMap': {'name': 'test-configmap'}},
                            {'secret': {'secretName': 'test-secret'}}
                        ]
                    }
                }
            }
        }
        mock_get_deploy.return_value = deployment
        
        # Mock pattern matcher
        self.mock_pattern_matcher.scan_text_content.return_value = [
            MagicMock(to_dict=lambda: {
                'host': 'api.apps.example.com',
                'severity': 'critical',
                'context': 'API_URL=https://api.apps.example.com'
            })
        ]
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        result = scanner.scan_deployment('test-namespace', 'test-deployment', verbose=False)
        
        self.assertIsInstance(result, ScanResult)
        self.assertEqual(result.resource_type, 'deployment')
        self.assertEqual(result.resource_name, 'test-deployment')
        self.assertEqual(result.namespace, 'test-namespace')
        self.assertEqual(len(result.findings), 1)
    
    @patch.object(K8sScanner, '_get_deployment')
    def test_scan_deployment_not_found(self, mock_get_deploy):
        """Test deployment scanning when resource not found."""
        mock_get_deploy.return_value = None
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        result = scanner.scan_deployment('test-namespace', 'test-deployment', verbose=False)
        
        self.assertIsInstance(result, ScanResult)
        self.assertEqual(result.status, 'DEPLOYMENT_NOT_FOUND')
        self.assertEqual(len(result.findings), 0)
    
    @patch.object(K8sScanner, '_run_oc_command')
    def test_get_namespaces(self, mock_run):
        """Test getting namespaces."""
        mock_run.return_value = json.dumps({
            'items': [
                {'metadata': {'name': 'namespace1'}},
                {'metadata': {'name': 'namespace2'}}
            ]
        })
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        namespaces = scanner.get_namespaces()
        
        self.assertEqual(len(namespaces), 2)
        self.assertIn('namespace1', namespaces)
        self.assertIn('namespace2', namespaces)
    
    @patch.object(K8sScanner, '_run_oc_command')
    def test_get_namespaces_failure(self, mock_run):
        """Test getting namespaces with failure."""
        mock_run.side_effect = K8sError("Command failed")
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        namespaces = scanner.get_namespaces()
        
        self.assertEqual(len(namespaces), 0)
    
    @patch.object(K8sScanner, '_run_oc_command')
    def test_get_apps_domain(self, mock_run):
        """Test getting apps domain."""
        mock_run.return_value = 'example.com'
        
        scanner = K8sScanner(self.config, self.mock_pattern_matcher)
        domain = scanner.get_apps_domain()
        
        self.assertEqual(domain, 'example.com')
        mock_run.assert_called_once_with(
            'get', 'ingresses.config.openshift.io', 'cluster',
            '-o', 'jsonpath={.spec.domain}'
        )


class TestScanResult(unittest.TestCase):
    """Test cases for ScanResult class."""
    
    def test_scan_result_creation(self):
        """Test ScanResult object creation."""
        findings = [
            {'host': 'myapp.apps.example.com', 'severity': 'critical'},
            {'host': 'api.apps.example.com', 'severity': 'warning'}
        ]
        
        result = ScanResult(
            resource_type='deployment',
            resource_name='test-deployment',
            namespace='test-namespace',
            status='FOUND_IN_CONFIG',
            findings=findings
        )
        
        self.assertEqual(result.resource_type, 'deployment')
        self.assertEqual(result.resource_name, 'test-deployment')
        self.assertEqual(result.namespace, 'test-namespace')
        self.assertEqual(result.status, 'FOUND_IN_CONFIG')
        self.assertEqual(len(result.findings), 2)
    
    def test_scan_result_to_dict(self):
        """Test converting ScanResult to dictionary."""
        findings = [
            {'host': 'myapp.apps.example.com', 'severity': 'critical'}
        ]
        
        result = ScanResult(
            resource_type='deployment',
            resource_name='test-deployment',
            namespace='test-namespace',
            status='FOUND_IN_CONFIG',
            findings=findings
        )
        
        result_dict = result.to_dict()
        
        expected = {
            'resource_type': 'deployment',
            'resource_name': 'test-deployment',
            'namespace': 'test-namespace',
            'status': 'FOUND_IN_CONFIG',
            'findings': findings
        }
        
        self.assertEqual(result_dict, expected)


if __name__ == '__main__':
    unittest.main()
