"""
Unit tests for config module.
"""

import unittest
import tempfile
import os
import yaml
from unittest.mock import patch, mock_open

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from route_scanner.config import Config, ConfigError


class TestConfig(unittest.TestCase):
    """Test cases for Config class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.sample_config = {
            'loki': {
                'gateway_url': 'https://loki.example.com',
                'tenant': 'network',
                'auth': {'method': 'cookie', 'cookie': 'test-cookie'},
                'timeout': 30,
                'insecure': False
            },
            'patterns': {
                'route_patterns': {
                    'apps_domain': '*.apps.example.com',
                    'additional_patterns': ['*.apps.example.com'],
                    'custom_regex': []
                },
                'allowed_patterns': ['*.internal.example.com'],
                'blocked_patterns': ['*.apps.example.com']
            },
            'scope': {
                'namespaces': {'mode': 'all', 'include': [], 'exclude': ['kube-system']},
                'deployments': {'include': [], 'exclude': []}
            },
            'flow_analysis': {
                'vip': {'required': '10.0.0.1'},
                'time_range': 600,
                'limit': 10000
            },
            'output': {
                'format': 'json',
                'files': {'directory': '.', 'pattern': 'test_{namespace}.json'},
                'console': {'verbose': True}
            }
        }
    
    def test_config_loading_success(self):
        """Test successful config loading."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(self.sample_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            self.assertEqual(config.get('loki.gateway_url'), 'https://loki.example.com')
            self.assertEqual(config.get('loki.tenant'), 'network')
            self.assertEqual(config.get('flow_analysis.vip.required'), '10.0.0.1')
        finally:
            os.unlink(config_path)
    
    def test_config_loading_file_not_found(self):
        """Test config loading when file doesn't exist."""
        with self.assertRaises(ConfigError):
            Config('nonexistent.yml')
    
    def test_config_loading_invalid_yaml(self):
        """Test config loading with invalid YAML."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            f.write('invalid: yaml: content: [')
            config_path = f.name
        
        try:
            with self.assertRaises(ConfigError):
                Config(config_path)
        finally:
            os.unlink(config_path)
    
    def test_config_defaults(self):
        """Test that defaults are applied for missing sections."""
        minimal_config = {
            'loki': {'gateway_url': 'https://loki.example.com'}
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(minimal_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            # Check that defaults are applied
            self.assertEqual(config.get('loki.tenant'), 'network')
            self.assertEqual(config.get('loki.timeout'), 30)
            self.assertEqual(config.get('output.format'), 'json')
        finally:
            os.unlink(config_path)
    
    def test_config_get_nested(self):
        """Test getting nested configuration values."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(self.sample_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            self.assertEqual(config.get('loki.gateway_url'), 'https://loki.example.com')
            self.assertEqual(config.get('loki.auth.method'), 'cookie')
            self.assertEqual(config.get('nonexistent.key'), None)
            self.assertEqual(config.get('nonexistent.key', 'default'), 'default')
        finally:
            os.unlink(config_path)
    
    def test_config_set_nested(self):
        """Test setting nested configuration values."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(self.sample_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            config.set('loki.gateway_url', 'https://new-loki.example.com')
            config.set('new.section.value', 'test')
            
            self.assertEqual(config.get('loki.gateway_url'), 'https://new-loki.example.com')
            self.assertEqual(config.get('new.section.value'), 'test')
        finally:
            os.unlink(config_path)
    
    def test_config_update_from_cli(self):
        """Test updating config from CLI arguments."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(self.sample_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            
            cli_args = {
                'gateway_url': 'https://cli-loki.example.com',
                'vip': '10.0.0.2',
                'time_range': 1200,
                'quiet': True
            }
            
            config.update_from_cli(cli_args)
            
            self.assertEqual(config.get('loki.gateway_url'), 'https://cli-loki.example.com')
            self.assertEqual(config.get('flow_analysis.vip.required'), '10.0.0.2')
            self.assertEqual(config.get('flow_analysis.time_range'), 1200)
            self.assertEqual(config.get('output.console.verbose'), False)  # quiet=True
        finally:
            os.unlink(config_path)
    
    def test_config_validation_required_fields(self):
        """Test validation of required fields."""
        # Test with missing required fields
        incomplete_config = {
            'loki': {
                'tenant': 'network'
                # Missing gateway_url
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(incomplete_config, f)
            config_path = f.name
        
        try:
            with self.assertRaises(ConfigError):
                Config(config_path)
        finally:
            os.unlink(config_path)
    
    def test_config_get_namespaces_to_scan(self):
        """Test getting namespaces to scan."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(self.sample_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            
            # Test 'all' mode
            config.set('scope.namespaces.mode', 'all')
            namespaces = config.get_namespaces_to_scan()
            self.assertEqual(namespaces, [])  # Should return empty list for 'all' mode
            
            # Test 'include' mode
            config.set('scope.namespaces.mode', 'include')
            config.set('scope.namespaces.include', ['ns1', 'ns2'])
            namespaces = config.get_namespaces_to_scan()
            self.assertEqual(namespaces, ['ns1', 'ns2'])
        finally:
            os.unlink(config_path)
    
    def test_config_should_scan_resource(self):
        """Test checking if resource should be scanned."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(self.sample_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            
            # Test default values
            self.assertTrue(config.should_scan_resource('deployments'))
            self.assertTrue(config.should_scan_resource('configmaps'))
            self.assertTrue(config.should_scan_resource('secrets'))
            self.assertFalse(config.should_scan_resource('services'))
        finally:
            os.unlink(config_path)
    
    def test_config_get_route_patterns(self):
        """Test getting route patterns."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(self.sample_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            patterns = config.get_route_patterns()
            
            self.assertIn('*.apps.example.com', patterns)
            self.assertIn('*.apps.example.com', patterns)  # Should appear twice (apps_domain + additional)
        finally:
            os.unlink(config_path)
    
    def test_config_get_severity_level(self):
        """Test getting severity level for status."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as f:
            yaml.dump(self.sample_config, f)
            config_path = f.name
        
        try:
            config = Config(config_path)
            
            # Test default severity levels
            self.assertEqual(config.get_severity_level('FOUND_IN_CONFIG'), 'critical')
            self.assertEqual(config.get_severity_level('LIKELY_HARDCODED'), 'warning')
            self.assertEqual(config.get_severity_level('UNKNOWN_STATUS'), 'info')
        finally:
            os.unlink(config_path)


if __name__ == '__main__':
    unittest.main()
