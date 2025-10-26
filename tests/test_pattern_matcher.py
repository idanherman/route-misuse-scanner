"""
Unit tests for pattern_matcher module.
"""

import unittest
import base64
from unittest.mock import patch

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from route_scanner.pattern_matcher import PatternMatcher, PatternMatch, create_pattern_matcher_from_config


class TestPatternMatcher(unittest.TestCase):
    """Test cases for PatternMatcher class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.config = {
            'apps_domain': 'example.com',
            'route_patterns': [
                r'(?:https?://)?([A-Za-z0-9.-]+\.apps\.[A-Za-z0-9.-]+)(?::\d+)?[^\s"\'\)]*',
                r'https://([A-Za-z0-9.-]+\.apps\.[A-Za-z0-9.-]+)'
            ],
            'allowed_patterns': [
                r'.*\.internal\.example\.com',
                r'.*\.cluster\.local'
            ],
            'blocked_patterns': [
                r'.*\.apps\.example\.com'
            ]
        }
    
    def test_pattern_matcher_initialization(self):
        """Test pattern matcher initialization."""
        matcher = PatternMatcher(self.config)
        
        self.assertEqual(len(matcher._compiled_patterns), 2)
        self.assertEqual(len(matcher._allowed_patterns), 2)
        self.assertEqual(len(matcher._blocked_patterns), 1)
    
    def test_find_matches_basic(self):
        """Test basic pattern matching."""
        matcher = PatternMatcher(self.config)
        
        text = "https://myapp.apps.example.com/api"
        matches = matcher.find_matches(text, "test")
        
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].host, "myapp.apps.example.com")
        self.assertEqual(matches[0].severity, "critical")  # Should be blocked pattern
    
    def test_find_matches_allowed_pattern(self):
        """Test that allowed patterns are not flagged."""
        matcher = PatternMatcher(self.config)
        
        text = "http://service.internal.example.com"
        matches = matcher.find_matches(text, "test")
        
        self.assertEqual(len(matches), 0)  # Should not match any violations
    
    def test_find_matches_multiple_patterns(self):
        """Test matching multiple patterns in text."""
        matcher = PatternMatcher(self.config)
        
        text = "API_URL=https://api.apps.example.com\nDB_URL=http://db.internal.example.com"
        matches = matcher.find_matches(text, "env")
        
        self.assertEqual(len(matches), 1)  # Only the apps.example.com should match
        self.assertEqual(matches[0].host, "api.apps.example.com")
    
    def test_find_matches_no_matches(self):
        """Test text with no matches."""
        matcher = PatternMatcher(self.config)
        
        text = "This is just regular text with no routes"
        matches = matcher.find_matches(text, "test")
        
        self.assertEqual(len(matches), 0)
    
    def test_scan_text_content(self):
        """Test scanning text content."""
        matcher = PatternMatcher(self.config)
        
        content = "https://myapp.apps.example.com/api"
        matches = matcher.scan_text_content(content, "env", "test-env", "API_URL")
        
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].source, "env:test-env:API_URL")
        self.assertEqual(matches[0].host, "myapp.apps.example.com")
    
    def test_scan_base64_content(self):
        """Test scanning base64 content."""
        matcher = PatternMatcher(self.config)
        
        # Encode a URL in base64
        url = "https://myapp.apps.example.com/api"
        b64_content = base64.b64encode(url.encode()).decode()
        
        matches = matcher.scan_base64_content(b64_content, "secret", "test-secret", "url")
        
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].host, "myapp.apps.example.com")
    
    def test_scan_base64_content_nested(self):
        """Test scanning nested base64 content."""
        matcher = PatternMatcher(self.config)
        
        # Create nested base64: base64(base64(url))
        url = "https://myapp.apps.example.com/api"
        inner_b64 = base64.b64encode(url.encode()).decode()
        outer_b64 = base64.b64encode(inner_b64.encode()).decode()
        
        matches = matcher.scan_base64_content(outer_b64, "secret", "test-secret", "nested")
        
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].host, "myapp.apps.example.com")
    
    def test_create_context_snippet(self):
        """Test context snippet creation."""
        matcher = PatternMatcher(self.config)
        
        text = "This is a long text with https://myapp.apps.example.com/api in the middle"
        matches = matcher.find_matches(text, "test")
        
        self.assertEqual(len(matches), 1)
        context = matches[0].context
        self.assertIn("https://myapp.apps.example.com/api", context)
        self.assertIn("[", context)  # Should have brackets around match
    
    def test_is_allowed_pattern(self):
        """Test allowed pattern checking."""
        matcher = PatternMatcher(self.config)
        
        self.assertTrue(matcher._is_allowed_pattern("service.internal.example.com"))
        self.assertTrue(matcher._is_allowed_pattern("db.cluster.local"))
        self.assertFalse(matcher._is_allowed_pattern("myapp.apps.example.com"))
    
    def test_is_blocked_pattern(self):
        """Test blocked pattern checking."""
        matcher = PatternMatcher(self.config)
        
        self.assertTrue(matcher._is_blocked_pattern("myapp.apps.example.com"))
        self.assertFalse(matcher._is_blocked_pattern("service.internal.example.com"))
    
    def test_update_apps_domain(self):
        """Test updating apps domain."""
        matcher = PatternMatcher(self.config)
        
        # Update domain
        matcher.update_apps_domain("newdomain.com")
        self.assertEqual(matcher._apps_domain, "newdomain.com")
    
    def test_validate_patterns(self):
        """Test pattern validation."""
        invalid_config = {
            'apps_domain': 'example.com',
            'route_patterns': [
                r'valid-pattern',
                r'[invalid-pattern'  # Invalid regex
            ],
            'allowed_patterns': [],
            'blocked_patterns': []
        }
        
        matcher = PatternMatcher(invalid_config)
        errors = matcher.validate_patterns()
        
        self.assertTrue(len(errors) > 0)
        self.assertTrue(any('invalid-pattern' in error for error in errors))
    
    def test_create_pattern_matcher_from_config(self):
        """Test creating pattern matcher from config."""
        config = {
            'patterns': {
                'route_patterns': {
                    'apps_domain': 'example.com',
                    'additional_patterns': [r'https://([A-Za-z0-9.-]+\.apps\.[A-Za-z0-9.-]+)'],
                    'custom_regex': [r'http://([A-Za-z0-9.-]+\.apps\.[A-Za-z0-9.-]+)']
                },
                'allowed_patterns': [r'.*\.internal\.example\.com'],
                'blocked_patterns': [r'.*\.apps\.example\.com']
            }
        }
        
        matcher = create_pattern_matcher_from_config(config)
        
        self.assertIsInstance(matcher, PatternMatcher)
        self.assertEqual(len(matcher._compiled_patterns), 2)  # additional + custom


class TestPatternMatch(unittest.TestCase):
    """Test cases for PatternMatch class."""
    
    def test_pattern_match_creation(self):
        """Test PatternMatch object creation."""
        match = PatternMatch(
            match="https://myapp.apps.example.com",
            host="myapp.apps.example.com",
            start=10,
            end=40,
            source="env:test",
            context="...https://myapp.apps.example.com...",
            severity="critical"
        )
        
        self.assertEqual(match.match, "https://myapp.apps.example.com")
        self.assertEqual(match.host, "myapp.apps.example.com")
        self.assertEqual(match.start, 10)
        self.assertEqual(match.end, 40)
        self.assertEqual(match.source, "env:test")
        self.assertEqual(match.context, "...https://myapp.apps.example.com...")
        self.assertEqual(match.severity, "critical")
    
    def test_pattern_match_to_dict(self):
        """Test converting PatternMatch to dictionary."""
        match = PatternMatch(
            match="https://myapp.apps.example.com",
            host="myapp.apps.example.com",
            start=10,
            end=40,
            source="env:test",
            context="...https://myapp.apps.example.com...",
            severity="critical"
        )
        
        match_dict = match.to_dict()
        
        expected = {
            'match': "https://myapp.apps.example.com",
            'host': "myapp.apps.example.com",
            'start': 10,
            'end': 40,
            'source': "env:test",
            'context': "...https://myapp.apps.example.com...",
            'severity': "critical"
        }
        
        self.assertEqual(match_dict, expected)


if __name__ == '__main__':
    unittest.main()
