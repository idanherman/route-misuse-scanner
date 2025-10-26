"""
Pattern matching utilities for route detection.

Handles regex compilation, pattern matching, and route detection logic.
"""

import re
import base64
from typing import List, Dict, Any, Optional, Tuple, Set
from collections import defaultdict


class PatternMatch:
    """Represents a pattern match result."""
    
    def __init__(self, match: str, host: str, start: int, end: int, 
                 source: str = "", context: str = "", severity: str = "info"):
        self.match = match
        self.host = host
        self.start = start
        self.end = end
        self.source = source
        self.context = context
        self.severity = severity
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            'match': self.match,
            'host': self.host,
            'start': self.start,
            'end': self.end,
            'source': self.source,
            'context': self.context,
            'severity': self.severity
        }


class PatternMatcher:
    """Handles pattern matching for route detection."""
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize pattern matcher with configuration.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config
        self._compiled_patterns = {}
        self._allowed_patterns = set()
        self._blocked_patterns = set()
        self._apps_domain = ""
        
        self._compile_patterns()
    
    def _compile_patterns(self):
        """Compile all regex patterns for efficient matching."""
        # Get apps domain
        self._apps_domain = self.config.get('apps_domain', '')
        
        # Compile route patterns
        route_patterns = self.config.get('route_patterns', [])
        for pattern in route_patterns:
            # Replace domain placeholder
            if '{domain}' in pattern:
                if self._apps_domain:
                    pattern = pattern.replace('{domain}', re.escape(self._apps_domain))
                else:
                    pattern = pattern.replace('{domain}', r'[A-Za-z0-9.-]+')
            
            try:
                compiled = re.compile(pattern)
                self._compiled_patterns[pattern] = compiled
            except re.error as e:
                print(f"Warning: Invalid regex pattern '{pattern}': {e}")
        
        # Compile allowed patterns
        allowed = self.config.get('allowed_patterns', [])
        for pattern in allowed:
            if '{domain}' in pattern and self._apps_domain:
                pattern = pattern.replace('{domain}', re.escape(self._apps_domain))
            try:
                compiled = re.compile(pattern)
                self._allowed_patterns.add(compiled)
            except re.error as e:
                print(f"Warning: Invalid allowed pattern '{pattern}': {e}")
        
        # Compile blocked patterns
        blocked = self.config.get('blocked_patterns', [])
        for pattern in blocked:
            if '{domain}' in pattern and self._apps_domain:
                pattern = pattern.replace('{domain}', re.escape(self._apps_domain))
            try:
                compiled = re.compile(pattern)
                self._blocked_patterns.add(compiled)
            except re.error as e:
                print(f"Warning: Invalid blocked pattern '{pattern}': {e}")
    
    def find_matches(self, text: str, source: str = "", context_window: int = 80) -> List[PatternMatch]:
        """
        Find all pattern matches in text.
        
        Args:
            text: Text to search
            source: Source identifier (e.g., 'env', 'configmap', 'secret')
            context_window: Size of context window for snippets
            
        Returns:
            List of PatternMatch objects
        """
        matches = []
        
        if not text:
            return matches
        
        for pattern_str, compiled_regex in self._compiled_patterns.items():
            for match in compiled_regex.finditer(text):
                start, end = match.span()
                matched_text = match.group(0)
                host = match.group(1) if match.groups() else matched_text
                
                # Check if this is an allowed pattern
                if self._is_allowed_pattern(host):
                    continue
                
                # Check if this is a blocked pattern
                severity = "critical" if self._is_blocked_pattern(host) else "warning"
                
                # Create context snippet
                context = self._create_context_snippet(text, start, end, context_window)
                
                pattern_match = PatternMatch(
                    match=matched_text,
                    host=host,
                    start=start,
                    end=end,
                    source=source,
                    context=context,
                    severity=severity
                )
                matches.append(pattern_match)
        
        return matches
    
    def _is_allowed_pattern(self, host: str) -> bool:
        """Check if a host matches any allowed patterns."""
        for pattern in self._allowed_patterns:
            if pattern.search(host):
                return True
        return False
    
    def _is_blocked_pattern(self, host: str) -> bool:
        """Check if a host matches any blocked patterns."""
        for pattern in self._blocked_patterns:
            if pattern.search(host):
                return True
        return False
    
    def _create_context_snippet(self, text: str, start: int, end: int, window: int) -> str:
        """Create a context snippet around a match."""
        left_start = max(0, start - window)
        right_end = min(len(text), end + window)
        
        left = text[left_start:start]
        match_text = text[start:end]
        right = text[end:right_end]
        
        left_ellipsis = "..." if left_start > 0 else ""
        right_ellipsis = "..." if right_end < len(text) else ""
        
        return f"{left_ellipsis}{left}[{match_text}]{right}{right_ellipsis}"
    
    def scan_text_content(self, content: str, source_type: str, source_name: str = "", 
                         key: str = "") -> List[PatternMatch]:
        """
        Scan text content for route patterns.
        
        Args:
            content: Text content to scan
            source_type: Type of source (env, configmap, secret, etc.)
            source_name: Name of the source
            key: Key within the source (for configmaps/secrets)
            
        Returns:
            List of pattern matches
        """
        if not content:
            return []
        
        source = f"{source_type}:{source_name}"
        if key:
            source += f":{key}"
        
        return self.find_matches(content, source)
    
    def scan_base64_content(self, b64_content: str, source_type: str, source_name: str = "", 
                           key: str = "", max_decode_steps: int = 2) -> List[PatternMatch]:
        """
        Scan base64-encoded content for route patterns.
        
        Args:
            b64_content: Base64-encoded content
            source_type: Type of source
            source_name: Name of the source
            key: Key within the source
            
        Returns:
            List of pattern matches
        """
        if not b64_content:
            return []
        
        matches = []
        current_content = b64_content
        decode_steps = 0
        
        # Try to decode base64 content
        while decode_steps < max_decode_steps:
            try:
                decoded = base64.b64decode(current_content)
                if len(decoded) > 65536:  # Skip very large content
                    break
                
                text_content = decoded.decode('utf-8', 'ignore')
                
                # Check if decoded content looks like base64
                if self._looks_like_base64(text_content.strip()):
                    current_content = text_content.strip()
                    decode_steps += 1
                    continue
                
                # Scan the decoded content
                source = f"{source_type}:{source_name}"
                if key:
                    source += f":{key}"
                if decode_steps > 0:
                    source += f":b64x{decode_steps}"
                
                text_matches = self.find_matches(text_content, source)
                matches.extend(text_matches)
                break
                
            except Exception:
                break
        
        return matches
    
    def _looks_like_base64(self, text: str) -> bool:
        """Check if text looks like base64 content."""
        if not text:
            return False
        
        # Simple base64 pattern check
        base64_pattern = re.compile(r'^[A-Za-z0-9+/=\s]+$')
        return bool(base64_pattern.match(text))
    
    def get_compiled_patterns(self) -> Dict[str, re.Pattern]:
        """Get all compiled regex patterns."""
        return self._compiled_patterns.copy()
    
    def get_allowed_patterns(self) -> Set[re.Pattern]:
        """Get all allowed patterns."""
        return self._allowed_patterns.copy()
    
    def get_blocked_patterns(self) -> Set[re.Pattern]:
        """Get all blocked patterns."""
        return self._blocked_patterns.copy()
    
    def update_apps_domain(self, domain: str):
        """
        Update the apps domain and recompile patterns.
        
        Args:
            domain: New apps domain
        """
        if domain != self._apps_domain:
            self._apps_domain = domain
            self._compile_patterns()
    
    def validate_patterns(self) -> List[str]:
        """
        Validate all patterns and return any errors.
        
        Returns:
            List of error messages
        """
        errors = []
        
        # Validate route patterns
        for pattern in self.config.get('route_patterns', []):
            try:
                re.compile(pattern)
            except re.error as e:
                errors.append(f"Invalid route pattern '{pattern}': {e}")
        
        # Validate allowed patterns
        for pattern in self.config.get('allowed_patterns', []):
            try:
                re.compile(pattern)
            except re.error as e:
                errors.append(f"Invalid allowed pattern '{pattern}': {e}")
        
        # Validate blocked patterns
        for pattern in self.config.get('blocked_patterns', []):
            try:
                re.compile(pattern)
            except re.error as e:
                errors.append(f"Invalid blocked pattern '{pattern}': {e}")
        
        return errors


def create_pattern_matcher_from_config(config: Dict[str, Any]) -> PatternMatcher:
    """
    Create a PatternMatcher from configuration.
    
    Args:
        config: Configuration dictionary
        
    Returns:
        PatternMatcher instance
    """
    # Extract pattern configuration
    patterns_config = config.get('patterns', {})
    
    # Build pattern matcher config
    matcher_config = {
        'apps_domain': patterns_config.get('route_patterns', {}).get('apps_domain', ''),
        'route_patterns': patterns_config.get('route_patterns', {}).get('additional_patterns', []) + 
                         patterns_config.get('route_patterns', {}).get('custom_regex', []),
        'allowed_patterns': patterns_config.get('allowed_patterns', []),
        'blocked_patterns': patterns_config.get('blocked_patterns', [])
    }
    
    return PatternMatcher(matcher_config)
