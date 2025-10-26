# Route Misuse Scanner

A comprehensive tool for detecting improper route usage in OpenShift applications. Scans network flows and Kubernetes resources to identify hardcoded routes and improper internal connections.

## Features

- **Network Flow Analysis**: Queries Loki for network flow data and analyzes traffic patterns
- **Kubernetes Resource Scanning**: Scans Deployments, ConfigMaps, and Secrets for hardcoded routes
- **Pattern Matching**: Configurable regex patterns for route detection
- **Severity Classification**: Categorizes findings by severity (critical, warning, info)
- **Multiple Output Formats**: JSON, YAML, and CSV report formats
- **Comprehensive Configuration**: YAML-based configuration with CLI overrides
- **Extensible Architecture**: Modular design for easy extension and customization

## Installation

### Prerequisites

- Python 3.6 or higher
- OpenShift CLI (`oc`) installed and configured
- Access to Loki gateway for network flow data
- Appropriate permissions to query Kubernetes resources

### Install Dependencies

```bash
pip install -r requirements.txt
```

## Quick Start

### Basic Usage

```bash
# Run with minimal configuration
python main.py --gateway-url https://loki.example.com --vip 10.0.0.1 --projects all

# Use configuration file
python main.py --config config/rules.yml

# Override specific settings
python main.py --config config/rules.yml --vip 10.0.0.2 --projects ns1,ns2
```

### Configuration

The tool uses a comprehensive YAML configuration file (`config/rules.yml`) that controls all aspects of scanning behavior:

#### Loki Configuration
```yaml
loki:
  gateway_url: "https://loki-gateway-openshift-monitoring.apps.example.com"
  tenant: "network"
  auth:
    method: "cookie"  # cookie, token, or basic
    cookie: "observatorium_network=...; ..."
  timeout: 30
  insecure: false
```

#### Pattern Matching
```yaml
patterns:
  route_patterns:
    apps_domain: "*.apps.{domain}"
    additional_patterns:
      - "*.apps.{domain}"
      - "https://*.apps.{domain}"
  allowed_patterns:
    - "*.internal.{domain}"
    - "*.cluster.local"
  blocked_patterns:
    - "*.apps.{domain}"
```

#### Scope Configuration
```yaml
scope:
  namespaces:
    mode: "all"  # all, include, exclude
    include: []
    exclude: ["kube-system", "openshift-*"]
```

## Command Line Interface

### Basic Options

```bash
# Loki Configuration
--gateway-url URL          # Loki gateway URL (required)
--tenant TENANT           # Loki tenant (default: network)
--cookie COOKIE           # Cookie header for authentication
--token TOKEN             # Bearer token for authentication
--insecure               # Skip TLS verification

# Scope Configuration
--projects PROJECTS       # Namespaces to scan (comma-separated or "all")
--vip VIP                # VIP address to filter flows (required)

# Flow Analysis
--time-range SECONDS     # Time range in seconds (default: 600)
--limit LIMIT            # Maximum results from Loki (default: 10000)

# Output Configuration
--out-prefix PREFIX      # Output file prefix
--format FORMAT          # Output format (json, yaml, csv)
--output-dir DIR         # Output directory
--quiet                  # Reduce console output
--verbose                # Enable verbose output
```

### Advanced Options

```bash
# Pattern Configuration
--apps-domain DOMAIN     # Apps domain for pattern matching
--allowed-patterns PATS  # Comma-separated allowed patterns
--blocked-patterns PATS  # Comma-separated blocked patterns

# Scanning Configuration
--scan-deployments       # Scan deployments (default: true)
--scan-configmaps        # Scan configmaps (default: true)
--scan-secrets          # Scan secrets (default: true)
--no-scan-deployments   # Skip deployment scanning
--no-scan-configmaps    # Skip configmap scanning
--no-scan-secrets       # Skip secret scanning

# Debug Options
--debug                 # Enable debug mode
--test-connection       # Test Loki connection and exit
--validate-config       # Validate configuration and exit
--list-namespaces       # List available namespaces and exit
```

## Examples

### Example 1: Basic Scan
```bash
python main.py \
  --gateway-url https://loki-gateway.apps.example.com \
  --cookie "observatorium_network=abc123" \
  --vip 10.0.0.1 \
  --projects all \
  --time-range 3600
```

### Example 2: Targeted Scan
```bash
python main.py \
  --config config/rules.yml \
  --projects ns1,ns2,ns3 \
  --vip 10.0.0.2 \
  --format yaml \
  --output-dir ./reports
```

### Example 3: Debug Mode
```bash
python main.py \
  --gateway-url https://loki.example.com \
  --vip 10.0.0.1 \
  --projects test-namespace \
  --debug \
  --dump-first 10
```

## Configuration Reference

### Loki Settings
- `gateway_url`: Loki gateway URL (required)
- `tenant`: Loki tenant (default: "network")
- `auth.method`: Authentication method (cookie, token, basic)
- `auth.cookie`: Cookie header value
- `auth.token`: Bearer token
- `auth.username/password`: Basic auth credentials
- `timeout`: Request timeout in seconds
- `insecure`: Skip TLS verification

### Pattern Rules
- `route_patterns.apps_domain`: Primary apps domain pattern
- `route_patterns.additional_patterns`: Additional patterns to detect
- `route_patterns.custom_regex`: Custom regex patterns
- `allowed_patterns`: Patterns that are not violations
- `blocked_patterns`: Patterns that are always violations

### Scope Rules
- `namespaces.mode`: "all", "include", or "exclude"
- `namespaces.include`: Specific namespaces to scan
- `namespaces.exclude`: Namespaces to exclude
- `deployments.include/exclude`: Deployment filtering

### Scanning Rules
- `resources.deployments/configmaps/secrets`: Enable/disable resource scanning
- `secrets.max_size_bytes`: Maximum secret size to scan
- `secrets.decode_base64`: Enable base64 decoding
- `secrets.decode_nested_base64`: Enable nested base64 decoding
- `containers.scan_env_vars/args/commands`: Container content scanning

### Flow Analysis
- `vip.required`: Required VIP address
- `time_range`: Time range in seconds
- `limit`: Maximum results from Loki
- `filters.min_flows`: Minimum flow count threshold

### Severity Levels
- `levels.critical`: Critical statuses (FOUND_IN_CONFIG, HARDCODED_IN_SECRET)
- `levels.warning`: Warning statuses (LIKELY_HARDCODED, SUSPICIOUS_PATTERN)
- `levels.info`: Info statuses (FOUND_IN_LOGS, PATTERN_DETECTED)

### Output Settings
- `format`: Output format (json, yaml, csv)
- `files.directory`: Output directory
- `files.pattern`: File naming pattern
- `console.verbose`: Verbose output
- `console.show_progress`: Show progress indicators
- `content.include_flows`: Include raw flow data
- `content.include_matches`: Include pattern matches
- `content.context_window`: Context window size

## Report Formats

### JSON Format
```json
{
  "namespace": "test-namespace",
  "timestamp": "2024-01-15T10:30:00Z",
  "summary": {
    "total_deployments": 5,
    "deployments_with_findings": 2,
    "total_findings": 3,
    "severity_breakdown": {
      "critical": 2,
      "warning": 1,
      "info": 0
    }
  },
  "deployments": [
    {
      "resource_type": "deployment",
      "resource_name": "test-deployment",
      "namespace": "test-namespace",
      "status": "FOUND_IN_CONFIG",
      "findings": [
        {
          "host": "myapp.apps.example.com",
          "severity": "critical",
          "source": "env:test-deployment:API_URL",
          "context": "API_URL=https://myapp.apps.example.com"
        }
      ]
    }
  ]
}
```

### YAML Format
```yaml
namespace: test-namespace
timestamp: "2024-01-15T10:30:00Z"
summary:
  total_deployments: 5
  deployments_with_findings: 2
  total_findings: 3
  severity_breakdown:
    critical: 2
    warning: 1
    info: 0
deployments:
  - resource_type: deployment
    resource_name: test-deployment
    namespace: test-namespace
    status: FOUND_IN_CONFIG
    findings:
      - host: myapp.apps.example.com
        severity: critical
        source: env:test-deployment:API_URL
        context: API_URL=https://myapp.apps.example.com
```

## Testing

Run the test suite:

```bash
# Run all tests
python -m pytest tests/

# Run specific test module
python -m pytest tests/test_config.py

# Run with coverage
python -m pytest tests/ --cov=src/route_scanner
```

## Architecture

The tool is built with a modular architecture:

- **`config.py`**: Configuration loading and validation
- **`loki_client.py`**: Loki queries and flow analysis
- **`k8s_scanner.py`**: Kubernetes resource scanning
- **`pattern_matcher.py`**: Pattern matching and route detection
- **`reporter.py`**: Report generation and output formatting
- **`cli.py`**: Command-line interface
- **`main.py`**: Main orchestration

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Run the test suite
6. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Support

For issues and questions:
1. Check the configuration file examples
2. Run with `--debug` for detailed output
3. Test connection with `--test-connection`
4. Validate configuration with `--validate-config`

## Changelog

### Version 2.0.0
- Complete rewrite with modular architecture
- YAML-based configuration
- Enhanced pattern matching
- Multiple output formats
- Comprehensive testing
- Improved error handling
- Better documentation
