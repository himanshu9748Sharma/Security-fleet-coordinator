import json
from security_fleet.tools import handle_zero_day_vulnerability

def test_handle_zero_day_vulnerability():
    """Test that handle_zero_day_vulnerability returns a properly structured JSON."""
    package_name = "test-package"
    vulnerable_version = "1.0.0"
    severity = "HIGH"

    result_str = handle_zero_day_vulnerability(package_name, vulnerable_version, severity)

    # Verify it parses as JSON
    result = json.loads(result_str)

    # Verify structure and values
    assert result["status"] == "ZERO_DAY_ESCALATION"
    assert result["package"] == package_name
    assert result["vulnerable_version"] == vulnerable_version
    assert result["severity"] == severity

    # Verify mitigation plan exists and is a list
    assert isinstance(result["mitigation_plan"], list)
    assert len(result["mitigation_plan"]) == 3

    # Verify escalate_to
    assert result["escalate_to"] == "security-team@company.com"

def test_handle_zero_day_vulnerability_default_severity():
    """Test handle_zero_day_vulnerability with default severity."""
    package_name = "test-package-2"
    vulnerable_version = "2.0.0"

    result_str = handle_zero_day_vulnerability(package_name, vulnerable_version)
    result = json.loads(result_str)

    # Should default to CRITICAL
    assert result["severity"] == "CRITICAL"
