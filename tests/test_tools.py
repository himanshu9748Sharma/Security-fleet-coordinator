import sys
from unittest.mock import MagicMock
sys.modules['google'] = MagicMock()
sys.modules['google.adk'] = MagicMock()
sys.modules['google.adk.agents'] = MagicMock()
sys.modules['google.adk.prompts'] = MagicMock()

import json
from security_fleet.tools import handle_zero_day_vulnerability

def test_handle_zero_day_vulnerability():
    """Tests that handle_zero_day_vulnerability returns a properly structured JSON string."""
    package_name = "test-package"
    vulnerable_version = "1.0.0"
    severity = "HIGH"

    result = handle_zero_day_vulnerability(
        package_name=package_name,
        vulnerable_version=vulnerable_version,
        severity=severity
    )

    # Verify that the result is a valid JSON string
    data = json.loads(result)

    # Verify expected structure and values
    assert data.get("status") == "ZERO_DAY_ESCALATION"
    assert data.get("package") == package_name
    assert data.get("vulnerable_version") == vulnerable_version
    assert data.get("severity") == severity

    assert "mitigation_plan" in data
    assert isinstance(data["mitigation_plan"], list)
    assert len(data["mitigation_plan"]) == 3

    assert data.get("escalate_to") == "security-team@company.com"

def test_handle_zero_day_vulnerability_default_severity():
    """Tests handle_zero_day_vulnerability with the default severity."""
    result = handle_zero_day_vulnerability("another-package", "2.0.0")
    data = json.loads(result)
    assert data.get("severity") == "CRITICAL"
