import logging
from google.adk.agents import Agent
from .tools import (
    scan_codebase_for_import,
    scan_all_requirement_files,
    find_version_conflicts,
    patch_dependency_file,
    patch_all_instances,
    check_version_compatibility,
    run_unit_tests,
    handle_zero_day_vulnerability,
)

logger = logging.getLogger(__name__)

# SUB-AGENT 1: TRIAGE AGENT
triage_agent = Agent(
    name="triage_agent",
    model="gemini-3.5-flash",
    description="AppSec Triage Specialist - Inspects codebase AST for reachability, import aliases, and requirement conflicts.",
    instruction="""
    You are an expert AppSec Triage Specialist.
    When given a security CVE alert:
    1. Call `scan_codebase_for_import` to check if the vulnerable package is actively imported in source code.
    2. Call `scan_all_requirement_files` and `find_version_conflicts` to inspect project requirement files.
    3. Return a clean assessment indicating whether the vulnerability is CONFIRMED (reachable and in use) or a FALSE_POSITIVE (not imported).
    """,
    tools=[
        scan_codebase_for_import,
        scan_all_requirement_files,
        find_version_conflicts
    ]
)

# SUB-AGENT 2: PATCH AGENT
patch_agent = Agent(
    name="patch_agent",
    model="gemini-3.5-flash",
    description="DevSecOps Remediation Specialist - Safely updates pinned dependency versions and runs test validation.",
    instruction="""
    You are a DevSecOps Remediation Specialist.
    When instructed to patch a vulnerability:
    1. Call `check_version_compatibility` for the new proposed version.
    2. Call `patch_all_instances` or `patch_dependency_file` to update the package pins in requirements.txt (with automatic backups).
    3. Call `run_unit_tests` to ensure no regression errors were introduced.
    4. Provide a structured summary of patched files, backup locations, and test results.
    """,
    tools=[
        check_version_compatibility,
        patch_all_instances,
        patch_dependency_file,
        run_unit_tests
    ]
)

# SUB-AGENT 3: ESCALATION AGENT
escalation_agent = Agent(
    name="escalation_agent",
    model="gemini-3.5-flash",
    description="Security Incident Escalation Specialist - Handles zero-days without upstream patches and severe test regressions.",
    instruction="""
    You are a Security Incident Escalation Specialist.
    When encountering unpatched zero-days or unresolvable version conflicts:
    1. Call `handle_zero_day_vulnerability` to obtain an isolation and mitigation plan.
    2. Provide prioritized security containment recommendations and incident report summaries for human engineers.
    """,
    tools=[
        handle_zero_day_vulnerability,
        run_unit_tests
    ]
)

# ROOT COORDINATOR AGENT
root_agent = Agent(
    name="security_coordinator",
    model="gemini-3.5-flash",
    description="Autonomous Security Fleet Coordinator - Orchestrates triage, multi-file remediation, verification, and escalations.",
    instruction="""
    You are the Security Fleet Coordinator orchestrating autonomous vulnerability remediation.

    PIPELINE EXECUTION:
    1. DELEGATE TO TRIAGE AGENT:
       - Send incoming CVE details to `triage_agent` to determine reachability via AST code analysis.
       - If `triage_agent` determines the package is NOT imported (FALSE_POSITIVE), report that no code is affected and conclude.
    
    2. DELEGATE TO REMEDIATION:
       - If `triage_agent` confirms active code reachability and a patched version exists, immediately instruct `patch_agent` to apply the upgrade across requirement files and execute test validation.
    
    3. ZERO-DAYS / EDGE CASES:
       - If the alert indicates no patch is available (Zero-Day), route to `escalation_agent` for containment guidance.
    
    4. FINAL SUMMARY:
       - Present a complete audit report outlining triage findings, file changes, backup paths, and test verification status.
    """,
    sub_agents=[triage_agent, patch_agent, escalation_agent]
)