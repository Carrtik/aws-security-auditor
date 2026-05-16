import boto3
from botocore.exceptions import ClientError
from typing import List

from ..models import Finding, Severity, KillChainPhase


def check_cloudtrail(session: boto3.Session) -> List[Finding]:
    findings: List[Finding] = []
    ct = session.client("cloudtrail")
    home_region = session.region_name or "us-east-1"

    try:
        # includeShadowTrails=False means only trails with home region = current region
        # We want the definitive list, so we use True and filter duplicates ourselves
        trails = ct.describe_trails(includeShadowTrails=False)["trailList"]
    except ClientError:
        return findings

    if not trails:
        findings.append(Finding(
            check_id="CT-001",
            title="No CloudTrail Trails Configured",
            description=(
                "No CloudTrail trails are configured. AWS API activity — including authentication "
                "events, resource changes, and data access — is not being logged."
            ),
            severity=Severity.CRITICAL,
            kill_chain_phase=KillChainPhase.DEFENSE_EVASION,
            resource_type="AWS::CloudTrail::Trail",
            resource_id="none",
            region=home_region,
            recommendation=(
                "Create at least one multi-region CloudTrail trail that logs management events. "
                "Store logs in an S3 bucket with versioning and MFA delete enabled."
            ),
            metadata={},
        ))
        return findings

    has_multi_region_active = False

    for trail in trails:
        trail_name = trail["Name"]
        trail_arn = trail["TrailARN"]
        trail_region = trail.get("HomeRegion", home_region)
        is_multi_region = trail.get("IsMultiRegionTrail", False)

        # Check logging status
        is_logging = False
        try:
            status = ct.get_trail_status(Name=trail_arn)
            is_logging = status.get("IsLogging", False)
            if not is_logging:
                latest_error = status.get("LatestDeliveryError", "")
                findings.append(Finding(
                    check_id="CT-002",
                    title="CloudTrail Trail Logging Is Disabled",
                    description=(
                        f"Trail '{trail_name}' exists but logging is currently stopped. "
                        f"API activity is not being recorded."
                        + (f" Last error: {latest_error}" if latest_error else "")
                    ),
                    severity=Severity.HIGH,
                    kill_chain_phase=KillChainPhase.DEFENSE_EVASION,
                    resource_type="AWS::CloudTrail::Trail",
                    resource_id=trail_arn,
                    region=trail_region,
                    recommendation="Re-enable logging for this trail and investigate why it was stopped.",
                    metadata={"trail_name": trail_name, "latest_delivery_error": latest_error},
                ))
        except ClientError:
            pass

        if is_logging and is_multi_region:
            has_multi_region_active = True

        # Log file validation
        if not trail.get("LogFileValidationEnabled", False):
            findings.append(Finding(
                check_id="CT-003",
                title="CloudTrail Log File Integrity Validation Disabled",
                description=(
                    f"Trail '{trail_name}' does not validate log file integrity. "
                    "An attacker with S3 write access could tamper with logs without detection."
                ),
                severity=Severity.MEDIUM,
                kill_chain_phase=KillChainPhase.DEFENSE_EVASION,
                resource_type="AWS::CloudTrail::Trail",
                resource_id=trail_arn,
                region=trail_region,
                recommendation=(
                    "Enable log file validation. "
                    "Periodically verify digests using the AWS CLI: "
                    "`aws cloudtrail validate-logs`."
                ),
                metadata={"trail_name": trail_name},
            ))

        # CloudWatch Logs integration
        if not trail.get("CloudWatchLogsLogGroupArn"):
            findings.append(Finding(
                check_id="CT-004",
                title="CloudTrail Not Integrated with CloudWatch Logs",
                description=(
                    f"Trail '{trail_name}' is not delivering events to CloudWatch Logs. "
                    "Real-time alerting on suspicious API calls is not possible."
                ),
                severity=Severity.LOW,
                kill_chain_phase=KillChainPhase.DEFENSE_EVASION,
                resource_type="AWS::CloudTrail::Trail",
                resource_id=trail_arn,
                region=trail_region,
                recommendation=(
                    "Integrate CloudTrail with CloudWatch Logs and create metric filters + alarms "
                    "for root login, unauthorized API calls, and security group changes."
                ),
                metadata={"trail_name": trail_name},
            ))

        # S3 bucket access logging for the trail bucket
        s3_bucket = trail.get("S3BucketName", "")
        if not s3_bucket:
            findings.append(Finding(
                check_id="CT-005",
                title="CloudTrail Trail Has No S3 Bucket Configured",
                description=f"Trail '{trail_name}' does not have an S3 delivery bucket configured.",
                severity=Severity.HIGH,
                kill_chain_phase=KillChainPhase.DEFENSE_EVASION,
                resource_type="AWS::CloudTrail::Trail",
                resource_id=trail_arn,
                region=trail_region,
                recommendation="Configure an S3 bucket for CloudTrail log delivery with appropriate access controls.",
                metadata={"trail_name": trail_name},
            ))

    if not has_multi_region_active:
        findings.append(Finding(
            check_id="CT-006",
            title="No Active Multi-Region CloudTrail Trail",
            description=(
                "No active multi-region trail was found. API activity in other AWS regions "
                "(including us-east-1 global events) may not be captured."
            ),
            severity=Severity.HIGH,
            kill_chain_phase=KillChainPhase.DEFENSE_EVASION,
            resource_type="AWS::CloudTrail::Trail",
            resource_id="global",
            region=home_region,
            recommendation=(
                "Enable at least one multi-region trail with IsMultiRegionTrail=true to capture "
                "API activity across all regions and global services like IAM and STS."
            ),
            metadata={},
        ))

    return findings
