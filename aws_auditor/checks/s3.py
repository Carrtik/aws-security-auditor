import boto3
from botocore.exceptions import ClientError
from typing import List

from ..models import Finding, Severity, KillChainPhase


def check_s3(session: boto3.Session) -> List[Finding]:
    findings: List[Finding] = []
    s3 = session.client("s3")

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError:
        return findings

    for bucket in buckets:
        name = bucket["Name"]

        try:
            loc = s3.get_bucket_location(Bucket=name)
            region = loc.get("LocationConstraint") or "us-east-1"
        except ClientError:
            region = "unknown"

        # --- Public access block ---
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all([
                pab.get("BlockPublicAcls", False),
                pab.get("IgnorePublicAcls", False),
                pab.get("BlockPublicPolicy", False),
                pab.get("RestrictPublicBuckets", False),
            ]):
                disabled = [
                    k for k, v in pab.items() if not v
                ]
                findings.append(Finding(
                    check_id="S3-001",
                    title="S3 Bucket Public Access Not Fully Blocked",
                    description=(
                        f"Bucket '{name}' has public access block partially disabled: "
                        f"{', '.join(disabled)}."
                    ),
                    severity=Severity.HIGH,
                    kill_chain_phase=KillChainPhase.INITIAL_ACCESS,
                    resource_type="AWS::S3::Bucket",
                    resource_id=name,
                    region=region,
                    recommendation=(
                        "Enable all four public access block settings: BlockPublicAcls, "
                        "IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets."
                    ),
                    metadata={"public_access_block": pab, "disabled_settings": disabled},
                ))
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "NoSuchPublicAccessBlockConfiguration":
                findings.append(Finding(
                    check_id="S3-001",
                    title="S3 Bucket Has No Public Access Block Configuration",
                    description=(
                        f"Bucket '{name}' has no public access block configuration and may be publicly accessible."
                    ),
                    severity=Severity.CRITICAL,
                    kill_chain_phase=KillChainPhase.INITIAL_ACCESS,
                    resource_type="AWS::S3::Bucket",
                    resource_id=name,
                    region=region,
                    recommendation="Configure all public access block settings to prevent accidental exposure.",
                    metadata={},
                ))

        # --- Public ACL ---
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            public_uris = {
                "http://acs.amazonaws.com/groups/global/AllUsers",
                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
            }
            for grant in acl.get("Grants", []):
                uri = grant.get("Grantee", {}).get("URI", "")
                if uri in public_uris:
                    findings.append(Finding(
                        check_id="S3-002",
                        title="S3 Bucket Has Public ACL",
                        description=(
                            f"Bucket '{name}' grants '{grant['Permission']}' access to '{uri}' via ACL."
                        ),
                        severity=Severity.CRITICAL,
                        kill_chain_phase=KillChainPhase.INITIAL_ACCESS,
                        resource_type="AWS::S3::Bucket",
                        resource_id=name,
                        region=region,
                        recommendation=(
                            "Remove public ACL grants. Use resource-based bucket policies with "
                            "least-privilege access instead."
                        ),
                        metadata={"grantee_uri": uri, "permission": grant["Permission"]},
                    ))
                    break
        except ClientError:
            pass

        # --- Encryption ---
        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("ServerSideEncryptionConfigurationNotFoundError", "NoSuchEncryptionConfiguration"):
                findings.append(Finding(
                    check_id="S3-003",
                    title="S3 Bucket Default Encryption Disabled",
                    description=f"Bucket '{name}' does not have server-side encryption enabled by default.",
                    severity=Severity.MEDIUM,
                    kill_chain_phase=KillChainPhase.IMPACT,
                    resource_type="AWS::S3::Bucket",
                    resource_id=name,
                    region=region,
                    recommendation="Enable default encryption using SSE-S3 (AES-256) or SSE-KMS.",
                    metadata={},
                ))

        # --- Versioning ---
        try:
            versioning = s3.get_bucket_versioning(Bucket=name)
            status = versioning.get("Status", "")
            if status != "Enabled":
                findings.append(Finding(
                    check_id="S3-004",
                    title="S3 Bucket Versioning Disabled",
                    description=(
                        f"Bucket '{name}' versioning is '{status or 'Disabled'}'. "
                        "Objects cannot be recovered after deletion or overwrite."
                    ),
                    severity=Severity.LOW,
                    kill_chain_phase=KillChainPhase.IMPACT,
                    resource_type="AWS::S3::Bucket",
                    resource_id=name,
                    region=region,
                    recommendation=(
                        "Enable versioning to protect against accidental deletion and ransomware attacks."
                    ),
                    metadata={"versioning_status": status or "Disabled"},
                ))
        except ClientError:
            pass

        # --- Access logging ---
        try:
            logging_cfg = s3.get_bucket_logging(Bucket=name)
            if "LoggingEnabled" not in logging_cfg:
                findings.append(Finding(
                    check_id="S3-005",
                    title="S3 Bucket Access Logging Disabled",
                    description=(
                        f"Bucket '{name}' does not have server access logging enabled. "
                        "Unauthorized access attempts will not be recorded."
                    ),
                    severity=Severity.LOW,
                    kill_chain_phase=KillChainPhase.DEFENSE_EVASION,
                    resource_type="AWS::S3::Bucket",
                    resource_id=name,
                    region=region,
                    recommendation=(
                        "Enable server access logging and deliver logs to a separate audit bucket."
                    ),
                    metadata={},
                ))
        except ClientError:
            pass

    return findings
