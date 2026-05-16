import boto3
from botocore.exceptions import ClientError
from typing import List

from ..models import Finding, Severity, KillChainPhase


def check_rds(session: boto3.Session) -> List[Finding]:
    findings: List[Finding] = []
    ec2 = session.client("ec2")

    try:
        regions = [r["RegionName"] for r in ec2.describe_regions()["Regions"]]
    except ClientError:
        regions = [session.region_name or "us-east-1"]

    for region in regions:
        rds = session.client("rds", region_name=region)
        _check_db_instances(rds, region, findings)
        _check_db_snapshots(rds, region, findings)

    return findings


def _check_db_instances(rds, region: str, findings: List[Finding]) -> None:
    try:
        paginator = rds.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page.get("DBInstances", []):
                db_id = db["DBInstanceIdentifier"]
                db_arn = db["DBInstanceArn"]
                engine = db.get("Engine", "unknown")
                engine_version = db.get("EngineVersion", "")
                instance_class = db.get("DBInstanceClass", "")

                # Publicly accessible
                if db.get("PubliclyAccessible", False):
                    findings.append(Finding(
                        check_id="RDS-001",
                        title="RDS Instance Is Publicly Accessible",
                        description=(
                            f"RDS instance '{db_id}' ({engine} {engine_version}) is configured as "
                            "publicly accessible. The database endpoint resolves to a public IP."
                        ),
                        severity=Severity.CRITICAL,
                        kill_chain_phase=KillChainPhase.INITIAL_ACCESS,
                        resource_type="AWS::RDS::DBInstance",
                        resource_id=db_arn,
                        region=region,
                        recommendation=(
                            "Disable public accessibility and place the instance in a private subnet. "
                            "Access via a bastion host, VPN, or AWS Systems Manager Session Manager."
                        ),
                        metadata={"db_id": db_id, "engine": engine, "instance_class": instance_class},
                    ))

                # Encryption at rest
                if not db.get("StorageEncrypted", False):
                    findings.append(Finding(
                        check_id="RDS-002",
                        title="RDS Instance Storage Not Encrypted",
                        description=(
                            f"RDS instance '{db_id}' ({engine}) stores data without encryption. "
                            "Physical media theft or snapshot exfiltration would expose plaintext data."
                        ),
                        severity=Severity.HIGH,
                        kill_chain_phase=KillChainPhase.IMPACT,
                        resource_type="AWS::RDS::DBInstance",
                        resource_id=db_arn,
                        region=region,
                        recommendation=(
                            "Encryption cannot be enabled on existing instances. "
                            "Migrate: take a snapshot → copy with encryption enabled → restore to new instance."
                        ),
                        metadata={"db_id": db_id, "engine": engine},
                    ))

                # Automated backups
                retention = db.get("BackupRetentionPeriod", 0)
                if retention == 0:
                    findings.append(Finding(
                        check_id="RDS-003",
                        title="RDS Instance Automated Backups Disabled",
                        description=(
                            f"RDS instance '{db_id}' has automated backups disabled (retention = 0 days). "
                            "There is no automated recovery path for data loss or corruption."
                        ),
                        severity=Severity.MEDIUM,
                        kill_chain_phase=KillChainPhase.IMPACT,
                        resource_type="AWS::RDS::DBInstance",
                        resource_id=db_arn,
                        region=region,
                        recommendation=(
                            "Enable automated backups with a retention period of at least 7 days "
                            "(35 days for compliance-sensitive workloads)."
                        ),
                        metadata={"db_id": db_id, "engine": engine, "retention_days": retention},
                    ))

                # Deletion protection
                if not db.get("DeletionProtection", False):
                    findings.append(Finding(
                        check_id="RDS-004",
                        title="RDS Instance Deletion Protection Disabled",
                        description=(
                            f"RDS instance '{db_id}' can be deleted without additional confirmation. "
                            "Insider threats or compromised credentials could cause permanent data loss."
                        ),
                        severity=Severity.MEDIUM,
                        kill_chain_phase=KillChainPhase.IMPACT,
                        resource_type="AWS::RDS::DBInstance",
                        resource_id=db_arn,
                        region=region,
                        recommendation="Enable deletion protection on all production RDS instances.",
                        metadata={"db_id": db_id, "engine": engine},
                    ))

                # Multi-AZ (skip single-AZ dev instances by class heuristic)
                if not db.get("MultiAZ", False) and "t2" not in instance_class and "t3" not in instance_class:
                    findings.append(Finding(
                        check_id="RDS-005",
                        title="RDS Instance Not Deployed in Multi-AZ Configuration",
                        description=(
                            f"RDS instance '{db_id}' ({instance_class}) is single-AZ. "
                            "An AZ outage will cause downtime with no automatic failover."
                        ),
                        severity=Severity.LOW,
                        kill_chain_phase=KillChainPhase.IMPACT,
                        resource_type="AWS::RDS::DBInstance",
                        resource_id=db_arn,
                        region=region,
                        recommendation="Enable Multi-AZ deployment for production databases.",
                        metadata={"db_id": db_id, "engine": engine, "instance_class": instance_class},
                    ))

                # IAM database authentication
                if not db.get("IAMDatabaseAuthenticationEnabled", False) and engine in ("mysql", "postgres"):
                    findings.append(Finding(
                        check_id="RDS-006",
                        title="RDS Instance Does Not Use IAM Database Authentication",
                        description=(
                            f"RDS instance '{db_id}' ({engine}) relies solely on static database passwords. "
                            "IAM authentication would allow short-lived token-based access."
                        ),
                        severity=Severity.LOW,
                        kill_chain_phase=KillChainPhase.CREDENTIAL_ACCESS,
                        resource_type="AWS::RDS::DBInstance",
                        resource_id=db_arn,
                        region=region,
                        recommendation=(
                            "Enable IAM database authentication and rotate to token-based access "
                            "to eliminate long-lived database credentials."
                        ),
                        metadata={"db_id": db_id, "engine": engine},
                    ))
    except ClientError:
        pass


def _check_db_snapshots(rds, region: str, findings: List[Finding]) -> None:
    try:
        paginator = rds.get_paginator("describe_db_snapshots")
        for page in paginator.paginate(SnapshotType="manual"):
            for snapshot in page.get("DBSnapshots", []):
                snapshot_id = snapshot["DBSnapshotIdentifier"]
                snapshot_arn = snapshot.get("DBSnapshotArn", snapshot_id)

                # Encrypted snapshot
                if not snapshot.get("Encrypted", False):
                    findings.append(Finding(
                        check_id="RDS-007",
                        title="RDS Snapshot Is Not Encrypted",
                        description=(
                            f"Manual snapshot '{snapshot_id}' is not encrypted. "
                            "If shared or accessed by unauthorized parties, data is exposed in plaintext."
                        ),
                        severity=Severity.MEDIUM,
                        kill_chain_phase=KillChainPhase.EXFILTRATION,
                        resource_type="AWS::RDS::DBSnapshot",
                        resource_id=snapshot_arn,
                        region=region,
                        recommendation=(
                            "Copy the snapshot with encryption enabled and delete the unencrypted copy."
                        ),
                        metadata={"snapshot_id": snapshot_id},
                    ))

                # Public snapshot
                try:
                    attrs = rds.describe_db_snapshot_attributes(
                        DBSnapshotIdentifier=snapshot_id
                    )["DBSnapshotAttributesResult"]["DBSnapshotAttributes"]
                    for attr in attrs:
                        if attr["AttributeName"] == "restore" and "all" in attr.get("AttributeValues", []):
                            findings.append(Finding(
                                check_id="RDS-008",
                                title="RDS Snapshot Is Publicly Shared",
                                description=(
                                    f"Snapshot '{snapshot_id}' is shared publicly and can be "
                                    "restored by any AWS account, exposing a full copy of the database."
                                ),
                                severity=Severity.CRITICAL,
                                kill_chain_phase=KillChainPhase.EXFILTRATION,
                                resource_type="AWS::RDS::DBSnapshot",
                                resource_id=snapshot_arn,
                                region=region,
                                recommendation=(
                                    "Remove the 'all' restore permission from this snapshot immediately. "
                                    "Audit all manual snapshots for public visibility."
                                ),
                                metadata={"snapshot_id": snapshot_id},
                            ))
                except ClientError:
                    pass
    except ClientError:
        pass
