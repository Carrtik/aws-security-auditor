import boto3
from botocore.exceptions import ClientError
from datetime import datetime, timezone
from typing import List

from ..models import Finding, Severity, KillChainPhase


def check_iam(session: boto3.Session) -> List[Finding]:
    findings: List[Finding] = []
    iam = session.client("iam")

    # --- Root account checks ---
    try:
        summary = iam.get_account_summary()["SummaryMap"]

        if summary.get("AccountMFAEnabled", 0) == 0:
            findings.append(Finding(
                check_id="IAM-001",
                title="Root Account MFA Not Enabled",
                description=(
                    "The AWS root account does not have MFA enabled. "
                    "Root compromise gives unrestricted access to all resources."
                ),
                severity=Severity.CRITICAL,
                kill_chain_phase=KillChainPhase.INITIAL_ACCESS,
                resource_type="AWS::IAM::RootAccount",
                resource_id="root",
                region="global",
                recommendation=(
                    "Enable hardware MFA on the root account immediately. "
                    "Store the device securely and avoid using root for daily tasks."
                ),
                metadata={},
            ))

        if summary.get("AccountAccessKeysPresent", 0) > 0:
            findings.append(Finding(
                check_id="IAM-002",
                title="Root Account Has Active Access Keys",
                description=(
                    "The AWS root account has programmatic access keys. "
                    "These keys cannot be scoped and grant full account access."
                ),
                severity=Severity.CRITICAL,
                kill_chain_phase=KillChainPhase.CREDENTIAL_ACCESS,
                resource_type="AWS::IAM::RootAccount",
                resource_id="root",
                region="global",
                recommendation=(
                    "Delete all root account access keys. "
                    "Use IAM roles or least-privilege IAM users for programmatic access."
                ),
                metadata={},
            ))
    except ClientError:
        pass

    # --- Password policy ---
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        issues = []
        if policy.get("MinimumPasswordLength", 0) < 14:
            issues.append(f"minimum length is {policy.get('MinimumPasswordLength', 0)} (required ≥ 14)")
        if not policy.get("RequireUppercaseCharacters", False):
            issues.append("uppercase characters not required")
        if not policy.get("RequireLowercaseCharacters", False):
            issues.append("lowercase characters not required")
        if not policy.get("RequireNumbers", False):
            issues.append("numbers not required")
        if not policy.get("RequireSymbols", False):
            issues.append("symbols not required")
        if not policy.get("ExpirePasswords", False):
            issues.append("password rotation not enabled")
        if policy.get("PasswordReusePrevention", 0) < 24:
            issues.append(f"password reuse prevention is {policy.get('PasswordReusePrevention', 0)} (required ≥ 24)")

        if issues:
            findings.append(Finding(
                check_id="IAM-003",
                title="IAM Password Policy Does Not Meet Security Standards",
                description=f"The account password policy has {len(issues)} weaknesses: {'; '.join(issues)}.",
                severity=Severity.MEDIUM,
                kill_chain_phase=KillChainPhase.CREDENTIAL_ACCESS,
                resource_type="AWS::IAM::PasswordPolicy",
                resource_id="password-policy",
                region="global",
                recommendation=(
                    "Set minimum length ≥ 14, require uppercase/lowercase/numbers/symbols, "
                    "enable password rotation (max age ≤ 90 days), prevent reuse of last 24 passwords."
                ),
                metadata={"issues": issues},
            ))
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            findings.append(Finding(
                check_id="IAM-003",
                title="No IAM Account Password Policy Configured",
                description=(
                    "No account-level password policy is set. "
                    "IAM users can set arbitrarily weak passwords."
                ),
                severity=Severity.HIGH,
                kill_chain_phase=KillChainPhase.CREDENTIAL_ACCESS,
                resource_type="AWS::IAM::PasswordPolicy",
                resource_id="password-policy",
                region="global",
                recommendation="Configure an IAM account password policy enforcing strong complexity requirements.",
                metadata={},
            ))

    # --- Per-user checks ---
    try:
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page.get("Users", []):
                username = user["UserName"]
                user_arn = user["Arn"]

                # Console access without MFA
                has_console = False
                try:
                    iam.get_login_profile(UserName=username)
                    has_console = True
                except ClientError:
                    pass

                if has_console:
                    try:
                        mfa_devices = iam.list_mfa_devices(UserName=username)["MFADevices"]
                        if not mfa_devices:
                            findings.append(Finding(
                                check_id="IAM-004",
                                title="IAM User Console Access Without MFA",
                                description=(
                                    f"User '{username}' has console (password) access but no MFA device configured. "
                                    "A leaked password gives immediate account access."
                                ),
                                severity=Severity.HIGH,
                                kill_chain_phase=KillChainPhase.INITIAL_ACCESS,
                                resource_type="AWS::IAM::User",
                                resource_id=user_arn,
                                region="global",
                                recommendation=(
                                    "Require MFA for all console users. "
                                    "Use an IAM policy condition (aws:MultiFactorAuthPresent) to enforce this."
                                ),
                                metadata={"username": username},
                            ))
                    except ClientError:
                        pass

                # Stale access keys
                try:
                    keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
                    for key in keys:
                        if key["Status"] != "Active":
                            continue
                        age_days = (datetime.now(timezone.utc) - key["CreateDate"]).days
                        if age_days > 90:
                            findings.append(Finding(
                                check_id="IAM-005",
                                title="IAM Access Key Older Than 90 Days",
                                description=(
                                    f"User '{username}' has active access key '{key['AccessKeyId']}' "
                                    f"that is {age_days} days old. Long-lived credentials increase breach risk."
                                ),
                                severity=Severity.MEDIUM,
                                kill_chain_phase=KillChainPhase.CREDENTIAL_ACCESS,
                                resource_type="AWS::IAM::AccessKey",
                                resource_id=key["AccessKeyId"],
                                region="global",
                                recommendation=(
                                    "Rotate access keys every 90 days. "
                                    "Prefer IAM roles over long-lived access keys where possible."
                                ),
                                metadata={
                                    "username": username,
                                    "key_id": key["AccessKeyId"],
                                    "age_days": age_days,
                                },
                            ))
                except ClientError:
                    pass
    except ClientError:
        pass

    # --- Overly permissive customer-managed policies ---
    try:
        paginator = iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local"):
            for policy in page.get("Policies", []):
                _check_policy_document(iam, policy, findings)
    except ClientError:
        pass

    return findings


def _check_policy_document(iam, policy: dict, findings: List[Finding]) -> None:
    try:
        version = iam.get_policy_version(
            PolicyArn=policy["Arn"],
            VersionId=policy["DefaultVersionId"],
        )
        doc = version["PolicyVersion"]["Document"]
    except ClientError:
        return

    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue

        actions = stmt.get("Action", [])
        resources = stmt.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]

        # Full admin: Action:* + Resource:*
        if "*" in actions and "*" in resources:
            findings.append(Finding(
                check_id="IAM-006",
                title="Customer-Managed Policy Grants Full Admin (Action:* Resource:*)",
                description=(
                    f"Policy '{policy['PolicyName']}' contains a statement granting Action:* on Resource:*, "
                    "equivalent to AdministratorAccess."
                ),
                severity=Severity.CRITICAL,
                kill_chain_phase=KillChainPhase.PRIVILEGE_ESCALATION,
                resource_type="AWS::IAM::Policy",
                resource_id=policy["Arn"],
                region="global",
                recommendation=(
                    "Apply least privilege. Replace wildcards with the minimum set of actions "
                    "and specific resource ARNs required for the use case."
                ),
                metadata={
                    "policy_name": policy["PolicyName"],
                    "policy_arn": policy["Arn"],
                },
            ))
            return

        # Wildcard service with wildcard resource (e.g. Action: s3:* Resource: *)
        for action in actions:
            if action.endswith(":*") and "*" in resources:
                findings.append(Finding(
                    check_id="IAM-007",
                    title="Customer-Managed Policy Grants Wildcard Service Access",
                    description=(
                        f"Policy '{policy['PolicyName']}' grants '{action}' on all resources ('*'). "
                        "This allows all actions within the service on every resource in the account."
                    ),
                    severity=Severity.HIGH,
                    kill_chain_phase=KillChainPhase.PRIVILEGE_ESCALATION,
                    resource_type="AWS::IAM::Policy",
                    resource_id=policy["Arn"],
                    region="global",
                    recommendation=(
                        "Scope permissions to specific actions and resource ARNs. "
                        "Use IAM Access Analyzer to generate least-privilege policies."
                    ),
                    metadata={
                        "policy_name": policy["PolicyName"],
                        "policy_arn": policy["Arn"],
                        "action": action,
                    },
                ))
                break
