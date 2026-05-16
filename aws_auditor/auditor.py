import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from typing import List, Optional, Dict, Any

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from .models import Finding
from .checks.s3 import check_s3
from .checks.iam import check_iam
from .checks.security_groups import check_security_groups
from .checks.cloudtrail import check_cloudtrail
from .checks.rds import check_rds


CHECK_REGISTRY = {
    "s3": ("S3 Buckets", check_s3),
    "iam": ("IAM Users & Policies", check_iam),
    "sg": ("Security Groups", check_security_groups),
    "cloudtrail": ("CloudTrail", check_cloudtrail),
    "rds": ("RDS Instances", check_rds),
}


class AWSSecurityAuditor:
    def __init__(
        self,
        profile: Optional[str] = None,
        region: Optional[str] = None,
        console: Optional[Console] = None,
    ):
        self.profile = profile
        self.region = region
        self.console = console or Console(stderr=True)
        self._session: Optional[boto3.Session] = None

    @property
    def session(self) -> boto3.Session:
        if self._session is None:
            kwargs: Dict[str, str] = {}
            if self.profile:
                kwargs["profile_name"] = self.profile
            if self.region:
                kwargs["region_name"] = self.region
            self._session = boto3.Session(**kwargs)
        return self._session

    def validate_credentials(self) -> Dict[str, str]:
        sts = self.session.client("sts")
        try:
            identity = sts.get_caller_identity()
            return {
                "account_id": identity["Account"],
                "user_id": identity["UserId"],
                "arn": identity["Arn"],
            }
        except NoCredentialsError:
            raise RuntimeError(
                "No AWS credentials found. Set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY "
                "environment variables or configure ~/.aws/credentials."
            )
        except ClientError as e:
            raise RuntimeError(f"AWS credential validation failed: {e}")

    def run(self, checks: Optional[List[str]] = None) -> List[Finding]:
        active = {k: v for k, v in CHECK_REGISTRY.items() if not checks or k in checks}
        all_findings: List[Finding] = []

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=self.console,
            transient=True,
        ) as progress:
            for key, (label, fn) in active.items():
                task = progress.add_task(f"[cyan]Checking {label}...", total=None)
                try:
                    findings = fn(self.session)
                    all_findings.extend(findings)
                    count = len(findings)
                    color = "yellow" if count > 0 else "green"
                    progress.update(
                        task,
                        description=f"[{color}]✓ {label} — {count} finding{'s' if count != 1 else ''}",
                    )
                except Exception as exc:
                    progress.update(task, description=f"[red]✗ {label} — error: {exc}")
                finally:
                    progress.stop_task(task)

        return all_findings
