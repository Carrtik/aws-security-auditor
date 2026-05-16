import boto3
from botocore.exceptions import ClientError
from typing import List

from ..models import Finding, Severity, KillChainPhase


# Port → (service name, severity)
SENSITIVE_PORTS = {
    22: ("SSH", Severity.CRITICAL),
    3389: ("RDP", Severity.CRITICAL),
    3306: ("MySQL", Severity.HIGH),
    5432: ("PostgreSQL", Severity.HIGH),
    1433: ("MSSQL", Severity.HIGH),
    27017: ("MongoDB", Severity.HIGH),
    6379: ("Redis", Severity.HIGH),
    9200: ("Elasticsearch HTTP", Severity.HIGH),
    9300: ("Elasticsearch Transport", Severity.HIGH),
    5601: ("Kibana", Severity.MEDIUM),
    2375: ("Docker (unencrypted)", Severity.CRITICAL),
    2376: ("Docker TLS", Severity.HIGH),
    6443: ("Kubernetes API", Severity.HIGH),
    10250: ("Kubelet", Severity.HIGH),
    8080: ("HTTP Alternate", Severity.LOW),
}

PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}


def check_security_groups(session: boto3.Session) -> List[Finding]:
    findings: List[Finding] = []
    ec2 = session.client("ec2")

    try:
        regions = [r["RegionName"] for r in ec2.describe_regions()["Regions"]]
    except ClientError:
        regions = [session.region_name or "us-east-1"]

    for region in regions:
        regional_ec2 = session.client("ec2", region_name=region)
        try:
            paginator = regional_ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    _check_sg(sg, region, findings)
        except ClientError:
            pass

    return findings


def _public_cidrs_in_rule(rule: dict) -> List[str]:
    found = []
    for ip_range in rule.get("IpRanges", []):
        if ip_range.get("CidrIp") in PUBLIC_CIDRS:
            found.append(ip_range["CidrIp"])
    for ipv6_range in rule.get("Ipv6Ranges", []):
        if ipv6_range.get("CidrIpv6") in PUBLIC_CIDRS:
            found.append(ipv6_range["CidrIpv6"])
    return found


def _check_sg(sg: dict, region: str, findings: List[Finding]) -> None:
    sg_id = sg["GroupId"]
    sg_name = sg.get("GroupName", sg_id)
    vpc_id = sg.get("VpcId", "default")
    reported_all_traffic = False

    for rule in sg.get("IpPermissions", []):
        public_cidrs = _public_cidrs_in_rule(rule)
        if not public_cidrs:
            continue

        from_port = rule.get("FromPort", 0)
        to_port = rule.get("ToPort", 65535)
        protocol = rule.get("IpProtocol", "-1")

        # All-traffic open (-1 means all protocols)
        if protocol == "-1" and not reported_all_traffic:
            reported_all_traffic = True
            findings.append(Finding(
                check_id="SG-001",
                title="Security Group Allows All Inbound Traffic from Internet",
                description=(
                    f"Security group '{sg_name}' ({sg_id}) in {vpc_id} allows all protocols and ports "
                    f"from {', '.join(public_cidrs)}. Any service on instances using this group is exposed."
                ),
                severity=Severity.CRITICAL,
                kill_chain_phase=KillChainPhase.INITIAL_ACCESS,
                resource_type="AWS::EC2::SecurityGroup",
                resource_id=sg_id,
                region=region,
                recommendation=(
                    "Remove the catch-all inbound rule. "
                    "Allow only specific ports from known CIDR ranges."
                ),
                metadata={"sg_name": sg_name, "vpc_id": vpc_id, "cidrs": public_cidrs},
            ))
            continue

        # Check specific sensitive ports
        for port, (service, severity) in SENSITIVE_PORTS.items():
            if from_port <= port <= to_port:
                findings.append(Finding(
                    check_id="SG-002",
                    title=f"Security Group Exposes {service} (port {port}) to Internet",
                    description=(
                        f"Security group '{sg_name}' ({sg_id}) allows inbound {service} traffic "
                        f"on port {port} from {', '.join(public_cidrs)}."
                    ),
                    severity=severity,
                    kill_chain_phase=KillChainPhase.INITIAL_ACCESS,
                    resource_type="AWS::EC2::SecurityGroup",
                    resource_id=sg_id,
                    region=region,
                    recommendation=(
                        f"Restrict {service} (port {port}) to specific trusted IP ranges. "
                        "For administrative ports (SSH/RDP), use a VPN or bastion host instead."
                    ),
                    metadata={
                        "sg_name": sg_name,
                        "vpc_id": vpc_id,
                        "port": port,
                        "service": service,
                        "cidrs": public_cidrs,
                        "protocol": protocol,
                    },
                ))
