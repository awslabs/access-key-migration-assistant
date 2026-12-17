# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Runtime settings, read from Lambda environment variables set by the CDK app."""
import os
from dataclasses import dataclass, field


def _env(name, default=""):
    return os.environ.get(name, default)


def _bool(name, default=False):
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _list(name):
    return [x.strip() for x in os.environ.get(name, "").split(",") if x.strip()]


def _ints(name, default):
    vals = _list(name)
    return [int(v) for v in vals] if vals else list(default)


@dataclass(frozen=True)
class Settings:
    prefix: str = "access-key-migration"
    mode: str = "single-account"
    home_account: str = ""
    home_region: str = "us-east-1"
    partition: str = "aws"
    table_name: str = ""
    audit_table_name: str = ""
    target_accounts: list = field(default_factory=list)
    include_ous: list = field(default_factory=list)
    exclude_accounts: list = field(default_factory=list)
    regions: list = field(default_factory=list)
    discovery_role_name: str = "AccessKeyMigrationDiscoveryRole"
    remediation_role_name: str = "AccessKeyMigrationRemediationRole"
    external_id: str = ""
    external_id_secret: str = ""  # Name of the Secrets Manager secret that holds the ExternalId
    athena_workgroup: str = ""
    athena_database: str = "access_key_migration"
    cloudtrail_table: str = "cloudtrail_logs"
    cloudtrail_bucket: str = ""
    cloudtrail_prefix: str = ""
    organization_id: str = ""
    trail_arn: str = ""
    org_unused_analyzer_arn: str = ""
    policy_generation_role_name: str = "AccessKeyMigrationPolicyGenerationRole"
    windows: list = field(default_factory=lambda: [30, 90, 180])
    enable_writes: bool = False
    enable_config_scan: bool = False
    bedrock_model_id: str = ""
    observation_window_days: float = 7
    allowed_patterns: list = field(default_factory=lambda: ["LAMBDA_EXECUTION_ROLE"])
    observation_check_seconds: int = 21600
    rotation_opt_out_days: int = 90  # A rotation opt-out lapses this many days after approval
    athena_price_per_tb: float = 5.0
    athena_bytes_scanned_cutoff: int = 107374182400
    approvals_topic_arn: str = ""
    collection_state_machine_arn: str = ""
    plan_state_machine_arn: str = ""
    migration_state_machine_arn: str = ""
    rotation_state_machine_arn: str = ""
    scheduler_role_arn: str = ""
    scheduler_group: str = "access-key-migration-rotation"
    explainer_function_name: str = ""

    @classmethod
    def load(cls):
        return cls(
            prefix=_env("AKM_PREFIX", "access-key-migration"),
            mode=_env("AKM_MODE", "single-account"),
            home_account=_env("AKM_HOME_ACCOUNT"),
            home_region=_env("AWS_REGION", _env("AKM_HOME_REGION", "us-east-1")),
            partition=_env("AKM_PARTITION", "aws"),
            table_name=_env("AKM_TABLE"),
            audit_table_name=_env("AKM_AUDIT_TABLE"),
            target_accounts=_list("AKM_TARGET_ACCOUNTS"),
            include_ous=_list("AKM_INCLUDE_OUS"),
            exclude_accounts=_list("AKM_EXCLUDE_ACCOUNTS"),
            regions=_list("AKM_REGIONS"),
            discovery_role_name=_env("AKM_DISCOVERY_ROLE", "AccessKeyMigrationDiscoveryRole"),
            remediation_role_name=_env("AKM_REMEDIATION_ROLE", "AccessKeyMigrationRemediationRole"),
            external_id=_env("AKM_EXTERNAL_ID"),
            external_id_secret=_env("AKM_EXTERNAL_ID_SECRET"),
            athena_workgroup=_env("AKM_ATHENA_WORKGROUP"),
            athena_database=_env("AKM_ATHENA_DATABASE", "access_key_migration"),
            cloudtrail_table=_env("AKM_CLOUDTRAIL_TABLE", "cloudtrail_logs"),
            cloudtrail_bucket=_env("AKM_CLOUDTRAIL_BUCKET"),
            cloudtrail_prefix=_env("AKM_CLOUDTRAIL_PREFIX"),
            organization_id=_env("AKM_ORGANIZATION_ID"),
            trail_arn=_env("AKM_TRAIL_ARN"),
            org_unused_analyzer_arn=_env("AKM_ORG_UNUSED_ANALYZER_ARN"),
            policy_generation_role_name=_env("AKM_POLICY_GEN_ROLE", "AccessKeyMigrationPolicyGenerationRole"),
            windows=_ints("AKM_WINDOWS", [30, 90, 180]),
            enable_writes=_bool("AKM_ENABLE_WRITES", False),
            enable_config_scan=_bool("AKM_ENABLE_CONFIG_SCAN", False),
            bedrock_model_id=_env("AKM_BEDROCK_MODEL_ID"),
            observation_window_days=float(_env("AKM_OBSERVATION_DAYS", "7")),
            allowed_patterns=_list("AKM_ALLOWED_PATTERNS") or ["LAMBDA_EXECUTION_ROLE"],
            observation_check_seconds=int(_env("AKM_OBSERVATION_CHECK_SECONDS", "21600")),
            rotation_opt_out_days=int(_env("AKM_ROTATION_OPT_OUT_DAYS", "90")),
            athena_price_per_tb=float(_env("AKM_ATHENA_PRICE_PER_TB", "5.0")),
            athena_bytes_scanned_cutoff=int(_env("AKM_ATHENA_BYTES_SCANNED_CUTOFF", "107374182400")),
            approvals_topic_arn=_env("AKM_APPROVALS_TOPIC_ARN"),
            collection_state_machine_arn=_env("AKM_COLLECTION_SM_ARN"),
            plan_state_machine_arn=_env("AKM_PLAN_SM_ARN"),
            migration_state_machine_arn=_env("AKM_MIGRATION_SM_ARN"),
            rotation_state_machine_arn=_env("AKM_ROTATION_SM_ARN"),
            scheduler_role_arn=_env("AKM_SCHEDULER_ROLE_ARN"),
            scheduler_group=_env("AKM_SCHEDULER_GROUP", "access-key-migration-rotation"),
            explainer_function_name=_env("AKM_EXPLAINER_FUNCTION"),
        )
