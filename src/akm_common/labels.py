# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Evidence labels and product risk language.

The product never issues an unconditional "safe to delete" verdict.
Every label below describes *observed evidence*
inside a *covered window*.
"""

ACTIVE_DEPENDENCY_OBSERVED = "ACTIVE_DEPENDENCY_OBSERVED"
LIKELY_DEPENDENCY = "LIKELY_DEPENDENCY_OWNER_CONFIRMATION_NEEDED"
LOW_OBSERVED_ACTIVITY = "LOW_OBSERVED_ACTIVITY_RISK"
INSUFFICIENT_TELEMETRY = "INSUFFICIENT_TELEMETRY"

LABEL_TEXT = {
    ACTIVE_DEPENDENCY_OBSERVED: "Active dependency observed",
    LIKELY_DEPENDENCY: "Likely dependency - owner confirmation needed",
    LOW_OBSERVED_ACTIVITY: "Low observed activity risk",
    INSUFFICIENT_TELEMETRY: "Insufficient telemetry",
}

PATH_ROLE_MIGRATION = "ROLE_MIGRATION"
PATH_ROTATION = "MANAGED_ROTATION"
PATH_INVESTIGATE = "INVESTIGATE_DEPENDENCY"
PATH_RETIRE_CANDIDATE = "RETIREMENT_CANDIDATE_AFTER_REVIEW"
PATH_INCIDENT = "INCIDENT_RESPONSE"
PATH_ROOT = "ROOT_KEY_REVIEW"

CONF_HIGH = "HIGH"
CONF_MEDIUM = "MEDIUM"
CONF_LOW = "LOW"
CONF_UNKNOWN = "UNKNOWN"

# Phrases the product (including the LLM explainer) must never emit.
BANNED_PHRASES = (
    "safe to delete",
    "safe to remove",
    "safely delete",
    "safely be deleted",
    "safely remove",
    "no dependencies",
    "definitely unused",
    "guaranteed",
    "not used by anything",
)

# Workload patterns supported for automated role migration in the first release.
SUPPORTED_MIGRATION_CLASSES = ("LAMBDA", "ECS_FARGATE", "ECS_EC2", "ECS", "EC2")

# What a deployment may execute (AKM_ALLOWED_PATTERNS / allowedMigrationPatterns). Only patterns that have run end to
# end on real resources should be listed; the default is the one that has.
AUTOMATABLE_PATTERNS = ("LAMBDA_EXECUTION_ROLE", "ECS_TASK_ROLE", "EC2_INSTANCE_PROFILE", "MANAGED_ROTATION")
DEFAULT_ALLOWED_PATTERNS = ("LAMBDA_EXECUTION_ROLE",)
# Statuses in which a plan may change its key; only one plan per key may be in one of them.
ACTIVE_PLAN_STATUSES = ("EXECUTION_STARTING", "EXECUTION_STARTED", "EXECUTING", "OBSERVING")

TARGET_PATTERN_BY_CLASS = {
    "LAMBDA": "LAMBDA_EXECUTION_ROLE",
    "ECS_FARGATE": "ECS_TASK_ROLE",
    "ECS_EC2": "ECS_TASK_ROLE",
    "ECS": "ECS_TASK_ROLE",
    "EC2": "EC2_INSTANCE_PROFILE",
    "EKS": "EKS_POD_IDENTITY_OR_IRSA",
    "CODEBUILD": "CODEBUILD_SERVICE_ROLE",
    "CLOUDSHELL": "HUMAN_USER_FEDERATION",
    "EXTERNAL": "IAM_ROLES_ANYWHERE_OR_FEDERATION",
    "TERRAFORM": "CI_OIDC_FEDERATION",
}
