# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""SNS notifications. Messages never contain task tokens or credential material."""
import json

from akm_common.aws import local_client
from akm_common.log import warn


def notify(topic_arn, subject, message):
    if not topic_arn:
        return
    try:
        local_client("sns").publish(TopicArn=topic_arn, Subject=subject[:99],
                                    Message=message if isinstance(message, str) else json.dumps(message, indent=2, default=str))
    except Exception as e:  # notification failure must not break the workflow
        warn("notify failed", error=str(e)[:200])
