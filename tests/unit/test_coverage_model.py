# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from collectors.coverage_model import assess_coverage, management_mode, data_event_types, lifecycle_expiration_days
from fixtures import NOW, ACCOUNT, days_ago

TRAIL = {"TrailARN": "arn:aws:cloudtrail:us-east-1:999:trail/org", "Name": "org", "HomeRegion": "us-east-1",
         "IsMultiRegionTrail": True, "IsOrganizationTrail": True, "S3BucketName": "trail-bucket",
         "LogFileValidationEnabled": True}  # a good trail; without validation the evidence is labelled unverified


def test_good_coverage():
    sel = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True,
                               "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]}
    c = assess_coverage(ACCOUNT, [TRAIL], {TRAIL["TrailARN"]: {"IsLogging": True}}, {TRAIL["TrailARN"]: sel},
                        days_ago(400), None, "trail-bucket", ["us-east-1", "eu-west-1"], [30, 90, 180], NOW)
    assert c["sufficient"] and c["multi_region"] and c["management_events"] == "ALL"
    assert c["data_events"] == ["AWS::S3::Object"] and c["covered_days"] == 400 and c["gaps"] == []


def test_write_only_short_retention_wrong_bucket():
    sel = {"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]}
    c = assess_coverage(ACCOUNT, [TRAIL], {TRAIL["TrailARN"]: {"IsLogging": True}}, {TRAIL["TrailARN"]: sel},
                        days_ago(45), 60, "other-bucket", ["us-east-1"], [30, 90, 180], NOW)
    codes = {g["code"] for g in c["gaps"]}
    assert {"READ_EVENTS_NOT_LOGGED", "NO_DATA_EVENTS", "TRAIL_NOT_IN_QUERY_BUCKET", "WINDOW_90_NOT_COVERED",
            "WINDOW_180_NOT_COVERED", "RETENTION_SHORTER_THAN_WINDOW"} <= codes
    assert not c["sufficient"]


def test_no_trail_is_critical():
    c = assess_coverage(ACCOUNT, [], {}, {}, None, None, "b", ["us-east-1"], [30], NOW)
    assert not c["sufficient"] and c["gaps"][0]["code"] == "NO_ACTIVE_TRAIL"


def test_advanced_selectors():
    sel = {"AdvancedEventSelectors": [
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]},
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}, {"Field": "resources.type", "Equals": ["AWS::Lambda::Function"]}]}]}
    assert management_mode(sel) == "ALL"
    assert data_event_types(sel) == ["AWS::Lambda::Function"]


def test_lifecycle():
    rules = [{"Status": "Enabled", "Filter": {"Prefix": "AWSLogs/"}, "Expiration": {"Days": 365}},
             {"Status": "Disabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 1}}]
    assert lifecycle_expiration_days(rules, "AWSLogs/o-1/111122223333/CloudTrail/") == 365


def test_only_the_queried_trail_counts():
    # The sandbox case: trail A (queried) logs management events only; trail B (another bucket) logs S3 data events.
    a = {**TRAIL, "TrailARN": "arn:a", "Name": "a", "IsOrganizationTrail": False, "S3BucketName": "queried-bucket"}
    b = {**TRAIL, "TrailARN": "arn:b", "Name": "b", "IsOrganizationTrail": False, "S3BucketName": "other-bucket",
         "IsMultiRegionTrail": False, "HomeRegion": "eu-west-1"}
    sel_a = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}
    sel_b = {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]},
                                                            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}]}]}
    st = {"arn:a": {"IsLogging": True}, "arn:b": {"IsLogging": True}}
    c = assess_coverage(ACCOUNT, [a, b], st, {"arn:a": sel_a, "arn:b": sel_b}, days_ago(400), None,
                        "queried-bucket", ["us-east-1", "eu-west-1"], [30, 90, 180], NOW)
    assert c["data_events"] == [] and "NO_DATA_EVENTS" in {g["code"] for g in c["gaps"]}
    assert c["queryable"] and c["sufficient"] and c["management_events"] == "ALL"
    assert [t["queried"] for t in c["trails"]] == [True, False]
    # Querying B's bucket instead: B's data events count, but B is single-Region and has no management events.
    c = assess_coverage(ACCOUNT, [a, b], st, {"arn:a": sel_a, "arn:b": sel_b}, days_ago(400), None,
                        "other-bucket", ["us-east-1", "eu-west-1"], [30, 90, 180], NOW)
    codes = {g["code"] for g in c["gaps"]}
    assert c["data_events"] == ["AWS::S3::Object"] and "NO_DATA_EVENTS" not in codes
    assert c["regions_missing"] == ["us-east-1"] and "MANAGEMENT_EVENTS_INCOMPLETE" in codes


def test_queried_trail_must_match_the_prefix_too():
    a = {**TRAIL, "TrailARN": "arn:a", "Name": "a", "IsOrganizationTrail": False, "S3BucketName": "shared", "S3KeyPrefix": "mgmt"}
    b = {**TRAIL, "TrailARN": "arn:b", "Name": "b", "IsOrganizationTrail": False, "S3BucketName": "shared", "S3KeyPrefix": "data"}
    sel_a = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}
    sel_b = {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]},
                                                            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}]}]}
    st = {"arn:a": {"IsLogging": True}, "arn:b": {"IsLogging": True}}
    c = assess_coverage(ACCOUNT, [a, b], st, {"arn:a": sel_a, "arn:b": sel_b}, days_ago(400), None,
                        "shared", ["us-east-1"], [30, 90, 180], NOW, query_prefix="/mgmt/")
    assert [t["queried"] for t in c["trails"]] == [True, False] and c["data_events"] == []
    c = assess_coverage(ACCOUNT, [a, b], st, {"arn:a": sel_a, "arn:b": sel_b}, days_ago(400), None,
                        "shared", ["us-east-1"], [30, 90, 180], NOW, query_prefix="")
    assert not c["queryable"] and "TRAIL_NOT_IN_QUERY_BUCKET" in {g["code"] for g in c["gaps"]}
