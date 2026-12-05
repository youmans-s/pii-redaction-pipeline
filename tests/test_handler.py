"""Tests for the Lambda handler, with AWS faked by moto (no real account, no cost).

All data is fake.
"""

import json

import boto3
import pytest
from moto import mock_aws

import handler

REGION = "us-east-1"
RAW = "test-raw-bucket"
REDACTED = "test-redacted-bucket"
TABLE = "test-findings"

PII_TEXT = "SSN: 123-45-6789\nEmail: jane.doe@example.com\nCard: 4111 1111 1111 1111\n"
CLEAN_TEXT = "Order 88231 shipped on 11/20/2026.\n"


def s3_event(key, bucket=RAW, event_time="2026-12-05T15:00:00.000Z"):
    """Build the smallest S3 ObjectCreated event the handler needs."""
    return {
        "Records": [
            {
                "eventSource": "aws:s3",
                "eventName": "ObjectCreated:Put",
                "eventTime": event_time,
                "s3": {"bucket": {"name": bucket}, "object": {"key": key}},
            }
        ]
    }


@pytest.fixture
def aws(monkeypatch):
    """Fake S3, DynamoDB and SNS, plus an SQS queue that receives the SNS alerts."""
    # Fake credentials, so nothing can ever reach a real AWS account.
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)

    with mock_aws():
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=RAW)
        s3.create_bucket(Bucket=REDACTED)

        dynamodb = boto3.resource("dynamodb", region_name=REGION)
        table = dynamodb.create_table(
            TableName=TABLE,
            KeySchema=[
                {"AttributeName": "file_key", "KeyType": "HASH"},
                {"AttributeName": "processed_at", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "file_key", "AttributeType": "S"},
                {"AttributeName": "processed_at", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )

        sns = boto3.client("sns", region_name=REGION)
        topic_arn = sns.create_topic(Name="test-pii-alerts")["TopicArn"]

        # Subscribe a queue to the topic so tests can read what was published.
        sqs = boto3.client("sqs", region_name=REGION)
        queue_url = sqs.create_queue(QueueName="test-alerts")["QueueUrl"]
        queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
            "Attributes"
        ]["QueueArn"]
        sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn)

        monkeypatch.setenv("REDACTED_BUCKET", REDACTED)
        monkeypatch.setenv("FINDINGS_TABLE", TABLE)
        monkeypatch.setenv("ALERT_TOPIC_ARN", topic_arn)
        monkeypatch.delenv("REDACTION_MODE", raising=False)

        # Clients are cached per container; start each test with fresh (mocked) ones.
        handler._aws.cache_clear()

        def alerts():
            messages = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10).get(
                "Messages", []
            )
            return [json.loads(m["Body"]) for m in messages]

        yield {"s3": s3, "table": table, "alerts": alerts}

        handler._aws.cache_clear()


def upload(aws, key, text):
    aws["s3"].put_object(Bucket=RAW, Key=key, Body=text.encode("utf-8"))


def read_redacted(aws, key):
    return aws["s3"].get_object(Bucket=REDACTED, Key=key)["Body"].read().decode("utf-8")


def test_writes_redacted_copy_under_same_key(aws):
    upload(aws, "intake/customer.txt", PII_TEXT)

    handler.lambda_handler(s3_event("intake/customer.txt"), None)

    cleaned = read_redacted(aws, "intake/customer.txt")
    assert "SSN: [SSN]" in cleaned
    assert "Email: [EMAIL]" in cleaned
    assert "Card: [CREDIT_CARD]" in cleaned
    assert "123-45-6789" not in cleaned


def test_records_counts_but_never_values(aws):
    upload(aws, "customer.txt", PII_TEXT)

    handler.lambda_handler(s3_event("customer.txt"), None)

    items = aws["table"].scan()["Items"]
    assert len(items) == 1
    item = items[0]
    assert item["file_key"] == "customer.txt"
    assert item["source_bucket"] == RAW
    assert item["total_findings"] == 3
    assert item["counts"] == {"SSN": 1, "EMAIL": 1, "CREDIT_CARD": 1}
    stored = json.dumps(item, default=str)
    for secret in ("123-45-6789", "jane.doe@example.com", "4111"):
        assert secret not in stored


def test_sends_alert_when_pii_found(aws):
    upload(aws, "customer.txt", PII_TEXT)

    handler.lambda_handler(s3_event("customer.txt"), None)

    alerts = aws["alerts"]()
    assert len(alerts) == 1
    assert alerts[0]["Subject"] == "PII found in an uploaded file"
    assert "customer.txt" in alerts[0]["Message"]
    assert "123-45-6789" not in alerts[0]["Message"]


def test_no_alert_when_file_is_clean(aws):
    upload(aws, "clean.txt", CLEAN_TEXT)

    result = handler.lambda_handler(s3_event("clean.txt"), None)

    assert result["processed"][0]["total_findings"] == 0
    assert read_redacted(aws, "clean.txt") == CLEAN_TEXT
    assert aws["alerts"]() == []
    assert aws["table"].scan()["Items"][0]["total_findings"] == 0


def test_mask_mode_from_environment(aws, monkeypatch):
    monkeypatch.setenv("REDACTION_MODE", "mask")
    upload(aws, "customer.txt", PII_TEXT)

    handler.lambda_handler(s3_event("customer.txt"), None)

    assert "SSN: ***-6789" in read_redacted(aws, "customer.txt")


def test_decodes_url_encoded_keys(aws):
    upload(aws, "intake/my file.txt", PII_TEXT)

    # S3 sends the key URL-encoded: spaces become "+".
    handler.lambda_handler(s3_event("intake/my+file.txt"), None)

    assert "[SSN]" in read_redacted(aws, "intake/my file.txt")


def test_handles_several_records_in_one_event(aws):
    upload(aws, "a.txt", PII_TEXT)
    upload(aws, "b.txt", CLEAN_TEXT)
    event = {"Records": s3_event("a.txt")["Records"] + s3_event("b.txt")["Records"]}

    result = handler.lambda_handler(event, None)

    assert [r["key"] for r in result["processed"]] == ["a.txt", "b.txt"]
    assert len(aws["table"].scan()["Items"]) == 2


def test_duplicate_event_does_not_duplicate_findings(aws):
    upload(aws, "customer.txt", PII_TEXT)
    event = s3_event("customer.txt")

    # S3 delivers events at least once, so the same event can arrive twice.
    handler.lambda_handler(event, None)
    handler.lambda_handler(event, None)

    assert len(aws["table"].scan()["Items"]) == 1


def test_skips_events_from_redacted_bucket(aws):
    aws["s3"].put_object(Bucket=REDACTED, Key="loop.txt", Body=PII_TEXT.encode("utf-8"))

    result = handler.lambda_handler(s3_event("loop.txt", bucket=REDACTED), None)

    assert result["processed"][0]["skipped"] is True
    assert aws["table"].scan()["Items"] == []
    assert aws["alerts"]() == []


def test_missing_setting_fails_fast(aws, monkeypatch):
    monkeypatch.delenv("FINDINGS_TABLE")

    with pytest.raises(RuntimeError, match="FINDINGS_TABLE"):
        handler.lambda_handler(s3_event("customer.txt"), None)


def test_rejects_unknown_mode(aws, monkeypatch):
    monkeypatch.setenv("REDACTION_MODE", "shred")

    with pytest.raises(RuntimeError, match="REDACTION_MODE"):
        handler.lambda_handler(s3_event("customer.txt"), None)
