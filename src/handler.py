"""AWS Lambda entry point: redact PII from files uploaded to S3.

Flow for each uploaded file:
  1. Read the object from the raw bucket named in the S3 event.
  2. Run the pure-Python detector (pii_redactor) on its text.
  3. Write the cleaned copy to the redacted bucket under the same key.
  4. Save counts by PII type (never the values) to DynamoDB.
  5. Publish an SNS alert if any PII was found.

All resource names come from environment variables, so the same code runs
in every account and stage. AWS permissions come from the Lambda's IAM
execution role, never from keys in code.
"""

from __future__ import annotations

import logging
import os
from functools import lru_cache
from typing import Any, Dict, List
from urllib.parse import unquote_plus

import boto3

from pii_redactor import redact, summarize

logger = logging.getLogger()
logger.setLevel(logging.INFO)

VALID_MODES = {"redact", "mask"}


def _config() -> Dict[str, str]:
    """Read settings from environment variables, failing fast if one is missing."""
    try:
        config = {
            "redacted_bucket": os.environ["REDACTED_BUCKET"],
            "findings_table": os.environ["FINDINGS_TABLE"],
            "alert_topic_arn": os.environ["ALERT_TOPIC_ARN"],
            "mode": os.environ.get("REDACTION_MODE", "redact"),
        }
    except KeyError as missing:
        raise RuntimeError(f"Missing required environment variable: {missing}") from None
    if config["mode"] not in VALID_MODES:
        raise RuntimeError(f"REDACTION_MODE must be one of {sorted(VALID_MODES)}")
    return config


@lru_cache(maxsize=None)
def _aws():
    """Create AWS clients once per Lambda container and reuse them.

    Code outside the handler (or cached like this) survives between "warm"
    invocations, so later runs skip the cost of building new clients.
    """
    return {
        "s3": boto3.client("s3"),
        "table": boto3.resource("dynamodb"),
        "sns": boto3.client("sns"),
    }


def process_record(record: Dict[str, Any], config: Dict[str, str]) -> Dict[str, Any]:
    """Redact one uploaded file and record what was found."""
    aws = _aws()
    source_bucket = record["s3"]["bucket"]["name"]
    # Keys arrive URL-encoded in S3 events: "my file.txt" becomes "my+file.txt".
    key = unquote_plus(record["s3"]["object"]["key"])

    # Defense in depth against an infinite trigger loop: never process our own output.
    if source_bucket == config["redacted_bucket"]:
        logger.warning("Skipping %s: event came from the redacted bucket", key)
        return {"key": key, "skipped": True}

    obj = aws["s3"].get_object(Bucket=source_bucket, Key=key)
    text = obj["Body"].read().decode("utf-8")

    cleaned, findings = redact(text, mode=config["mode"])
    counts = summarize(findings)
    total = sum(counts.values())

    aws["s3"].put_object(
        Bucket=config["redacted_bucket"],
        Key=key,
        Body=cleaned.encode("utf-8"),
        ContentType="text/plain; charset=utf-8",
    )

    # The event time is the same on a retried delivery of the same event, so a
    # duplicate overwrites this item instead of creating a second one (idempotent).
    table = aws["table"].Table(config["findings_table"])
    table.put_item(
        Item={
            "file_key": key,
            "processed_at": record.get("eventTime", "unknown"),
            "source_bucket": source_bucket,
            "mode": config["mode"],
            "total_findings": total,
            "counts": counts,
        }
    )

    if total:
        aws["sns"].publish(
            TopicArn=config["alert_topic_arn"],
            Subject="PII found in an uploaded file",
            Message=(
                f"File: s3://{source_bucket}/{key}\n"
                f"PII found (counts by type): {counts}\n"
                f"Redacted copy: s3://{config['redacted_bucket']}/{key}"
            ),
        )

    # Log counts only. Sensitive values never reach CloudWatch Logs.
    logger.info("Processed %s: %d findings %s", key, total, counts)
    return {"key": key, "total_findings": total, "counts": counts}


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, List[Dict[str, Any]]]:
    """Entry point Lambda calls. One S3 event can hold several records."""
    config = _config()
    results = [process_record(record, config) for record in event.get("Records", [])]
    return {"processed": results}
