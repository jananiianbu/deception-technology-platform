import json
from datetime import datetime, timezone
from typing import Any, Dict

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from app.config import settings


class AWSDeceptionBridge:
    """
    Integrates with AWS EC2, S3, Lambda, SQS, and CloudWatch via boto3.
    Automatically runs in local Cloud Simulation Mode if AWS credentials are not configured.
    """

    def __init__(self):
        self.region = settings.AWS_REGION
        self.has_credentials = bool(
            settings.AWS_ACCESS_KEY_ID and settings.AWS_SECRET_ACCESS_KEY
        )
        self.telemetry_buffer = []

    def _client(self, service_name: str):
        return boto3.client(
            service_name,
            region_name=self.region,
            aws_access_key_id=settings.AWS_ACCESS_KEY_ID or None,
            aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY or None,
        )

    def publish_sqs_alert(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self.has_credentials and settings.AWS_SQS_QUEUE_URL:
            try:
                sqs = self._client("sqs")
                resp = sqs.send_message(
                    QueueUrl=settings.AWS_SQS_QUEUE_URL,
                    MessageBody=json.dumps(payload, default=str),
                )
                return {
                    "mode": "live_aws",
                    "service": "SQS",
                    "message_id": resp.get("MessageId"),
                }
            except (BotoCoreError, ClientError, NoCredentialsError) as exc:
                return {"mode": "simulation_fallback", "service": "SQS", "error": str(exc)}

        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": "SQS",
            "action": "SendMessage",
            "payload": payload,
        }
        self.telemetry_buffer.append(record)
        self.telemetry_buffer = self.telemetry_buffer[-100:]
        return {"mode": "simulation", "service": "SQS", "status": "queued_locally"}

    def put_cloudwatch_metric(self, metric_name: str, value: float, unit: str = "Count") -> Dict[str, Any]:
        if self.has_credentials:
            try:
                cw = self._client("cloudwatch")
                cw.put_metric_data(
                    Namespace="DeceptionTechnology/Security",
                    MetricData=[
                        {
                            "MetricName": metric_name,
                            "Value": float(value),
                            "Unit": unit,
                        }
                    ],
                )
                return {"mode": "live_aws", "service": "CloudWatch", "metric": metric_name}
            except (BotoCoreError, ClientError, NoCredentialsError) as exc:
                return {"mode": "simulation_fallback", "service": "CloudWatch", "error": str(exc)}

        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": "CloudWatch",
            "metric": metric_name,
            "value": value,
        }
        self.telemetry_buffer.append(record)
        self.telemetry_buffer = self.telemetry_buffer[-100:]
        return {"mode": "simulation", "service": "CloudWatch", "metric": metric_name, "value": value}

    def upload_decoy_s3_object(self, key: str, content: str) -> Dict[str, Any]:
        if self.has_credentials and settings.AWS_S3_DECOY_BUCKET:
            try:
                s3 = self._client("s3")
                s3.put_object(
                    Bucket=settings.AWS_S3_DECOY_BUCKET,
                    Key=key,
                    Body=content.encode("utf-8"),
                )
                return {
                    "mode": "live_aws",
                    "service": "S3",
                    "bucket": settings.AWS_S3_DECOY_BUCKET,
                    "key": key,
                }
            except (BotoCoreError, ClientError, NoCredentialsError) as exc:
                return {"mode": "simulation_fallback", "service": "S3", "error": str(exc)}

        return {
            "mode": "simulation",
            "service": "S3",
            "bucket": settings.AWS_S3_DECOY_BUCKET or "decoy-corp-confidential-vault",
            "key": key,
            "status": "staged_in_decoy_bucket",
        }

    def get_integration_status(self) -> Dict[str, Any]:
        return {
            "region": self.region,
            "live_aws_configured": self.has_credentials,
            "sqs_configured": bool(settings.AWS_SQS_QUEUE_URL),
            "s3_bucket": settings.AWS_S3_DECOY_BUCKET or "decoy-corp-confidential-vault (simulated)",
            "cloudwatch_log_group": settings.AWS_CLOUDWATCH_LOG_GROUP,
            "recent_cloud_telemetry": self.telemetry_buffer[-15:][::-1],
        }


aws_bridge = AWSDeceptionBridge()
