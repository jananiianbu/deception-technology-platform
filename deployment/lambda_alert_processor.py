import json
import os
import boto3

cloudwatch = boto3.client("cloudwatch")
sns = boto3.client("sns")


def lambda_handler(event, context):
    """
    AWS Lambda function triggered by SQS (deception-security-alerts-queue).
    Pushes custom severity metrics to CloudWatch and optionally forwards Critical alerts via SNS.
    """
    processed = 0
    sns_topic_arn = os.environ.get("ALERT_SNS_TOPIC_ARN", "")

    for record in event.get("Records", []):
        body = json.loads(record.get("body", "{}"))
        severity = body.get("severity", "Medium")
        module_code = body.get("module_code", "M00")
        risk_score = float(body.get("risk_score", 50.0))

        cloudwatch.put_metric_data(
            Namespace="DeceptionTechnology/LambdaProcessor",
            MetricData=[
                {
                    "MetricName": "ProcessedSecurityAlerts",
                    "Dimensions": [
                        {"Name": "Severity", "Value": severity},
                        {"Name": "Module", "Value": module_code},
                    ],
                    "Value": 1.0,
                    "Unit": "Count",
                },
                {
                    "MetricName": "ThreatRiskScore",
                    "Value": risk_score,
                    "Unit": "None",
                },
            ],
        )

        if severity == "Critical" and sns_topic_arn:
            sns.publish(
                TopicArn=sns_topic_arn,
                Subject=f"[CRITICAL DECEPTION ALERT] {body.get('title', 'Threat Detected')}",
                Message=json.dumps(body, indent=2),
            )
        processed += 1

    return {"statusCode": 200, "processed_records": processed}
