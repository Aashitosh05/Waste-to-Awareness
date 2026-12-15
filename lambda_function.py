
import os
import json
import base64
import uuid
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

# AWS configuration
TABLE_NAME = os.environ["TABLE_NAME"]
IMAGE_BUCKET = os.environ["IMAGE_BUCKET"]

dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(TABLE_NAME)

s3 = boto3.client("s3")
rekognition = boto3.client("rekognition")

HEADERS = {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "OPTIONS,POST"
}


def response(status_code, body):
    return {
        "statusCode": status_code,
        "headers": HEADERS,
        "body": json.dumps(body, default=str)
    }


def current_time():
    return datetime.now(timezone.utc).isoformat()


def parse_body(event):
    body = event.get("body") or "{}"

    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode("utf-8")

    if isinstance(body, str):
        return json.loads(body)

    return body


def analyze_severity(labels, category):
    words = " ".join(labels).lower()
    category = category.lower()
    combined = words + " " + category

    high_terms = [
        "chemical", "smoke", "fire", "hazardous"
    ]

    medium_terms = [
        "garbage", "waste", "plastic", "dump",
        "pollution", "trash", "bottle"
    ]

    if any(term in combined for term in high_terms):
        return "High"

    if any(term in combined for term in medium_terms):
        return "Medium"

    return "Low"


def create_report(data):
    title = str(data.get("title", "")).strip()
    location = str(data.get("location", "")).strip()

    if not title or not location:
        return response(
            400,
            {"error": "Title and location are required."}
        )

    report_id = "WTA-" + uuid.uuid4().hex[:8].upper()
    created_at = current_time()

    category = str(
        data.get("category", "Other environmental issue")
    )[:80]

    image_key = ""
    labels = []

    image_base64 = data.get("imageBase64")
    image_type = data.get("imageType", "image/jpeg")

    if image_base64:
        if image_type not in ("image/jpeg", "image/png"):
            return response(
                400,
                {"error": "Only JPG and PNG images are supported."}
            )

        try:
            image_bytes = base64.b64decode(
                image_base64,
                validate=True
            )
        except Exception:
            return response(
                400,
                {"error": "Invalid image data."}
            )

        if len(image_bytes) > 4 * 1024 * 1024:
            return response(
                400,
                {"error": "Image must be 4 MB or smaller."}
            )

        if not image_bytes:
            return response(
                400,
                {"error": "The image is empty."}
            )

        extension = "png" if image_type == "image/png" else "jpg"
        image_key = f"evidence/{report_id}.{extension}"

        s3.put_object(
            Bucket=IMAGE_BUCKET,
            Key=image_key,
            Body=image_bytes,
            ContentType=image_type,
            ServerSideEncryption="AES256"
        )

        try:
            result = rekognition.detect_labels(
                Image={"Bytes": image_bytes},
                MaxLabels=12,
                MinConfidence=65
            )

            labels = [
                item["Name"]
                for item in result.get("Labels", [])
            ]

        except Exception as error:
            # The report can still be submitted if image analysis fails.
            print("Rekognition error:", str(error))

    severity = analyze_severity(labels, category)
    actor = str(data.get("actor", "Citizen"))[:40]

    report = {
        "reportId": report_id,
        "title": title[:100],
        "category": category,
        "location": location[:160],
        "description": str(data.get("description", ""))[:1000],
        "createdAt": created_at,
        "updatedAt": created_at,
        "status": "Open",
        "severity": severity,
        "aiLabels": labels,
        "imageKey": image_key,
        "assignedTo": "Municipal Corporation",
        "submittedBy": actor,
        "history": [
            {
                "status": "Open",
                "at": created_at,
                "by": actor
            }
        ]
    }

    table.put_item(Item=report)

    return response(
        201,
        {
            "message": "Complaint submitted successfully.",
            "report": report
        }
    )


def list_reports():
    result = table.scan()
    reports = result.get("Items", [])

    while "LastEvaluatedKey" in result:
        result = table.scan(
            ExclusiveStartKey=result["LastEvaluatedKey"]
        )
        reports.extend(result.get("Items", []))

    reports.sort(
        key=lambda item: item.get("createdAt", ""),
        reverse=True
    )

    return response(200, {"reports": reports})


def update_report(data):
    report_id = str(data.get("reportId", "")).strip()
    status = str(data.get("status", "")).strip()
    actor = str(data.get("actor", "Demo user"))[:40]

    allowed_statuses = {
        "Open",
        "Under Review",
        "Escalated",
        "Resolved"
    }

    if not report_id or status not in allowed_statuses:
        return response(
            400,
            {"error": "Invalid report ID or status."}
        )

    result = table.get_item(
        Key={"reportId": report_id}
    )

    report = result.get("Item")

    if not report:
        return response(
            404,
            {"error": "Complaint not found."}
        )

    if status in ("Escalated", "Under Review"):
        assigned_to = "NGO"
    elif status == "Resolved":
        assigned_to = "Closed / Resolved"
    else:
        assigned_to = "Municipal Corporation"

    updated_at = current_time()

    history = report.get("history", [])
    history.append({
        "status": status,
        "at": updated_at,
        "by": actor
    })

    table.update_item(
        Key={"reportId": report_id},
        UpdateExpression=(
            "SET #status = :status, "
            "assignedTo = :assigned, "
            "updatedAt = :updated, "
            "#history = :history"
        ),
        ExpressionAttributeNames={
            "#status": "status",
            "#history": "history"
        },
        ExpressionAttributeValues={
            ":status": status,
            ":assigned": assigned_to,
            ":updated": updated_at,
            ":history": history
        }
    )

    updated_report = table.get_item(
        Key={"reportId": report_id}
    ).get("Item")

    return response(
        200,
        {
            "message": "Complaint status updated.",
            "report": updated_report
        }
    )


# Corrected AWS Lambda entry point
def lambda_handler(event, context):
    try:
        method = (
            event.get("requestContext", {})
            .get("http", {})
            .get("method", "")
        )

        if method == "OPTIONS":
            return response(200, {"ok": True})

        data = parse_body(event)
        action = data.get("action")

        if action == "create":
            return create_report(data)

        if action == "list":
            return list_reports()

        if action == "update":
            return update_report(data)

        return response(
            400,
            {
                "error": (
                    "Unknown action. Use create, list, or update."
                )
            }
        )

    except json.JSONDecodeError:
        return response(
            400,
            {"error": "Request body must contain valid JSON."}
        )

    except ClientError as error:
        print("AWS service error:", str(error))
        return response(
            500,
            {
                "error": (
                    "AWS service error. Check IAM permissions "
                    "and CloudWatch logs."
                )
            }
        )

    except Exception as error:
        print("Unexpected error:", str(error))
        return response(
            500,
            {
                "error": (
                    "Internal server error. Check CloudWatch logs."
                )
            }
        )
