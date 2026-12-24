"""Seed or remediate intentional S3 and IAM misconfigurations in LocalStack."""

import argparse
import json
import os

import boto3
from botocore.exceptions import ClientError

ENDPOINT_URL = os.getenv("LOCALSTACK_ENDPOINT", "http://localhost:4566")
REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
BUCKET_NAME = "company-backups-dev"
OBJECT_KEY = "backup-2026-12.tar.gz"
ROLE_NAME = "dev-backup-role"
INLINE_POLICY_NAME = "dev-backup-inline-policy"

ASSUME_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def get_clients():
    kwargs = {
        "endpoint_url": ENDPOINT_URL,
        "region_name": REGION,
        "aws_access_key_id": os.getenv("AWS_ACCESS_KEY_ID", "test"),
        "aws_secret_access_key": os.getenv("AWS_SECRET_ACCESS_KEY", "test"),
    }
    return boto3.client("s3", **kwargs), boto3.client("iam", **kwargs)


def seed_misconfigurations(s3, iam) -> None:
    """Create S3 bucket, sample object, public access misconfigs, and over-permissive IAM role."""
    try:
        s3.create_bucket(Bucket=BUCKET_NAME)
        print(f"[+] Created bucket: {BUCKET_NAME}")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            print(f"[=] Bucket already exists: {BUCKET_NAME}")
        else:
            raise

    s3.put_object(
        Bucket=BUCKET_NAME,
        Key=OBJECT_KEY,
        Body=b"simulated-backup-archive-2026-12",
        ContentType="application/gzip",
    )
    print(f"[+] Uploaded sample object: s3://{BUCKET_NAME}/{OBJECT_KEY}")

    s3.put_bucket_acl(Bucket=BUCKET_NAME, ACL="public-read")
    print(f"[+] Set public-read ACL on {BUCKET_NAME}")

    public_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicReadGetObject",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{BUCKET_NAME}/*",
            }
        ],
    }
    s3.put_bucket_policy(Bucket=BUCKET_NAME, Policy=json.dumps(public_policy))
    print(f"[+] Applied wildcard public bucket policy on {BUCKET_NAME}")

    try:
        iam.create_role(
            RoleName=ROLE_NAME,
            AssumeRolePolicyDocument=json.dumps(ASSUME_ROLE_POLICY),
            Description="Development backup role (intentionally over-permissive in lab)",
        )
        print(f"[+] Created IAM role: {ROLE_NAME}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "EntityAlreadyExists":
            print(f"[=] IAM role already exists: {ROLE_NAME}")
        else:
            raise

    wildcard_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": "*",
            }
        ],
    }
    iam.put_role_policy(
        RoleName=ROLE_NAME,
        PolicyName=INLINE_POLICY_NAME,
        PolicyDocument=json.dumps(wildcard_policy),
    )
    print(f"[+] Attached inline s3:* on * policy '{INLINE_POLICY_NAME}' to {ROLE_NAME}")


def remediate_misconfigurations(s3, iam) -> None:
    """Lock down S3 public access and scope down IAM role permissions."""
    try:
        s3.put_bucket_acl(Bucket=BUCKET_NAME, ACL="private")
        print(f"[+] Set bucket ACL to private on {BUCKET_NAME}")
    except ClientError as exc:
        print(f"[!] Could not update bucket ACL: {exc}")

    try:
        s3.delete_bucket_policy(Bucket=BUCKET_NAME)
        print(f"[+] Deleted public bucket policy on {BUCKET_NAME}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchBucketPolicy":
            print(f"[=] No bucket policy to delete on {BUCKET_NAME}")
        else:
            print(f"[!] Could not delete bucket policy: {exc}")

    try:
        s3.put_public_access_block(
            Bucket=BUCKET_NAME,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        print(f"[+] Enabled PublicAccessBlock on {BUCKET_NAME}")
    except ClientError as exc:
        print(f"[!] Could not set PublicAccessBlock: {exc}")

    least_privilege_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{BUCKET_NAME}/*",
            }
        ],
    }
    try:
        iam.put_role_policy(
            RoleName=ROLE_NAME,
            PolicyName=INLINE_POLICY_NAME,
            PolicyDocument=json.dumps(least_privilege_policy),
        )
        print(f"[+] Scoped '{INLINE_POLICY_NAME}' on {ROLE_NAME} to {BUCKET_NAME}/*")
    except ClientError as exc:
        print(f"[!] Could not update IAM role policy: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Seed or remediate CloudDrift Guard lab misconfigurations in LocalStack."
    )
    parser.add_argument(
        "--remediate",
        action="store_true",
        help="Remediate the seeded S3 and IAM misconfigurations.",
    )
    args = parser.parse_args()

    s3, iam = get_clients()
    if args.remediate:
        remediate_misconfigurations(s3, iam)
    else:
        seed_misconfigurations(s3, iam)


if __name__ == "__main__":
    main()
