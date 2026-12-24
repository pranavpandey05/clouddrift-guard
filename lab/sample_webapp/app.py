import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

DEFAULT_BUCKET_URL = "http://localhost:4566/company-backups-dev/backup-2026-12.tar.gz"
BUCKET_URL = os.getenv("BUCKET_URL", DEFAULT_BUCKET_URL)

app = FastAPI(title="Sample Vulnerable WebApp", debug=True)

# Intentionally permissive CORS and no security headers (CSP, X-Frame-Options, HSTS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {"service": "sample-webapp", "status": "running"}


@app.get("/api/config")
def get_config():
    return {
        "environment": "development",
        "debug": True,
        "backup_url": BUCKET_URL,
        "storage_bucket": "company-backups-dev",
        "aws_region": "us-east-1",
    }


@app.get("/debug")
def get_debug():
    return {
        "debug_mode": True,
        "bucket_url": BUCKET_URL,
        "iam_role": "dev-backup-role",
        "localstack_endpoint": "http://localhost:4566",
        "env_preview": {
            "BUCKET_URL": BUCKET_URL,
            "AWS_DEFAULT_REGION": "us-east-1",
        },
    }


@app.get("/.env", response_class=PlainTextResponse)
def get_env_file():
    return (
        f"ENVIRONMENT=development\n"
        f"DEBUG=true\n"
        f"BUCKET_URL={BUCKET_URL}\n"
        f"AWS_ACCESS_KEY_ID=test\n"
        f"AWS_SECRET_ACCESS_KEY=test\n"
        f"AWS_DEFAULT_REGION=us-east-1\n"
    )
