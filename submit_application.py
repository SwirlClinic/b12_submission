#!/usr/bin/env python3
"""
B12 Application Submission Script

This script submits an application to B12's API endpoint with proper
HMAC-SHA256 signing as required by their specification.
"""

import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


def get_env_var(name: str) -> str:
    """Get required environment variable or exit with error."""
    value = os.environ.get(name)
    if not value:
        print(f"Error: Required environment variable {name} is not set", file=sys.stderr)
        sys.exit(1)
    return value


def create_payload() -> dict:
    """Create the submission payload with all required fields."""
    # Get values from environment variables
    name = get_env_var("APPLICANT_NAME")
    email = get_env_var("APPLICANT_EMAIL")
    resume_link = get_env_var("RESUME_LINK")
    repository_link = get_env_var("REPOSITORY_LINK")
    action_run_link = get_env_var("ACTION_RUN_LINK")
    
    # Generate ISO 8601 timestamp (single datetime call for consistency)
    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
    
    return {
        "timestamp": timestamp,
        "name": name,
        "email": email,
        "resume_link": resume_link,
        "repository_link": repository_link,
        "action_run_link": action_run_link,
    }


def canonicalize_payload(payload: dict) -> bytes:
    """Convert payload to canonical JSON format (sorted keys, no whitespace, UTF-8)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_signature(body: bytes, secret: str) -> str:
    """Compute HMAC-SHA256 signature of the body using the signing secret."""
    signature = hmac.new(
        key=secret.encode("utf-8"),
        msg=body,
        digestmod=hashlib.sha256
    ).hexdigest()
    return f"sha256={signature}"


def submit_application(payload: dict, signing_secret: str) -> dict:
    """Submit the application to B12's API endpoint."""
    url = "https://b12.io/apply/submission"
    
    # Canonicalize the payload
    body = canonicalize_payload(payload)
    
    # Compute the signature
    signature = compute_signature(body, signing_secret)
    
    # Prepare the request
    headers = {
        "Content-Type": "application/json",
        "X-Signature-256": signature,
    }
    
    print(f"Submitting application to {url}")
    print(f"Payload: {body.decode('utf-8')}")
    print(f"Signature: {signature}")
    
    request = Request(url, data=body, headers=headers, method="POST")
    
    try:
        with urlopen(request) as response:
            response_body = response.read().decode("utf-8")
            return json.loads(response_body)
    except HTTPError as e:
        error_body = e.read().decode("utf-8") if e.fp else "No response body"
        print(f"HTTP Error {e.code}: {e.reason}", file=sys.stderr)
        print(f"Response: {error_body}", file=sys.stderr)
        sys.exit(1)
    except URLError as e:
        print(f"URL Error: {e.reason}", file=sys.stderr)
        sys.exit(1)


def main():
    # The signing secret (treated as a secret in implementation)
    signing_secret = os.environ.get("SIGNING_SECRET", "hello-there-from-b12")
    
    # Create the payload
    payload = create_payload()
    
    # Submit the application
    response = submit_application(payload, signing_secret)
    
    # Print the result
    if response.get("success"):
        receipt = response.get("receipt", "No receipt provided")
        print(f"\n{'='*50}")
        print("APPLICATION SUBMITTED SUCCESSFULLY!")
        print(f"{'='*50}")
        print(f"Receipt: {receipt}")
        print(f"{'='*50}\n")
    else:
        print(f"Submission failed: {response}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
