"""SigV4 against the example in AWS's 'Signature Version 4 signing process' documentation (IAM ListUsers)."""

from datetime import datetime, timezone

from aws_sigv4 import sign


def test_matches_aws_documented_signature():
    h = sign("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", region="us-east-1", service="iam",
             access_key="AKIDEXAMPLE", secret_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
             headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
             now=datetime(2015, 8, 30, 12, 36, 0, tzinfo=timezone.utc))
    assert h["authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date, "
        "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    )
