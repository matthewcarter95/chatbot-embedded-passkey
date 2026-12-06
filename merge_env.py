#!/usr/bin/env python3
"""
merge_env.py — merges managed (non-secret) env vars into the current Lambda
environment. Reads the current env as JSON from stdin, prints the merged
{"Variables": {...}} JSON to stdout for use with update-function-configuration.

AUTH0_M2M_CLIENT_SECRET is explicitly removed — the M2M client now uses
private_key_jwt (RS256); no client secret belongs in the Lambda environment.

Secret values (Auth0 client secret, HubSpot tokens, DocuSeal token, etc.) are
NOT listed here so they are preserved as-is from the live Lambda configuration.
"""

import json
import sys

current = json.load(sys.stdin)

# Non-secret, managed values. Update these when config changes.
managed = {
    "AUTH0_DOMAIN":               "ciam.dvlysolutions.com",
    "AUTH0_CLIENT_ID":            "SsPzf3ygbpQviekjf2WlRPhwJOtPS0Gn",
    "AUTH0_AUDIENCE":             "api://kb/",
    "AUTH0_M2M_CLIENT_ID":        "iomyI2SEONMEikPNjSMd5k6BBLJ67qah",
    "AUTH0_METRICS_AUDIENCE":     "api://metrics",
    "M2M_PRIVATE_KEY_SSM_NAME":   "/dvly/chatbot/m2m-private-key",
    "REPORTS_API_URL":            "https://vn82pol5a6.execute-api.us-east-1.amazonaws.com",
    "AWS_REGION":                 "us-east-1",
    "AWS_ACCOUNT_ID":             "223778538359",
    "BEDROCK_MODEL_ID":           "amazon.nova-pro-v1:0",
    "CORS_ORIGIN":                "https://talk.dvlysolutions.com,https://dvlysolutions.com,https://www.dvlysolutions.com",
    "DOCUSEAL_BASE":              "https://docuseal.dvlysolutions.com",
    "MANAGED_CIAM_MSA_SEND_EMAIL": "false",
    "MANAGED_CIAM_MSA_TEMPLATE_ID": "4",
    "MNDA_TEMPLATE_VERSION":      "2",
    "MSA_PROVIDER_NAME":          "Matthew Carter",
    "MSA_PROVIDER_EMAIL":         "matt.carter@dvlysolutions.com",
    "HUBSPOT_REDIRECT_URI":       "https://talk-api.dvlysolutions.com/api/hubspot/callback",
    "HUBSPOT_MSA_SENT_STAGE":     "contractsent",
    "HUBSPOT_MSA_SIGNED_STAGE":   "closedwon",
}

merged = dict(current)
merged.update(managed)
merged.pop("AUTH0_M2M_CLIENT_SECRET", None)  # removed — private_key_jwt replaces this

print(json.dumps({"Variables": merged}))
