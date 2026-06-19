"""
Threadwell Salesforce MCP (read-only, remote)
=============================================
A remote (streamable-HTTP) MCP server that exposes READ-ONLY Salesforce tools to
the Threadwell oversight agent: SOQL query, object describe, and SOSL search.

Why this exists
---------------
The original salesforce-mcp plugin (by 5k Consulting) is a *stdio* server meant
to run locally inside Claude Code / Cowork. The managed oversight agent can only
connect to *remote URL* MCP servers, so this wraps the same Salesforce logic as a
deployable HTTP service.

Safety
------
- READ ONLY. Only query_records, get_object_fields, and search_records are
  exposed. No create / update / delete (Salesforce writes stay disabled until
  Phase 2, per the agent's policy).
- Auth: every MCP request must carry  Authorization: Bearer <MCP_BEARER_TOKEN>.
  /health is public for uptime checks.
- Salesforce credentials (client-credentials flow) live only in this service's
  env: SF_CONSUMER_KEY, SF_CONSUMER_SECRET, SF_DOMAIN.

Env vars
--------
SF_CONSUMER_KEY     Consumer Key from the Salesforce External Client App
SF_CONSUMER_SECRET  Consumer Secret from the same app
SF_DOMAIN           My Domain subdomain, e.g. "myorg.my" (no .salesforce.com)
MCP_BEARER_TOKEN    Shared secret the agent must present to call this server
"""

import os
import json
import base64

import requests
from simple_salesforce import Salesforce
from simple_salesforce.exceptions import SalesforceError

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, PlainTextResponse

MCP_BEARER_TOKEN = os.environ.get("MCP_BEARER_TOKEN", "")


def get_sf_client() -> Salesforce:
    """Authenticate to Salesforce via OAuth 2.0 Client Credentials flow."""
    consumer_key = os.environ["SF_CONSUMER_KEY"]
    consumer_secret = os.environ["SF_CONSUMER_SECRET"]
    domain = os.environ.get("SF_DOMAIN", "login")

    auth_url = f"https://{domain}.salesforce.com/services/oauth2/token"

    credentials = base64.b64encode(f"{consumer_key}:{consumer_secret}".encode()).decode()
    headers = {
        "Authorization": f"Basic {credentials}",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    resp = requests.post(auth_url, data={"grant_type": "client_credentials"}, headers=headers)

    if not resp.ok or "error" in resp.json():
        resp = requests.post(auth_url, data={
            "grant_type": "client_credentials",
            "client_id": consumer_key,
            "client_secret": consumer_secret,
        })

    if not resp.ok:
        raise Exception(f"OAuth {resp.status_code} error: {resp.text}")
    auth = resp.json()
    if "error" in auth:
        raise Exception(f"OAuth error [{auth['error']}]: {auth.get('error_description', '')}")

    return Salesforce(instance_url=auth["instance_url"], session_id=auth["access_token"])


mcp = FastMCP(
    "threadwell-salesforce-readonly",
    # The managed-agent proxy connects over the public Railway host. FastMCP's default
    # DNS-rebinding protection only allows localhost Host headers, so it rejects that
    # connection with 421 "Invalid Host header" (surfaces as ToolboxUnavailableError).
    # This endpoint is already protected by the bearer-token middleware below and sits
    # behind Railway's HTTPS proxy, so the localhost host check is unnecessary here.
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


@mcp.tool()
def query_records(soql: str) -> str:
    """Run a read-only SOQL query and return matching records as JSON.
    Example: SELECT Id, Name, Website FROM Account WHERE Industry = 'Non-Profit' LIMIT 50
    Use this for suppression checks (find existing Accounts/Contacts/Leads/Opportunities)."""
    try:
        sf = get_sf_client()
        result = sf.query_all(soql)
        records = result.get("records", [])
        for r in records:
            r.pop("attributes", None)
        return json.dumps({"totalSize": result.get("totalSize", len(records)), "records": records}, indent=2)
    except SalesforceError as e:
        return json.dumps({"error": str(e)})
    except Exception as e:
        return json.dumps({"error": f"Unexpected error: {str(e)}"})


@mcp.tool()
def get_object_fields(object_type: str) -> str:
    """Describe a Salesforce object and return its field names, labels, and types."""
    try:
        sf = get_sf_client()
        desc = sf.__getattr__(object_type).describe()
        fields = [
            {"name": f["name"], "label": f["label"], "type": f["type"]}
            for f in desc["fields"]
        ]
        return json.dumps({"object": object_type, "fields": fields}, indent=2)
    except SalesforceError as e:
        return json.dumps({"error": str(e)})
    except Exception as e:
        return json.dumps({"error": f"Unexpected error: {str(e)}"})


@mcp.tool()
def search_records(sosl: str) -> str:
    """Run a read-only SOSL search across multiple objects.
    Example: FIND {Acme} IN ALL FIELDS RETURNING Account(Id, Name), Contact(Id, Name, Email)"""
    try:
        sf = get_sf_client()
        result = sf.search(sosl)
        records = result.get("searchRecords", [])
        for r in records:
            r.pop("attributes", None)
        return json.dumps({"totalSize": len(records), "records": records}, indent=2)
    except SalesforceError as e:
        return json.dumps({"error": str(e)})
    except Exception as e:
        return json.dumps({"error": f"Unexpected error: {str(e)}"})


# Streamable-HTTP ASGI app (MCP endpoint is served at /mcp)
app = mcp.streamable_http_app()


class BearerAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.url.path.rstrip("/") == "/health":
            return PlainTextResponse("ok")
        if not MCP_BEARER_TOKEN:
            return JSONResponse({"error": "Server not configured: MCP_BEARER_TOKEN missing."}, status_code=500)
        if request.headers.get("authorization", "") != f"Bearer {MCP_BEARER_TOKEN}":
            return JSONResponse({"error": "Invalid or missing bearer token."}, status_code=401)
        return await call_next(request)


app.add_middleware(BearerAuthMiddleware)
