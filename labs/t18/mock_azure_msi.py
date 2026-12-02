"""Minimal mock of the Azure Managed Identity (IMDS) token endpoint.

Lets `terraform plan` run with the azurerm provider without an Azure account: the provider
only needs a token whose claims it can parse. With brand-new resources, no data sources and
`resource_provider_registrations = "none"`, plan makes no Azure Resource Manager calls.

Usage: python3 mock_azure_msi.py <port>
"""
import base64
import http.server
import json
import sys
import time

TENANT_ID = "00000000-0000-0000-0000-000000000000"


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def _token() -> str:
    now = int(time.time())
    claims = {
        "aud": "https://management.azure.com/",
        "iss": f"https://sts.windows.net/{TENANT_ID}/",
        "tid": TENANT_ID,
        "oid": "11111111-1111-1111-1111-111111111111",
        "appid": "22222222-2222-2222-2222-222222222222",
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
    }
    return f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(claims)}.bW9jaw"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        now = int(time.time())
        body = json.dumps({
            "access_token": _token(),
            "refresh_token": "",
            "expires_in": "3600",
            "expires_on": str(now + 3600),
            "not_before": str(now),
            "resource": "https://management.azure.com/",
            "token_type": "Bearer",
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, fmt, *args):
        sys.stderr.write("mock-msi: " + fmt % args + "\n")


if __name__ == "__main__":
    http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
