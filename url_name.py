from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, HttpUrl
import httpx
from typing import List, Dict

app = FastAPI(title="API Security Scanner")

class ScanRequest(BaseModel):
    url: HttpUrl

class Issue(BaseModel):
    issue: str
    details: str
    remediation: str

class ScanReport(BaseModel):
    url: str
    issues_found: List[Issue]

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS. Missing this can allow protocol downgrade attacks.",
    "X-Content-Type-Options": "Prevents MIME sniffing. Should be set to 'nosniff'.",
    "X-Frame-Options": "Prevents clickjacking. Should be 'DENY' or 'SAMEORIGIN'.",
    "Content-Security-Policy": "Mitigates XSS and data injection attacks.",
    "Referrer-Policy": "Controls information sent in the Referer header.",
    "Permission-Policy": "Controls which APIs/features can be used in the browser.",
    "X-XSS-Protection": "Legacy header for XSS filtering; recommended to be set to '1; mode=block'."
}

SENSITIVE_KEYWORDS = [
    "password", "secret", "api_key", "token", "credential", "passwd", "authorization", "sessionid"
]

def generate_user_friendly_advice(issues):
    critical_issues = [i for i in issues if "Sensitive" in i.issue or "authentication" in i.issue.lower()]
    if not issues:
        return "This website appears generally safe to visit."
    if critical_issues:
        return "This website has serious security concerns. Avoid entering sensitive information."
    if len(issues) <= 2:
        return "This website lacks some security protections; caution is advised."
    return "Multiple security issues detected. Use this website carefully."

@app.post("/scan", response_model=ScanReport)
async def scan_api_security(scan_request: ScanRequest):
    url = scan_request.url
    url_str = str(url)
    issues = []
    # Check HTTPS usage
    if not url_str.startswith("https://"):

        issues.append(Issue(
            issue="Missing HTTPS",
            details="The URL does not use HTTPS, making it vulnerable to man-in-the-middle attacks.",
            remediation="Use HTTPS for all API endpoints to ensure encrypted communication."
        ))

    # Fetch the URL with HTTPX with a timeout
    request_headers = {"User-Agent": "Mozilla/5.0 (compatible; scanner-bot/1.0)"}
    try:
        
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            response = await client.get(url_str, headers=request_headers)
            response.raise_for_status()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to fetch the URL: {e}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Unexpected error: {e}")

    response_headers = {k.lower(): v for k, v in response.headers.items()}

    # Check required security headers
    missing_headers = []
    misconfigured_headers = []
    for header, description in SECURITY_HEADERS.items():
        header_lower = header.lower()
        if header_lower not in response_headers:
            missing_headers.append(header)
        else:
            # Some headers have recommended values, do a simple validation
            value = response_headers[header_lower].lower()
            if header == "X-Content-Type-Options" and value != "nosniff":
                misconfigured_headers.append(f"{header} (should be 'nosniff')")
            elif header == "X-Frame-Options" and value not in ["deny", "sameorigin"]:
                misconfigured_headers.append(f"{header} (should be 'DENY' or 'SAMEORIGIN')")
            elif header == "X-XSS-Protection" and value not in ["1; mode=block", "1"]:
                misconfigured_headers.append(f"{header} (recommended '1; mode=block')")

    if missing_headers:
        issues.append(Issue(
            issue="Missing Security Headers",
            details=f"The following security headers are missing: {', '.join(missing_headers)}",
            remediation="Configure the server to include these headers in all API responses."
        ))

    if misconfigured_headers:
        issues.append(Issue(
            issue="Misconfigured Security Headers",
            details=f"Headers misconfigured or set to less secure values: {', '.join(misconfigured_headers)}",
            remediation="Adjust server configuration to set these headers to recommended values."
        ))

    # Check for weak CORS policies
    cors_header = response_headers.get('access-control-allow-origin')
    if cors_header:
        if cors_header == "*" or cors_header == "null":
            issues.append(Issue(
                issue="Weak CORS Policy",
                details=f"CORS header 'Access-Control-Allow-Origin' is set to '{cors_header}' which allows any origin.",
                remediation="Restrict CORS policy to only trusted domains."
            ))

    # Check for open directory listing (basic heuristic: URL ends with / and response contains directory listing)
    if url_str.endswith('/'):
        body = response.text.lower()
        if "index of" in body or "directory listing" in body:
            issues.append(Issue(
                issue="Possible Open Directory Listing",
                details="The response body suggests directory listing is enabled.",
                remediation="Disable directory listing on the server to prevent unintended data exposure."
            ))

    # Check exposed sensitive information in response (basic keyword search)
    response_body_lower = response.text.lower()
    found_secrets = []
    for keyword in SENSITIVE_KEYWORDS:
        if keyword in response_body_lower:
            found_secrets.append(keyword)
    if found_secrets:
        issues.append(Issue(
            issue="Potential Sensitive Information Exposure",
            details=f"Response body contains sensitive keywords: {', '.join(set(found_secrets))}",
            remediation="Review API responses to avoid leaking sensitive data."
        ))

    # Check for improper error handling (look for stack traces or too much debug info)
    if any(x in response_body_lower for x in ["traceback", "exception", "stacktrace", "error at line"]):
        issues.append(Issue(
            issue="Improper Error Handling",
            details="Response body contains evidence of stack traces or detailed error messages.",
            remediation="Customize error messages to avoid exposing internal server or application details."
        ))

    if response.status_code == 200 and 'www-authenticate' not in response_headers and 'authorization' not in response_headers:
        issues.append(Issue(
            issue="Potential Missing Authentication",
            details="No authentication required for this endpoint; may be accessible by anyone.",
            remediation="Protect sensitive API endpoints with authentication."
        ))

    user_advice = generate_user_friendly_advice(issues)
    
    return ScanReport(url=str(url), issues_found=issues, user_friendly_advice=user_advice)
@app.get("/")
def read_root():
    return {"message": "API Security Scanner is running. Visit /docs for usage."}
