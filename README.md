# API Security Scanner

## Overview
API Security Scanner is a Python-based web tool built using the FastAPI framework. It allows users to quickly assess the security of websites and public REST APIs by submitting their URLs, providing both technical analysis and easy-to-understand advice. The scanner automatically checks for missing HTTPS, insecure or missing HTTP security headers, weak CORS policies, exposed sensitive information, improper error handling, and potential authentication gaps, then generates actionable reports to help users determine site/API safety.

## Features
- Automated scan for common web/API vulnerabilities.
- Checks for HTTPS enforcement and critical HTTP security headers.
- Detects weak CORS configuration and open directory listings.
- Searches API response bodies for sensitive data like passwords or tokens.
- Flags improper error handling that could leak backend details.
- Alerts if authentication may be missing from API endpoints.
- Delivers clear, user-friendly safety advice along with technical findings.

## Technologies Used
- Python 3
- FastAPI (backend REST API development)
- Pydantic (data validation/schema modeling)
- HTTPX (asynchronous HTTP requests)
- Uvicorn (ASGI server)
- Swagger UI/OpenAPI (auto-generated interactive documentation)

## Getting Started

### Installation

1. Clone the repository and install dependencies:
    ```
    pip install fastapi httpx uvicorn
    ```

2. Save the main script (e.g., `api_security_scanner.py`).

3. Run the app locally:
    ```
    uvicorn api_security_scanner:app --reload
    ```

4. Open [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) in your browser to access Swagger UI.

### Usage

- Use the `/scan` endpoint via Swagger UI or with a tool like `curl` to submit a URL for security scanning.
- The scanner will return a detailed vulnerability report and a summary message for general users.

## Example

```
{
  "url": "https://api.example.com",
  "issues_found": [
    {
      "issue": "Missing Security Headers",
      "details": "Strict-Transport-Security header not set",
      "remediation": "Enable HSTS header in server responses."
    }
  ],
  "user_friendly_advice": "This website lacks some security protections; caution is advised."
}
```

## License
This project is provided for educational and professional development purposes.

## Author
Cybersecurity Fresher – Python & FastAPI Developer
```
# API Security Scanner

API Security Scanner is a Python web project built with FastAPI that enables users to assess the security of websites and REST APIs by submitting URLs for automated vulnerability checks. The tool analyzes endpoints for missing HTTPS, insecure or absent HTTP security headers, weak CORS rules, exposed sensitive information, improper error handling, and missing authentication, then generates clear technical findings and user-friendly safety advice. Technologies used include Python 3, FastAPI, Pydantic, HTTPX, Uvicorn, and Swagger UI/OpenAPI for interactive documentation and reporting. 

## How to Run

1. Install dependencies:  
   `pip install fastapi httpx uvicorn`
2. Start server:  
   `uvicorn api_security_scanner:app --reload`
3. Use Swagger UI:  
   Visit `http://127.0.0.1:8000/docs` to submit URLs and review scan reports.

[7](https://www.makeareadme.com)
[8](https://www.youtube.com/watch?v=aSdVU9-SxH4)
[9](https://gitlab.com/juanesquintero/fastapi-template)
