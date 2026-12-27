
from fastapi import FastAPI
from pydantic import BaseModel, Field
from urllib.parse import urlsplit
import ipaddress

app = FastAPI(
    title="PhishNet AI",
    description="Educational URL Security Analysis API",
    version="1.0.0"
)

# Request data validation
class URLRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)


# Home API
@app.get("/")
def home():
    return {
        "message": "Welcome to PhishNet AI API",
        "status": "running"
    }


# URL Security Scanner API
@app.post("/api/scan/url")
def scan_url(data: URLRequest):

    raw_url = data.url.strip()

    try:
        parsed = urlsplit(raw_url)

        if parsed.scheme not in ("http", "https"):
            return {
                "valid": False,
                "message": "Only HTTP and HTTPS URLs are accepted."
            }

        if not parsed.hostname:
            return {
                "valid": False,
                "message": "A valid hostname is required."
            }

        hostname = parsed.hostname.lower()

        score = 0
        indicators = []

        # Check HTTPS
        if parsed.scheme != "https":
            score += 15
            indicators.append(
                "The URL does not use HTTPS."
            )

        # Check URL length
        if len(raw_url) > 100:
            score += 10
            indicators.append(
                "The URL is unusually long."
            )

        # Check suspicious keywords
        keywords = [
            "verify", "account", "secure",
            "update", "login", "password"
        ]

        found = [
            word for word in keywords
            if word in raw_url.lower()
        ]

        if found:
            score += 10
            indicators.append(
                "Contains potentially suspicious keywords: "
                + ", ".join(found)
            )

        # Check IP address hostname
        try:
            ipaddress.ip_address(hostname)
            score += 20
            indicators.append(
                "The hostname is an IP address."
            )
        except ValueError:
            pass

        # Check subdomains
        if hostname.count(".") >= 4:
            score += 15
            indicators.append(
                "The hostname has many subdomain levels."
            )

        # Check punycode
        if "xn--" in hostname:
            score += 15
            indicators.append(
                "The hostname contains a punycode label."
            )

        score = min(score, 100)

        if score >= 40:
            risk = "High"
        elif score >= 20:
            risk = "Medium"
        else:
            risk = "Low"

        if not indicators:
            indicators.append(
                "No configured warning indicators were found."
            )

        return {
            "valid": True,
            "url": raw_url,
            "hostname": hostname,
            "risk_score": score,
            "risk_level": risk,
            "indicators": indicators,
            "disclaimer": (
                "Heuristic result only. This is not proof "
                "that a URL is safe or malicious."
            )
        }

    except ValueError:
        return {
            "valid": False,
            "message": "Unable to parse the submitted URL."
        }
