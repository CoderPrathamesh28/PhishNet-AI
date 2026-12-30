
from fastapi import FastAPI
from pydantic import BaseModel, Field
from urllib.parse import urlsplit
import ipaddress
import joblib
from pathlib import Path

app = FastAPI(
    title="PhishNet AI",
    description="AI-Powered Phishing Website Detection Platform",
    version="2.0.0"
)

# Load trained Email ML Model
MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "ml"
    / "email_phishing_model.joblib"
)

email_model = joblib.load(MODEL_PATH)

# Load trained URL ML Model
URL_MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "ml"
    / "url_phishing_model.joblib"
)

url_model = joblib.load(URL_MODEL_PATH)


# Request validation
class URLRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)


# URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at"
}

# Suspicious keywords
SUSPICIOUS_KEYWORDS = [
    "verify",
    "account",
    "secure",
    "update",
    "login",
    "password",
    "banking",
    "signin"
]


# Home API
@app.get("/")
def home():
    return {
        "message": "Welcome to PhishNet AI API",
        "status": "running",
        "version": "2.0.0"
    }



# URL Security Scanner API
@app.post("/api/scan/url")
def scan_url(data: URLRequest):

    raw_url = data.url.strip()

    try:
        # Basic URL validation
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

        # Validate port syntax
        _ = parsed.port

        score = 0
        indicators = []

        # 1. HTTPS check
        if parsed.scheme != "https":
            score += 15
            indicators.append(
                "The URL does not use HTTPS."
            )

        # 2. URL length check
        if len(raw_url) > 100:
            score += 10
            indicators.append(
                "The URL is unusually long."
            )

        # 3. Suspicious keyword check
        found_keywords = [
            word for word in SUSPICIOUS_KEYWORDS
            if word in raw_url.lower()
        ]

        if found_keywords:
            score += 10
            indicators.append(
                "Potentially suspicious keywords found: "
                + ", ".join(found_keywords)
            )

        # 4. IP address hostname check
        try:
            ipaddress.ip_address(hostname)
            score += 20
            indicators.append(
                "The hostname is an IP address instead of a domain name."
            )
        except ValueError:
            pass

        # 5. Multiple subdomain check
        if hostname.count(".") >= 4:
            score += 15
            indicators.append(
                "The hostname contains many subdomain levels."
            )

        # 6. Punycode check
        if "xn--" in hostname:
            score += 15
            indicators.append(
                "The hostname contains a punycode label."
            )

        # 7. @ symbol check
        if "@" in parsed.netloc:
            score += 15
            indicators.append(
                "The URL contains an @ symbol in its authority section."
            )

        # 8. URL shortener check
        if hostname in SHORTENER_DOMAINS:
            score += 15
            indicators.append(
                "The URL uses a known URL shortening service."
            )

        # 9. Unusual hostname length
        if len(hostname) > 50:
            score += 10
            indicators.append(
                "The hostname is unusually long."
            )

        # 10. ML Model Prediction
        ml_prediction = int(url_model.predict([raw_url])[0])

        if ml_prediction == 1:
            ml_result = "Potential Phishing URL"
            indicators.append(
                "Machine Learning model detected potential phishing patterns."
            )
        else:
            ml_result = "Likely Legitimate URL"
            indicators.append(
                "Machine Learning model classified the URL as likely legitimate."
            )

        # 11. Rule-Based Risk Classification
        score = min(score, 100)

        if score >= 40:
            risk = "High"
        elif score >= 20:
            risk = "Medium"
        else:
            risk = "Low"

        return {
            "valid": True,
            "project": "PhishNet AI",
            "url": raw_url,
            "hostname": hostname,
            "risk_score": score,
            "risk_level": risk,
            "ml_prediction": ml_prediction,
            "ml_result": ml_result,
            "indicators_count": len(indicators),
            "indicators": indicators,
            "analysis_type": "Hybrid Rule-Based + ML URL Analysis",
            "disclaimer": (
                "This system combines heuristic rules and a basic ML model. "
                "The ML model was trained on a very small synthetic dataset "
                "and is not validated for real-world URL detection. "
                "A low risk score does not guarantee that a URL is safe."
            )
        }

    except ValueError:
        return {
            "valid": False,
            "message": "Unable to parse the submitted URL."
        }




# Email Scanner Request Validation
class EmailRequest(BaseModel):
    email_text: str = Field(min_length=10, max_length=10000)


# Suspicious email phrases
EMAIL_WARNING_PHRASES = [
    "verify your account",
    "account suspended",
    "account blocked",
    "urgent action required",
    "click here immediately",
    "confirm your password",
    "update your payment",
    "claim your reward",
    "you have won",
    "limited time offer",
    "share your otp",
    "send your password"
]

# Urgency-related phrases
URGENCY_PHRASES = [
    "immediately",
    "urgent",
    "act now",
    "within 24 hours",
    "final warning",
    "last chance",
    "account will be closed"
]



# Email Phishing Detection API
@app.post("/api/scan/email")
def scan_email(data: EmailRequest):

    email_text = data.email_text.strip()
    email_lower = email_text.lower()

    score = 0
    indicators = []

    # 1. Suspicious phrase detection
    found_phrases = [
        phrase for phrase in EMAIL_WARNING_PHRASES
        if phrase in email_lower
    ]

    if found_phrases:
        score += min(len(found_phrases) * 10, 30)

        indicators.append(
            "Potentially suspicious phrases detected: "
            + ", ".join(found_phrases)
        )

    # 2. Urgency detection
    found_urgency = [
        phrase for phrase in URGENCY_PHRASES
        if phrase in email_lower
    ]

    if found_urgency:
        score += min(len(found_urgency) * 5, 20)

        indicators.append(
            "Urgency-related language detected: "
            + ", ".join(found_urgency)
        )

    # 3. Sensitive information request
    sensitive_requests = [
        "password",
        "one time password",
        "otp",
        "credit card number",
        "bank details"
    ]

    found_sensitive = [
        phrase for phrase in sensitive_requests
        if phrase in email_lower
    ]

    if found_sensitive:
        score += 15

        indicators.append(
            "The email mentions sensitive information "
            + "such as: " + ", ".join(found_sensitive)
        )

    # 4. Excessive exclamation marks
    if email_text.count("!") >= 5:
        score += 5

        indicators.append(
            "The email contains excessive exclamation marks."
        )

    # 5. ML Model Prediction
    ml_prediction = int(email_model.predict([email_text])[0])

    if ml_prediction == 1:
        ml_result = "Potential Phishing Email"
        indicators.append(
            "Machine Learning model detected potential phishing patterns."
        )
    else:
        ml_result = "Likely Legitimate Email"
        indicators.append(
            "Machine Learning model classified the email as likely legitimate."
        )

    # 6. Rule-Based Risk Classification
    score = min(score, 100)

    if score >= 40:
        risk = "High"
    elif score >= 20:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "valid": True,
        "project": "PhishNet AI",
        "risk_score": score,
        "risk_level": risk,
        "ml_prediction": ml_prediction,
        "ml_result": ml_result,
        "indicators_count": len(indicators),
        "indicators": indicators,
        "analysis_type": "Hybrid Rule-Based + ML Email Analysis",
        "disclaimer": (
            "This system combines heuristic rules and a basic ML model. "
            "The ML model was trained on a very small synthetic dataset "
            "and is not validated for real-world email detection. "
            "A low risk score does not guarantee that an email is safe."
        )
    }
