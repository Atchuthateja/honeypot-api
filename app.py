from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
import re

app = FastAPI()

class ScamRequest(BaseModel):
    message_id: str
    message_text: str

@app.post("/api/v1/agentic/honeypot")
def agentic_honeypot(
    data: ScamRequest,
    x_api_key: str = Header(None)
):
    # Validate API Key
    if x_api_key != "guvi-test-key":
        raise HTTPException(status_code=401, detail="Invalid API key")

    text = data.message_text.lower()

    scam_keywords = [
        "bank", "otp", "urgent", "verify", "blocked",
        "click", "account", "payment", "refund"
    ]

    is_scam = any(word in text for word in scam_keywords)

    urls = re.findall(r'https?://\S+', data.message_text)
    emails = re.findall(r'\S+@\S+', data.message_text)
    phones = re.findall(r'\b\d{10}\b', data.message_text)

    return {
        "message_id": data.message_id,
        "is_scam": is_scam,
        "scam_type": "Phishing" if is_scam else "None",
        "threat_level": "High" if is_scam else "Low",
        "entities_extracted": {
            "urls": urls,
            "emails": emails,
            "phone_numbers": phones
        },
        "recommended_action": (
            "Block sender and alert user"
            if is_scam else "No action required"
        ),
        "status": "success"
    }
