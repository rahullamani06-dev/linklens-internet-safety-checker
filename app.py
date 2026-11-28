
import os
import gradio as gr
from groq import Groq
from urllib.parse import urlparse
import ipaddress
import re

client = Groq(api_key=os.environ["GROQ_API_KEY"])

def check_message(message):
    suspicious_patterns = {
        "Urgent action": [
            "act now", "immediately", "urgent", "limited time"
        ],
        "Prize or lottery scam": [
            "you won", "winner", "claim your prize",
            "lottery", "free gift"
        ],
        "Financial information request": [
            "bank details", "credit card", "account number",
            "share your otp", "enter your password"
        ],
        "Suspicious payment request": [
            "pay processing fee", "send money",
            "transfer money", "pay registration fee"
        ]
    }

    message = message.lower()
    warnings = []

    for category, keywords in suspicious_patterns.items():
        for keyword in keywords:
            if keyword in message:
                warnings.append(category)
                break

    if warnings:
        result = "Potentially suspicious message"
        advice = "Do not share passwords, OTPs or banking details. Verify the sender independently."
    else:
        result = "No common scam patterns detected"
        advice = "This does not guarantee the message is safe. Stay cautious."

    return {
        "result": result,
        "warnings": warnings,
        "advice": advice
    }


def check_url(url):
    warnings = []
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        domain = parsed.hostname

        if not domain:
            return {
                "result": "Invalid URL",
                "warnings": ["Could not identify a valid domain"],
                "advice": "Check the URL before opening it."
            }

        if parsed.scheme == "http":
            warnings.append("Website does not use HTTPS")

        try:
            ip_address = ipaddress.ip_address(domain)

            if ip_address.is_global:
                warnings.append(
                    "URL uses a public IP address instead of a domain name"
                )
            elif ip_address.is_private:
                warnings.append(
                    "URL uses a private IP address commonly found in local networks"
                )
            else:
                warnings.append("URL uses a special-purpose IP address")

        except ValueError:
            pass

        if "xn--" in domain:
            warnings.append("Domain uses internationalized encoding")

        if len(domain) > 50:
            warnings.append("Unusually long domain name")

        if parsed.username or parsed.password:
            warnings.append("URL contains embedded login information")

        suspicious_words = [
            "login", "verify", "free", "prize",
            "account", "secure", "update", "bank"
        ]

        if any(word in url.lower() for word in suspicious_words):
            warnings.append(
                "Contains keywords commonly used in phishing links"
            )

        if warnings:
            result = "Potentially suspicious URL"
            advice = (
                "Review the warning signs carefully. "
                "Verify the website before entering personal information."
            )
        else:
            result = "No common URL warning signs detected"
            advice = (
                "This does not guarantee that the website is safe."
            )

        return {
            "result": result,
            "warnings": warnings,
            "advice": advice
        }

    except Exception:
        return {
            "result": "Invalid URL",
            "warnings": ["Unable to analyze this URL"],
            "advice": "Check the URL carefully."
        }


def validate_url(url):
    url = url.strip()

    if not url:
        return False, "Please enter a URL."

    if len(url) > 2048:
        return False, "URL is too long."

    if any(char.isspace() for char in url):
        return False, "URL must not contain spaces."

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if parsed.scheme not in ("http", "https"):
            return False, "Unsupported URL protocol."

        if not hostname or "." not in hostname:
            return False, "Invalid website address."

        if parsed.username or parsed.password:
            return False, "URLs containing embedded login credentials are not accepted."

        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            if not re.fullmatch(
                r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}",
                hostname
            ):
                return False, "Invalid domain format."

        return True, "URL format is valid."

    except Exception:
        return False, "Unable to validate this URL."


def get_ai_explanation(content, analysis_type, detection_result):

    prompt = f"""
    Analyze this {analysis_type} for internet safety.

    USER INPUT:
    {content}

    AUTOMATED DETECTION RESULTS:
    {detection_result}

    Explain using these sections:

    1. SUMMARY
    2. DETECTED WARNING SIGNS
    3. SAFETY RECOMMENDATIONS
    4. LIMITATIONS

    STRICT RULES:
    - Report only warning categories in automated detection results.
    - Never invent evidence or detection categories.
    - Never claim a URL was scanned for malware.
    - Never claim a website was checked against phishing databases.
    - Never claim a website is verified or trustworthy.
    - HTTPS only indicates an encrypted connection, not website legitimacy.
    - Do not claim a website is definitely safe or fraudulent.
    - Do not invent reporting contacts or external verification results.
    - Explain that this tool uses basic URL indicators, not a full security scan.
    - Use simple English.
    - Give practical safety recommendations.
    """

    response = client.chat.completions.create(
        model="openai/gpt-oss-20b",
        messages=[
            {
                "role": "system",
                "content": """
                You are LinkLens, a careful cybersecurity awareness assistant.
                Accuracy and transparency are your highest priorities.
                Never exaggerate the capabilities of LinkLens.
                """
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        temperature=0.1,
        max_completion_tokens=700
    )

    return response.choices[0].message.content


def analyze_message(message):
    if not message or not message.strip():
        return "Please enter a message to analyze."

    if len(message) > MAX_MESSAGE_LENGTH:
        return "Message is too long. Maximum length is 5,000 characters."

    try:
        result = check_message(message)

        ai_result = get_ai_explanation(
            content=message,
            analysis_type="message",
            detection_result=str(result)
        )

        return f"""
### Automated Detection
**Result:** {result['result']}

**Warning signs:** {', '.join(result['warnings']) if result['warnings'] else 'None'}

**Advice:** {result['advice']}

---

### AI Analysis
{ai_result}
"""

    except Exception:
        return "AI analysis is temporarily unavailable. Please try again later."


def analyze_url(url):
    if not url or not url.strip():
        return "Please enter a URL to analyze."

    if len(url) > MAX_URL_LENGTH:
        return "URL is too long. Please enter a shorter URL."

    is_valid, validation_message = validate_url(url)

    if not is_valid:
        return f"⚠️ URL validation failed: {validation_message}"

    try:
        result = check_url(url)

        ai_result = get_ai_explanation(
            content=url,
            analysis_type="URL",
            detection_result=str(result)
        )

        return f"""
### Automated Detection
**Result:** {result['result']}

**Warning signs:** {', '.join(result['warnings']) if result['warnings'] else 'None'}

**Advice:** {result['advice']}

---

### AI Analysis
{ai_result}
"""

    except Exception:
        return "AI analysis is temporarily unavailable. Please try again later."




with gr.Blocks(title="LinkLens - Internet Safety Checker") as demo:

    gr.Markdown("""
    # 🛡️ LinkLens
    ### Your AI-powered Internet Safety Assistant

    Check suspicious messages and website links before interacting with them.
    """)

    with gr.Tab("📩 Message Checker"):
        message_input = gr.Textbox(
            label="Paste a suspicious message",
            placeholder="Paste an SMS, email or social media message...",
            lines=5
        )

        message_button = gr.Button("Analyze Message", variant="primary")
        message_output = gr.Markdown()

        message_button.click(
            fn=analyze_message,
            inputs=message_input,
            outputs=message_output
        )

    with gr.Tab("🔗 Link Checker"):
        url_input = gr.Textbox(
            label="Enter a website URL",
            placeholder="https://example.com"
        )

        url_button = gr.Button("Analyze Link", variant="primary")
        url_output = gr.Markdown()

        url_button.click(
            fn=analyze_url,
            inputs=url_input,
            outputs=url_output
        )

    gr.Markdown("""
    ---
    **Privacy notice:** Submitted content is sent to Groq for AI analysis.

    **Disclaimer:** LinkLens identifies potential warning signs.
    It cannot guarantee that a website or message is safe.
    """)

if __name__ == "__main__":
    demo.launch()
