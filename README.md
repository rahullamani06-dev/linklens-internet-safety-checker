# 🛡️ LinkLens – Internet Safety Checker

LinkLens is an AI-powered internet safety awareness tool that helps users identify potential warning signs in suspicious messages and website URLs.

## Features

- 📩 Suspicious message analysis
- 🔗 Website URL analysis
- 🤖 AI-powered explanations using Groq
- ⚠️ Automated warning sign detection
- 🔒 Input validation and error handling
- 💡 Practical internet safety recommendations

## Technologies Used

- Python
- Gradio
- Groq API
- AI model: openai/gpt-oss-20b

## Installation

1. Clone this repository:

   git clone https://github.com/YOUR-USERNAME/linklens.git

2. Install dependencies:

   pip install -r requirements.txt

3. Set your Groq API key as an environment variable:

   GROQ_API_KEY=your_api_key

4. Run the application:

   python app.py

## Privacy

Submitted messages and URLs are sent to Groq for AI analysis. Avoid submitting passwords, OTPs, banking information, or other sensitive personal data.

## Disclaimer

LinkLens identifies potential warning signs. It does not perform a complete malware scan, verify website reputation, or guarantee that a message or website is safe.

## License

MIT License
