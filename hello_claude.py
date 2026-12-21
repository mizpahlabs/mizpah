"""Mizpah Step 5: first call to the Claude API."""
from dotenv import load_dotenv
import anthropic
 
load_dotenv()                     # reads ANTHROPIC_API_KEY from .env
client = anthropic.Anthropic()    # picks up the key automatically
 
response = client.messages.create(
    model="claude-haiku-4-5-20251001",   # small, fast, inexpensive model
    max_tokens=200,
    messages=[{
        "role": "user",
        "content": "In two sentences, explain what a SOC analyst does "
                   "when a security alert fires.",
    }],
)
 
print(response.content[0].text)
print("--- tokens used:", response.usage.input_tokens, "in /",
      response.usage.output_tokens, "out")