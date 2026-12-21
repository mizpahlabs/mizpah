"""Mizpah Step 7: Claude decides when to check an IP on AbuseIPDB (tool use)."""
import ipaddress
import json
import os
 
import anthropic
import requests
from dotenv import load_dotenv
 
from load_alerts import REQUIRED, load_alerts
 
load_dotenv()
client = anthropic.Anthropic()
MODEL = "claude-haiku-4-5-20251001"
 
# 1. Describe the tool to Claude: name, what it does, what input it needs.
TOOLS = [{
    "name": "check_ip_reputation",
    "description": (
        "Look up an IP address on AbuseIPDB, a crowd-sourced database of IPs "
        "reported for attacks. Returns an abuse confidence score from 0 (no "
        "reports) to 100 (almost certainly malicious), the number of reports, "
        "country and network owner. Use it for public IP addresses. "
        "Private or internal addresses are not in the database."
    ),
    "input_schema": {
        "type": "object",
        "properties": {"ip": {"type": "string", "description": "An IPv4 or IPv6 address"}},
        "required": ["ip"],
    },
}]
 
 
# 2. The real function that runs when Claude asks for the tool.
def check_ip_reputation(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "error": "not a valid IP address"}
    if not addr.is_global:
        return {"ip": ip, "note": "private or reserved address (internal network "
                                  "or documentation range); AbuseIPDB has no data for it"}
    r = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": os.environ["ABUSEIPDB_API_KEY"], "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=15,
    )
    if r.status_code != 200:
        return {"ip": ip, "error": f"AbuseIPDB returned HTTP {r.status_code}"}
    data = r.json()["data"]
    keep = ["ipAddress", "abuseConfidenceScore", "totalReports", "lastReportedAt",
            "countryCode", "isp", "usageType", "isWhitelisted"]
    return {k: data.get(k) for k in keep}
 
 
# 3. The agent loop: Claude may ask for the tool; we run it and send back the result.
def triage(alert):
    alert_text = "\n".join(f"{col}: {alert[col]}" for col in REQUIRED)
    messages = [{
"role": "user",
        "content": (
            "You are helping a security analyst. Review this alert. If it has a "
            "public IP address, check its reputation first. Then give: a one-line "
            "verdict (likely real / likely false alarm / needs more info), two "
            "plain-English sentences explaining why, and one recommended next step "
            "for a human to approve. Do not take any action yourself.\n\n" + alert_text
        ),
    }]
    tools_used = []
    for _ in range(5):  # safety limit on tool calls
        response = client.messages.create(
            model=MODEL, max_tokens=500, tools=TOOLS, messages=messages)
        if response.stop_reason != "tool_use":
            text = "".join(b.text for b in response.content if b.type == "text")
            return text, tools_used
        messages.append({"role": "assistant", "content": response.content})
        results = []
        for block in response.content:
            if block.type == "tool_use":
                result = check_ip_reputation(block.input["ip"])
                tools_used.append(result)
                results.append({"type": "tool_result", "tool_use_id": block.id,
                                "content": json.dumps(result)})
        messages.append({"role": "user", "content": results})
    return "Stopped: too many tool calls.", tools_used
 
 
def describe(result):
    if "abuseConfidenceScore" in result:
        return (f"score {result['abuseConfidenceScore']}/100, "
                f"{result['totalReports']} reports, {result['countryCode']}, {result['isp']}")
    return result.get("note") or result.get("error")
 
 
if __name__ == "__main__":
    alerts = load_alerts()
    for alert_id in ["A-009", "A-010", "A-002"]:
        alert = alerts[alerts["alert_id"] == alert_id].iloc[0]
        print("=" * 70)
        print(f"{alert_id} | {alert['alert_name']} | IP {alert['src_ip']}")
        text, tools_used = triage(alert)
        if tools_used:
            for r in tools_used:
                print(f"  [Claude chose to check {r.get('ipAddress') or r.get('ip')}: {describe(r)}]")
        else:
            print("  [Claude decided no IP lookup was needed]")
        print(text)
