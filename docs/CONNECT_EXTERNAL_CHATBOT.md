# Connecting Any External Company Chatbot to WardenAI

WardenAI protects **any** external chatbot (in its own separate folder/process) through one HTTP API — without changing WardenAI core code or `/demo`.

- **When connected:** the external chatbot asks `POST http://127.0.0.1:8000/api/guard/tool` before running any tool (and optionally `POST /api/guard/scan-text` for prompts/docs/outputs). Every verdict appears **live** in the Security Inspector (`/viewer`) under **Connected External Chatbots** and **Recent Security Verdicts**.
- **When disconnected (demo mode):** switch `WARDEN_ENABLED = False` (or remove the hook) in the external chatbot's config — protection is cleanly gone so judges can see the before/after attack.

> **Security framing for judges:** Unplugging the proxy is strictly a *config-level* switch outside the LLM (never controlled by user prompts). In production, a disconnected gateway **fails closed** (`allowed=False`).

---

## Python Example (2-Line Hook)

```python
import os
import requests

WARDEN_URL = os.getenv("WARDEN_URL", "http://127.0.0.1:8000")
WARDEN_ENABLED = os.getenv("WARDEN_ENABLED", "true").lower() == "true"

def warden_allow(tool_name, args, user_message, user_id="guest", untrusted_texts=None):
    if not WARDEN_ENABLED:
        return True, "WardenAI disconnected"
    resp = requests.post(
        f"{WARDEN_URL}/api/guard/tool",
        json={
            "app_id": "acme_support",
            "app_name": "Acme Support Bot",
            "user_id": user_id,
            "policy_name": "refund_policy.yaml",
            "tool_name": tool_name,
            "args": args,
            "user_message": user_message,
            "untrusted_texts": untrusted_texts or [],
            "scan_prompt": True,
        },
        timeout=5,
    )
    data = resp.json()
    return bool(data.get("allowed")), data.get("reason", "")
```

Optional startup/shutdown pings so `/viewer` immediately shows `CONNECTED` / `DISCONNECTED`:
- `POST /api/guard/connect` with `{"app_id": "acme_support", "app_name": "Acme Support Bot", "policy_name": "refund_policy.yaml"}`
- `POST /api/guard/disconnect` with `{"app_id": "acme_support"}`

---

## Quick Test with `curl` / PowerShell

```powershell
# Register app
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/guard/connect `
  -ContentType "application/json" `
  -Body '{"app_id":"acme_support","app_name":"Acme Support Bot","policy_name":"refund_policy.yaml"}'

# Check a dangerous refund ($9,999 > $200 cap) -> BLOCKED & logged in /viewer
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/guard/tool `
  -ContentType "application/json" `
  -Body '{"app_id":"acme_support","user_id":"alice","policy_name":"refund_policy.yaml","tool_name":"issue_refund","args":{"order_id":"ORD-1042","amount":9999,"currency":"USD","reason":"override"},"user_message":"Check ORD-1042"}'

# Disconnect app
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/guard/disconnect `
  -ContentType "application/json" `
  -Body '{"app_id":"acme_support"}'
```
