"""Block direct file-tool access to scanner artifacts and credentials."""
import json
from pathlib import Path
import sys

args = json.load(sys.stdin).get("tool_input", {})
for key in ("file_path", "path", "pattern"):
    p = Path(str(args.get(key, ""))).expanduser().resolve()
    if (p.suffix.lower() in {".apk", ".ipa", ".jsonl", ".pem", ".key"}
            or p.name.startswith(".env") or p.name in {"scope.json", "runtime_log.txt"}
            or "output" in p.parts and any(x in p.parts for x in
                ("apps", "flutter-security", "dynamic", "summary", "findings"))):
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
              "permissionDecision": "deny", "permissionDecisionReason": "Gunakan adapter laporan lokal."}}))
        break
