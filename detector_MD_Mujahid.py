import csv
import json
import re

# ---------------------------
# Utility: safe JSON loading
# ---------------------------
def safe_json_loads(data_json: str, record_id: str):
    try:
        if data_json.startswith('"') and data_json.endswith('"'):
            data_json = data_json[1:-1]
        data_json = data_json.replace('""', '"')
        return json.loads(data_json)
    except Exception as e:
        print(f"[ERROR] record_id={record_id}, parse_failed: {e}, raw={data_json[:200]}")
        return {}

# ---------------------------
# Redaction functions
# ---------------------------
def mask_phone(val: str) -> str:
    return val[:2] + "XXXXXX" + val[-2:]

def mask_aadhar(val: str) -> str:
    return "XXXX XXXX " + val[-4:]

def mask_passport(val: str) -> str:
    return val[0] + "XXXXXXX"

def mask_upi(val: str) -> str:
    if "@" in val:
        user, domain = val.split("@", 1)
        return user[:2] + "XXXXX@" + domain
    return "[REDACTED_PII]"

def mask_name(val: str) -> str:
    parts = val.split()
    return " ".join([p[0] + "XXX" for p in parts])

def mask_email(val: str) -> str:
    if "@" in val:
        user, domain = val.split("@", 1)
        return user[:2] + "XXX@" + domain
    return "[REDACTED_PII]"

# ---------------------------
# PII detection and redaction
# ---------------------------
def detect_and_redact(record: dict) -> (dict, bool):
    is_pii = False
    redacted = {}

    has_name = False
    has_email = False
    has_address = False
    has_ip = False

    for k, v in record.items():
        if not isinstance(v, str):
            redacted[k] = v
            continue

        if k == "phone" and re.fullmatch(r"\d{10}", v):
            redacted[k] = mask_phone(v)
            is_pii = True
        elif k == "aadhar" and re.fullmatch(r"\d{12}", v):
            redacted[k] = mask_aadhar(v)
            is_pii = True
        elif k == "passport" and re.fullmatch(r"[A-Z][0-9]{7}", v):
            redacted[k] = mask_passport(v)
            is_pii = True
        elif k == "upi_id" and "@" in v:
            redacted[k] = mask_upi(v)
            is_pii = True
        elif k == "name" and " " in v.strip():
            has_name = True
            redacted[k] = mask_name(v)
        elif k == "email" and re.fullmatch(r"[^@]+@[^@]+\.[^@]+", v):
            has_email = True
            redacted[k] = mask_email(v)
        elif k in ("address", "ip_address", "device_id") and v.strip():
            if k == "address":
                has_address = True
            if k in ("ip_address", "device_id"):
                has_ip = True
            redacted[k] = "[REDACTED_PII]"
        else:
            redacted[k] = v

    if (has_name and has_email) or (has_name and has_address) or (has_email and has_ip):
        is_pii = True

    return redacted, is_pii

# ---------------------------
# Main
# ---------------------------
input_file = "iscp_pii_dataset_-_Sheet1.csv"
output_file = "redacted_output_candidate_full_name.csv"

with open(input_file, "r", encoding="utf-8") as infile, \
     open(output_file, "w", encoding="utf-8", newline="") as outfile:

    reader = csv.DictReader(infile)
    fieldnames = ["record_id", "redacted_data_json", "is_pii"]
    writer = csv.DictWriter(outfile, fieldnames=fieldnames)
    writer.writeheader()

    for row in reader:
        record_id = row["record_id"]
        data_json = row["data_json"]
        record = safe_json_loads(data_json, record_id)

        redacted, is_pii = detect_and_redact(record)

        writer.writerow({
            "record_id": record_id,
            "redacted_data_json": json.dumps(redacted, ensure_ascii=False),
            "is_pii": str(is_pii)
        })

print(f" Done! Redacted file written to {output_file}")