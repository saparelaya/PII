import re
import csv
import json
import sys

def mask_phone(phone):
    return re.sub(r'(\d{2})\d{6}(\d{2})', r'\1XXXXXX\2', phone)

def mask_aadhar(aadhar):
    return re.sub(r'(\d{2})\d{8}(\d{2})', r'\1XXXXXXXX\2', aadhar)

def mask_passport(passport):
    return passport[0] + "XXXXXXX" if passport else passport

def mask_upi(upi):
    return re.sub(r'^[^@]+', 'XXXX', upi)

def mask_name(fullname):
    parts = fullname.split()
    masked = []
    for p in parts:
        if len(p) > 2:
            masked.append(p[0] + "XXX")
        else:
            masked.append("X" * len(p))
    return " ".join(masked)

def mask_email(email):
    return re.sub(r'([^@]{2})([^@]*)@', r'\1XXX@', email)

def detect_pii(record):
    is_pii = False
    redacted = {}

    # Convert JSON string to dict
    try:
        data = json.loads(record)
    except:
        return record, False

    # Standalone PII
    if "phone" in data and re.fullmatch(r'\d{10}', str(data["phone"])):
        is_pii = True
        data["phone"] = mask_phone(data["phone"])

    if "aadhar" in data and re.fullmatch(r'\d{12}', str(data["aadhar"])):
        is_pii = True
        data["aadhar"] = mask_aadhar(data["aadhar"])

    if "passport" in data and re.fullmatch(r'[A-PR-WYa-pr-wy][0-9]{7}', str(data["passport"])):
        is_pii = True
        data["passport"] = mask_passport(data["passport"])

    if "upi_id" in data and "@" in str(data["upi_id"]):
        is_pii = True
        data["upi_id"] = mask_upi(data["upi_id"])

    # Combinatorial PII
    has_name = "name" in data and len(str(data["name"]).split()) >= 2
    has_email = "email" in data and re.fullmatch(r"[^@]+@[^@]+\.[^@]+", str(data["email"]))
    has_address = "address" in data and len(str(data["address"])) > 5
    has_ip = "ip_address" in data
    has_device = "device_id" in data

    if sum([bool(has_name), bool(has_email), bool(has_address), bool(has_ip or has_device)]) >= 2:
        is_pii = True
        if has_name:
            data["name"] = mask_name(data["name"])
        if has_email:
            data["email"] = mask_email(data["email"])
        if has_address:
            data["address"] = "[REDACTED_PII]"
        if has_ip:
            data["ip_address"] = "[REDACTED_PII]"
        if has_device:
            data["device_id"] = "[REDACTED_PII]"

    return json.dumps(data), is_pii

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py input.csv")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = "redacted_output_candidate_full_name.csv"

    with open(input_file, "r", encoding="utf-8") as infile, open(output_file, "w", newline='', encoding="utf-8") as outfile:
        reader = csv.DictReader(infile)
        fieldnames = ["record_id", "redacted_data_json", "is_pii"]
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            redacted_json, is_pii = detect_pii(row["Data_json"])
            writer.writerow({
                "record_id": row["record_id"],
                "redacted_data_json": redacted_json,
                "is_pii": str(is_pii)
            })

if __name__ == "__main__":
    main()
