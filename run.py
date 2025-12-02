import csv
import json
import re
import sys
import os
from openai import OpenAI
from pathlib import Path
from typing import Dict, Any, List, Tuple

# Files
RAW_PATH = Path("inventory_raw.csv")
CLEAN_PATH = Path("inventory_clean.csv")
ANOMALIES_PATH = Path("anomalies.json")


def call_llm(system_prompt: str, user_prompt: str) -> str:
    """
    TODO: If you want to use an LLM to classify device types or owners,
          write the code here to send a prompt to OpenAI (or any model).
          If you don't want to call an LLM from Python, leave this as-is.
    """
    raise NotImplementedError("Fill in only if using an LLM in code.")


# Validate/clean IP
def ipv4_validate_and_normalize(ip_str):
    if ip_str is None:
        return (False, None, "missing")
    s = str(ip_str).strip()
    # quick reject obvious IPv6 / non-dot forms
    if ":" in s:
        return (False, None, "ipv6_or_non_ipv4")
    parts = s.split(".")
    if len(parts) != 4:
        return (False, None, "wrong_part_count")
    canonical_parts = []
    for p in parts:
        if p == "":
            return (False, None, "empty_octet")
        # negative or non-digit
        if not (p.lstrip("+").isdigit() and not p.startswith("-")):
            return (False, None, "non_numeric_or_negative")
        try:
            v = int(p, 10)
        except ValueError:
            return (False, None, "non_decimal_format")
        if v < 0 or v > 255:
            return (False, None, "octet_out_of_range")
        canonical_parts.append(str(v))
    canonical = ".".join(canonical_parts)
    return (True, canonical, "ok")

def classify_ipv4_type(ip):
    # Simple classification for context; not required for validity
    o = list(map(int, ip.split(".")))
    if o[0] == 10:
        return "private_rfc1918"
    if o[0] == 172 and 16 <= o[1] <= 31:
        return "private_rfc1918"
    if o[0] == 192 and o[1] == 168:
        return "private_rfc1918"
    if o[0] == 169 and o[1] == 254:
        return "link_local_apipa"
    if o[0] == 127:
        return "loopback"
    return "public_or_other"
    
def default_subnet(ip):
    # Heuristic: /24 for RFC1918, else None (you can adapt this)
    iptype = classify_ipv4_type(ip)
    if iptype == "private_rfc1918":
        parts = list(map(int, ip.split(".")))
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return ""

def validate_and_normalize_ip(ip_raw: str) -> Dict[str, Any]:
    """
    TODO: Clean the IP.
        - Remove spaces
        - Check if it's valid IPv4
        - If valid: fix formatting (like 192.168.010.005 → 192.168.10.5)
        - If invalid: mark ip_valid = False
        - Optionally handle IPv6
        - Create a reverse PTR string for valid IPv4 (optional)
        - Add any problems to anomalies list

    Return a dictionary with:
        {
            "ip": cleaned_ip_string,
            "ip_valid": True/False,
            "ip_version": "ipv4" or "ipv6" or None,
            "subnet_cidr": something like "192.168.1.0/24" or None,
            "reverse_ptr": something like "5.1.168.192.in-addr.arpa" or None,
            "anomalies": [list of problems found]
        }
    """

    anomalies = []

    cleaned_ip = (ip_raw or "").strip()

    valid, canonical, reason = ipv4_validate_and_normalize(ip_raw)

    # fill this in


    # TODO: Replace this dummy logic with real validation later.
    is_valid = False
    version = None
    subnet = None
    reverse_ptr = None

    if cleaned_ip == "":
        anomalies.append({
            "field": "ip",
            "issue_type": "missing",
            "details": "IP address is empty"
        })

    return {
        "ip": cleaned_ip,
        "ip_valid": is_valid,
        "ip_version": version,
        "subnet_cidr": subnet,
        "reverse_ptr": reverse_ptr,
        "anomalies": anomalies,
    }

# Validate/clean hostname and fqdn
def validate_hostname_and_fqdn(hostname_raw: str, fqdn_raw: str) -> Dict[str, Any]:

    anomalies = []

    hostname = (hostname_raw or "").strip().lower()
    fqdn = (fqdn_raw or "").strip().lower()

    hostname_valid = True
    fqdn_consistent = False

    # missing hostname
    if not hostname:
        hostname_valid = False
        anomalies.append({
            "field": "hostname",
            "issue_type": "missing",
            "details": "Hostname is empty or only whitespace"
        })

    # valid characters in hostname using regex (letters, numbers, dashes)
    if hostname and not re.fullmatch(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", hostname):
        hostname_valid = False
        anomalies.append({
            "field": "hostname",
            "issue_type": "invalid_chars",
            "details": f"Hostname '{hostname}' contains invalid characters or starts/ends with a dash."
        })

    # missing FQDN
    if not fqdn:
        anomalies.append({
            "field": "fqdn",
            "issue_type": "missing",
            "details": "FQDN is empty or only whitespace"
        })

    # FQDN should have at least one dot (e.g., host.example.com)
    elif "." not in fqdn:
        anomalies.append({
            "field": "fqdn",
            "issue_type": "invalid_format",
            "details": f"FQDN '{fqdn}' does not contain at least one dot."
        })

    # Check if fqdn starts with hostname + "."
    elif hostname:
        prefix = hostname + "."
        if fqdn.startswith(prefix):
            fqdn_consistent = True
        else:
            anomalies.append({
                "field": "fqdn_consistency",
                "issue_type": "inconsistent",
                "details": f"FQDN '{fqdn}' does not start with expected prefix '{prefix}'."
            })

    return {
        "hostname": hostname,
        "hostname_valid": hostname_valid,
        "fqdn": fqdn,
        "fqdn_consistent": fqdn_consistent,
        "anomalies": anomalies,
    }

# Validate/clean MAC
def validate_and_normalize_mac(mac_raw: str) -> Dict[str, Any]:

    anomalies = []
    
    cleaned_mac = (mac_raw or "").strip()
    mac_upper = cleaned_mac.upper()

    normalized_mac = ""
    mac_valid = False

    if not mac_upper:
        anomalies.append({
            "field": "mac",
            "issue_type": "missing",
            "details": "MAC address is empty"
        })
        normalized_mac = cleaned_mac
    else:
        # Regex to match MAC in 6 groups of 2 hex digits separated by : or -)
        pattern_hex_separated = re.compile(r"^([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})$")
        
        # MAC in 3 groups of 4 hex digits separated by .)
        pattern_hex_dotted = re.compile(r"^([0-9A-F]{4})\.([0-9A-F]{4})\.([0-9A-F]{4})$")
        
        # 1 group of 12 hex digits
        pattern_hex_none = re.compile(r"^([0-9A-F]{12})$")


        # test the patterns
        match_sep = pattern_hex_separated.match(mac_upper)
        if match_sep:
            groups = match_sep.groups()
            normalized_mac = ":".join(g.lower() for g in groups)
            mac_valid = True
        elif (match_dot := pattern_hex_dotted.match(mac_upper)):
            g1, g2, g3 = match_dot.groups()
            groups = (
                g1[0:2], g1[2:4], 
                g2[0:2], g2[2:4], 
                g3[0:2], g3[2:4]
            )
            normalized_mac = ":".join(g.lower() for g in groups)
            mac_valid = True
        elif (match_none := pattern_hex_none.match(mac_upper)):
            full_hex = match_none.group(1)
            groups = (
                full_hex[0:2], full_hex[2:4], full_hex[4:6],
                full_hex[6:8], full_hex[8:10], full_hex[10:12]
            )
            normalized_mac = ":".join(g.lower() for g in groups)
            mac_valid = True
        else:
             anomalies.append({
                "field": "mac",
                "issue_type": "invalid_format",
                "details": f"MAC address '{cleaned_mac}' does not match known valid formats."
            })
             normalized_mac = cleaned_mac


    return {
        "mac": normalized_mac,
        "mac_valid": mac_valid,
        "anomalies": anomalies,
    }

# Parse owner

# Deterministic team mapping
TEAM_MAPPINGS = {
    "network": "network",
    "netops": "network",
    "infra": "platform",
    "platform": "platform",
    "cloud": "platform",
    "sec": "security",
    "security": "security",
    "facilities": "facilities",
    "hr": "hr",
    "human resources": "hr",
    "finance": "finance",
    "acct": "finance",
    "accounting": "finance",
    "it": "it",
    "helpdesk": "it",
    "support": "it",
}

def guess_team_from_text(text: str) -> str:

    text_lower = text.lower()
    
    for keyword, team in TEAM_MAPPINGS.items():
        if re.search(r"\b" + re.escape(keyword) + r"\b", text_lower):
            return team
            
    return "unknown"


def normalize_owner(owner_raw: str) -> Dict[str, Any]:

    anomalies = []
    
    owner_clean = (owner_raw or "").strip()
    owner_lower = owner_clean.lower() # For pattern matching

    # Initialize results
    owner = owner_clean
    owner_email = ""
    owner_team = "unknown" #Default

    if not owner_clean:
        anomalies.append({
            "field": "owner",
            "issue_type": "missing",
            "details": "Owner is empty"
        })
        return {
            "owner": owner,
            "owner_email": owner_email,
            "owner_team": owner_team,
            "anomalies": anomalies,
        }

    # Extract email using regex: one or more characters, @,
    # one or more characters, dot, one or more characters
    email_match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', owner_lower)
    if email_match:
        owner_email = email_match.group(0)

        # Remove email from owner string to isolate name
        name_candidate = re.sub(re.escape(owner_email), '', owner_clean, flags=re.IGNORECASE).strip()
        
        # Remove any brackets or parentheses around the name
        name_candidate = re.sub(r'[\(\[\<][\)\>\]]', '', name_candidate).strip()
        
        # Clean up
        name_candidate = re.sub(r'[,\-]', '', name_candidate).strip()

        if name_candidate:
            # If a clean name remains, use it. Otherwise, keep the original raw text.
            owner = name_candidate
        
    # Deterministically guess a team from the text
    owner_team = guess_team_from_text(owner_clean)
    
    # Anomaly if no email was found
    if not owner_email:
        anomalies.append({
            "field": "owner_email",
            "issue_type": "missing",
            "details": f"Could not extract a valid email from owner string: '{owner_clean}'"
        })

    return {
        "owner": owner,
        "owner_email": owner_email,
        "owner_team": owner_team,
        "anomalies": anomalies,
    }

# Classify device_type
def classify_device_type(row: Dict[str, Any]) -> Dict[str, Any]: #change row to device_type: String
    """
    TODO:
        - First check the given device_type column (trust if present)
        - If empty:
            * Look at hostname for clues: "printer", "router", "cam", "srv", "dns"
            * Look at notes for clues
        - If still unsure, optionally call an LLM for help
        - Give a confidence score (1.0 if rule-based, lower if guessed)

    Return:
        {
            "device_type": something_like_"server"/"printer"/"iot"/"other",
            "device_type_confidence": 0.0_to_1.0,
            "anomalies": [...]
        }
    """

    anomalies = []
    original_type = (row.get("device_type") or "").strip().lower()
    hostname = (row.get("hostname") or "").strip().lower()
    notes = (row.get("notes") or "").strip().lower()

    # TODO: Replace with real rules later
    if original_type:
        return {
            "device_type": original_type,
            "device_type_confidence": 1.0,
            "anomalies": anomalies,
        }

    # fallback
    return {
        "device_type": "other",
        "device_type_confidence": 0.0,
        "anomalies": anomalies,
    }

# Normalize site
def normalize_site(site_raw: str) -> Dict[str, Any]:
    """
    TODO:
        - Clean up the site string
        - Map variations (like 'BLR Campus', 'blr campus') to one standard name
        - If you don't know what to map it to, leave the site as-is
        - Add anomalies for unknown sites if you want

    Return:
        {
            "site": cleaned_original_value,
            "site_normalized": standard_form_or_empty,
            "anomalies": [...]
        }
    """

    anomalies = []

    site_clean = (site_raw or "").strip()
    site_lower = site_clean.lower()

    # TODO: Replace with real mapping
    site_normalized = site_clean

    return {
        "site": site_clean,
        "site_normalized": site_normalized,
        "anomalies": anomalies,
    }

# Build final normalized row
def build_normalized_row(raw_row: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """
    This function:
        - Calls all the helpers above
        - Combines all results into one clean row
        - Collects all anomalies into a list
    """

    all_anomalies = []

    # Call helpers
    ip_info = validate_and_normalize_ip(raw_row.get("ip", ""))
    mac_info = validate_and_normalize_mac(raw_row.get("mac", ""))
    name_info = validate_hostname_and_fqdn(raw_row.get("hostname", ""), raw_row.get("fqdn", ""))
    owner_info = normalize_owner(raw_row.get("owner", ""))
    device_info = classify_device_type(raw_row)
    site_info = normalize_site(raw_row.get("site", ""))

    # Collect anomalies
    for info in (ip_info, mac_info, name_info, owner_info, device_info, site_info):
        for a in info["anomalies"]:
            a["source_row_id"] = raw_row.get("source_row_id")
            a["recommended_action"] = "manual_review"
            all_anomalies.append(a)

    # Build final cleaned row
    clean_row = {
        "source_row_id": raw_row.get("source_row_id"),

        # IP
        "ip": ip_info["ip"],
        "ip_valid": ip_info["ip_valid"],
        "ip_version": ip_info["ip_version"],
        "subnet_cidr": ip_info["subnet_cidr"],
        "reverse_ptr": ip_info["reverse_ptr"],

        # Hostname/FQDN
        "hostname": name_info["hostname"],
        "hostname_valid": name_info["hostname_valid"],
        "fqdn": name_info["fqdn"],
        "fqdn_consistent": name_info["fqdn_consistent"],

        # MAC
        "mac": mac_info["mac"],
        "mac_valid": mac_info["mac_valid"],

        # Owner
        "owner": owner_info["owner"],
        "owner_email": owner_info["owner_email"],
        "owner_team": owner_info["owner_team"],

        # Device type
        "device_type": device_info["device_type"],
        "device_type_confidence": device_info["device_type_confidence"],

        # Site
        "site": site_info["site"],
        "site_normalized": site_info["site_normalized"],

        # Optional explanation of what was done (you can ignore this)
        "normalization_steps": "",
    }

    return clean_row, all_anomalies


# Main function
def main():
    """
    The main function:
        - Reads inventory_raw.csv
        - Cleans each row
        - Writes inventory_clean.csv and anomalies.json
    """

    all_rows_cleaned = []
    all_anomalies = []

    with RAW_PATH.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)

        for raw_row in reader:
            clean_row, anomalies = build_normalized_row(raw_row)
            all_rows_cleaned.append(clean_row)
            all_anomalies.extend(anomalies)

    # Write inventory_clean.csv
    if all_rows_cleaned:
        fieldnames = list(all_rows_cleaned[0].keys())
    else:
        fieldnames = []

    with CLEAN_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_rows_cleaned)

    # Write anomalies.json
    with ANOMALIES_PATH.open("w", encoding="utf-8") as f:
        json.dump(all_anomalies, f, indent=2)

    print("Finished! Created:")
    print(" - inventory_clean.csv")
    print(" - anomalies.json")


if __name__ == "__main__":
    main()
