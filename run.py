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
    Sends a prompt to the OpenAI API for classification tasks.

    NOTE: Requires the 'openai' library installed and OPENAI_API_KEY set 
          in the environment.
          
    Raises:
        Exception: If the API call fails or the environment is not set up.
    """
    
    # Initialize the client. It automatically uses the OPENAI_API_KEY environment variable.
    try:
        client = OpenAI(
            # Optional: You can specify a different base URL if using a local model or a proxy
        )
    except Exception as e:
        # Catch common setup errors like missing environment variable
        raise Exception("OpenAI client initialization failed. Is the OPENAI_API_KEY set?") from e
        
    
    # Define the model and parameters
    MODEL = "gpt-4o-mini"
    
    try:
        completion = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            # Use temperature=0.0 for deterministic, objective classification tasks
            temperature=0.0, 
            # Max tokens is usually low for single-word/phrase classification
            max_tokens=20 
        )
        
        # Extract and return the LLM's response
        # We expect a simple string response from the classification system prompt
        response_text = completion.choices[0].message.content
        return response_text.strip()
        
    except Exception as e:
        print(f"ERROR: LLM API call failed with model {MODEL}. Details: {e}")
        # In a real pipeline, you might want to retry or log this error differently
        raise Exception(f"LLM API failed.") from e


# Validate/clean IP
# to do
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

    anomalies = []

    cleaned_ip = (ip_raw or "").strip()

    valid, canonical, reason = ipv4_validate_and_normalize(ip_raw)

    # fill this in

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

    if owner_team == "unknown" and owner_clean:
        try:
            system_prompt = "You are a data classification agent. Standardize team names to: platform, network, security, facilities, hr, finance, or unknown."
            user_prompt = f"Classify the following raw owner text into one of the standard teams: '{owner_clean}'"
            
            llm_result = call_llm(system_prompt, user_prompt)
            llm_team = llm_result.strip().lower()
            
            # match llm to one of our targets
            if llm_team in ["platform", "network", "security", "facilities", "hr", "finance", "it"]:
                owner_team = llm_team
            else:
                # LLM didn't return a useful category
                anomalies.append({
                    "field": "owner_team",
                    "issue_type": "llm_ambiguous",
                    "details": f"LLM returned non-standard classification: '{llm_team}'"
                })
                
        except Exception as e:
            # Log the failure to call the LLM
            anomalies.append({
                "field": "owner_team",
                "issue_type": "llm_failure",
                "details": f"Failed to call LLM API for owner '{owner_clean}'"
            })
    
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
# Define the standard list of device types for both deterministic and LLM use
STANDARD_DEVICE_TYPES = [
    "server", "router", "switch", "firewall", 
    "printer", "iot", "personal", "unknown"
]

def classify_device_type(row: Dict[str, Any]) -> Dict[str, Any]:
    """
    1. Existing value (1.0 confidence)
    2. Hostname/Notes keywords (0.9 confidence)
    3. LLM Classification (0.6 confidence)
    4. Default to 'unknown' (0.0 confidence)
    """
    
    anomalies = []
    
    original_type = (row.get("device_type") or "").strip().lower()
    hostname = (row.get("hostname") or "").strip().lower()
    notes = (row.get("notes") or "").strip().lower()
    
    final_type = "unknown"
    confidence = 0.0

    # Existing values
    if original_type and original_type in STANDARD_DEVICE_TYPES:
        return {
            "device_type": original_type,
            "device_type_confidence": 1.0,
            "anomalies": anomalies,
        }
    
    # Using keywords from hostname/notes
    KEYWORD_MAPPINGS = {
        "router": "router", "rtr": "router",
        "switch": "switch", "sw": "switch",
        "firewall": "firewall", "fw": "firewall", "security": "firewall",
        "dns": "server", "dhcp": "server", "ipam": "server",
        "srv": "server", "server": "server", "vm": "server", "host": "server",
        "desktop": "personal", "laptop": "personal", "pc": "personal", "workstation": "personal",
        "printer": "printer", "prt": "printer", "scanner": "printer",
        "cam": "iot", "camera": "iot", "sensor": "iot", "thermostat": "iot", "access point": "iot", "ap-": "iot",
    }
    
    found_clue = False
    for keyword, device_type in KEYWORD_MAPPINGS.items():
        # Search for keyword in hostname or notes
        if re.search(re.escape(keyword), hostname) or re.search(re.escape(keyword), notes):
            final_type = device_type
            confidence = 0.9
            found_clue = True
            break
            
    # LLM Classification
    if not found_clue and (hostname or notes or original_type):
        try:
            system_prompt = (
                "You are an expert network device classifier. Your output MUST be one word "
                f"from this list: {', '.join(STANDARD_DEVICE_TYPES)}. Analyze the context and provide the best fit."
            )
            user_prompt = f"Hostname: '{hostname}'. Notes: '{notes}'. Raw Type: '{original_type}'"
            
            llm_result = call_llm(system_prompt, user_prompt)
            llm_type = llm_result.strip().lower()

            if llm_type in STANDARD_DEVICE_TYPES:
                final_type = llm_type
                confidence = 0.6
            else:
                anomalies.append({
                    "field": "device_type",
                    "issue_type": "llm_ambiguous",
                    "details": f"LLM returned non-standard type: '{llm_type}' for raw data."
                })
                
        except Exception:
            anomalies.append({
                "field": "device_type",
                "issue_type": "llm_failure",
                "details": "Failed to call LLM API for device type classification."
            })
            
    # Anomaly if normalization was needed
    if confidence < 1.0 and original_type:
        anomalies.append({
            "field": "device_type",
            "issue_type": "normalization_needed",
            "details": f"Raw type '{original_type}' required normalization/inference."
        })

    return {
        "device_type": final_type,
        "device_type_confidence": confidence,
        "anomalies": anomalies,
    }

# Normalize site
# standard site mappings
SITE_MAPPINGS = {
    # APAC/India
    "blr campus": "BLR-CAMPUS",
    "blr": "BLR-CAMPUS",
    "bangalore": "BLR-CAMPUS",
    "mumbai office": "MUM-OFFICE",
    
    # North America
    "sfo headquarters": "SFO-HQ",
    "san francisco": "SFO-HQ",
    "ny data center": "NYC-DC01",
    "new york dc": "NYC-DC01",
    
    # EMEA
    "london office": "LON-OFFICE",
    "dublin": "DUB-TECH",
    "dublin tech": "DUB-TECH",
}


def normalize_site(site_raw: str) -> Dict[str, Any]:

    anomalies = []

    site_clean = (site_raw or "").strip()
    site_lower = site_clean.lower()
    
    site_normalized = "" 

    if not site_clean:
        anomalies.append({
            "field": "site",
            "issue_type": "missing",
            "details": "Site information is empty"
        })
        return {
            "site": site_clean,
            "site_normalized": site_normalized,
            "anomalies": anomalies,
        }


    if site_lower in SITE_MAPPINGS:
        site_normalized = SITE_MAPPINGS[site_lower]
    else:
        anomalies.append({
            "field": "site",
            "issue_type": "unknown_site",
            "details": f"Raw site '{site_clean}' does not match any known standard site code."
        })
        

    return {
        "site": site_clean,
        "site_normalized": site_normalized,
        "anomalies": anomalies,
    }


# Compile final normalized row
def compile_rows(raw_row: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:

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

        # to do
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
            clean_row, anomalies = compile_rows(raw_row)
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
