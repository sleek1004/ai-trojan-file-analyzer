import hashlib
import requests

API_KEY = "773ffc8ab11342354c2a9e5a583fd1a2b0652e0250aa4fab5003c5ce9ae42563"

def get_file_hash(file_path):
    with open(file_path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def check_virustotal(file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": API_KEY}

    response = requests.get(url, headers=headers)

    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        return stats["malicious"]
    else:
        print("[!] File not found in VirusTotal")
        return 0
