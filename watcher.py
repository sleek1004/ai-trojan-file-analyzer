from threat_intel import get_file_hash, check_virustotal
import os
import time
import shutil

UPLOAD_FOLDER = "uploads"
PROCESSING_FOLDER = "processing"

ALLOWED_EXTENSIONS = [".exe", ".dll"]

print("[👀] Scanning uploads folder...")

while True:
    try:
        files = os.listdir(UPLOAD_FOLDER)
        
        for filename in files:
            file_path = os.path.join(UPLOAD_FOLDER, filename)
            
            if not os.path.isfile(file_path):
                continue
            
            ext = os.path.splitext(filename)[1].lower()
            
            if ext not in ALLOWED_EXTENSIONS:
                print(f"[⚠] Ignored: {filename}")
                continue
            
            print(f"[+] Executable detected: {filename}")
            
            new_path = os.path.join(PROCESSING_FOLDER, filename)
            shutil.move(file_path, new_path)
            
            print(f"[✔] Moved to processing: {filename}")
            
            # 🔥 Threat Intelligence (NOW CORRECTLY PLACED)
            file_hash = get_file_hash(new_path)
            vt_score = check_virustotal(file_hash)
            
            print(f"[VT] Malicious detections: {vt_score}")
            
            if vt_score > 0:
                print("[🚨] Known malicious file!")
            else:
                print("[✔] No known threat (yet)")
        
        time.sleep(2)
    
    except KeyboardInterrupt:
        print("\n[STOPPED]")
        break
