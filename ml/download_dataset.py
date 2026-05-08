import urllib.request
import os
from pathlib import Path

# URL for NSL-KDD dataset (KDDTrain+.txt)
URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
DEST = Path(__file__).resolve().parent / "datasets" / "nsl_kdd_sample.csv"

def download():
    print(f"[*] Downloading real NSL-KDD dataset from {URL}...")
    try:
        # Create directory if it doesn't exist
        DEST.parent.mkdir(parents=True, exist_ok=True)
        
        urllib.request.urlretrieve(URL, DEST)
        print(f"[OK] Downloaded successfully to {DEST}")
        print(f"[*] File size: {os.path.getsize(DEST) / (1024*1024):.2f} MB")
    except Exception as e:
        print(f"[!] Error downloading: {e}")

if __name__ == "__main__":
    download()
