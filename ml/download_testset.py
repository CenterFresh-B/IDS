import urllib.request
import os
from pathlib import Path

# URL for NSL-KDD Testing dataset (KDDTest+.txt)
URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"
DEST = Path(__file__).resolve().parent / "datasets" / "real_test_traffic.csv"

def download():
    print(f"[*] Downloading real NSL-KDD Testing dataset from {URL}...")
    try:
        DEST.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(URL, DEST)
        print(f"[OK] Downloaded successfully to {DEST}")
        print(f"[*] File size: {os.path.getsize(DEST) / (1024*1024):.2f} MB")
        print("\n--> You can now upload 'real_test_traffic.csv' in your web dashboard to test the model!")
    except Exception as e:
        print(f"[!] Error downloading: {e}")

if __name__ == "__main__":
    download()
