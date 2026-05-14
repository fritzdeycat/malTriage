"""Download the MITRE ATT&CK STIX bundle (run once before starting the server)."""
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
DEST = Path(__file__).parent / "attack_data" / "enterprise-attack.json"


def main() -> None:
    DEST.parent.mkdir(exist_ok=True)
    if DEST.exists():
        print(f"Bundle already exists at {DEST}")
        return
    print(f"Downloading ATT&CK bundle (~50MB) to {DEST} ...")
    urllib.request.urlretrieve(URL, DEST)
    print("Done.")


if __name__ == "__main__":
    main()
