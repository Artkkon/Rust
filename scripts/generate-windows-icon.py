from base64 import b64decode
from pathlib import Path

ICON_BASE64 = (
    "AAABAAEAQEAAAAEAIABLAQAAFgAAAIlQTkcNChoKAAAADUlIRFIAAABAAAAAQAgGAAAAqmlx3gAAARJJREFUeNrt28ERwjAMRFE1wJUS0n8FVEIHNMAtVBDGUnblePIPujG29IZg48jxeG77nSMAAAAAAAAwx/Z6l2NZgDNFd2LECoU7IWKlwh0QsWrxKoSYXbxqjHaAjiQ75gh3Yt2PmB1g5pLlmFsOcIWNlQ1g5nrtmjvcv/Yzl1kZgHqZ+nz3w3DPDUAWQLGJcQOM5AlABWBk0KsAVBFOA1QmzgA48ygDjH72aNwsQGZ8GYBzba8AKPYMEgDFxsYJkM0dAABEAP+KcgUAADQDVJ/rboBM/nwDAACAfQAAAPBvkPMAToQ4E+RUGADeDAHA22H6A+gQoUeILjH6BOkUpVeYbnHuC3BjhDtD3BoDAAAAbhA/Nb3byIfIY4kAAAAASUVORK5CYII="
)

repository_root = Path(__file__).resolve().parents[1]
icon_path = repository_root / "desktop" / "src-tauri" / "icons" / "icon.ico"
icon_path.parent.mkdir(parents=True, exist_ok=True)
icon_path.write_bytes(b64decode(ICON_BASE64, validate=True))
print(f"Generated Tauri Windows icon resource: {icon_path}")
