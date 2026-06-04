import yaml
import sys
from pathlib import Path


def load_config(path: str) -> dict:
    config_path = Path(path)
    if not config_path.exists():
        print(f"[!] Config file not found: {path}", file=sys.stderr)
        sys.exit(1)
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)
    return config


def get_key(config: dict, source: str):
    key = config.get("api_keys", {}).get(source, "")
    if not key or key.startswith("YOUR_"):
        return None
    return key


def get_setting(config: dict, key: str, default=None):
    return config.get("settings", {}).get(key, default)
