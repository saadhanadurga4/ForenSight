import json
import socket
import sys
import time
import urllib.request


def check_health(host: str = "127.0.0.1", port: int = 5000, timeout: float = 1.0) -> int:
    """
    Returns:
      0 -> port is free
      2 -> STRIVE Flask backend is already healthy on host:port
      3 -> port is occupied by another process
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    in_use = sock.connect_ex((host, port)) == 0
    sock.close()
    if not in_use:
        return 0

    try:
        with urllib.request.urlopen(f"http://{host}:{port}/api/health", timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") == "ok":
                return 2
    except Exception:
        pass
    return 3


def wait_until_healthy(host: str = "127.0.0.1", port: int = 5000, max_wait_sec: float = 15.0) -> int:
    deadline = time.monotonic() + max_wait_sec
    while time.monotonic() < deadline:
        if check_health(host, port, timeout=1.0) == 2:
            return 0
        time.sleep(0.5)
    return 1


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "--check"
    if mode == "--wait":
        sys.exit(wait_until_healthy())
    sys.exit(check_health())

