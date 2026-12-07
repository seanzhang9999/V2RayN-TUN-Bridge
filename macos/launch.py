"""Launch isolated Chromium on a graphical Linux guest from macOS."""
import argparse
import getpass
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from tun_controller.bridge_wsl import Streams


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guest", help="SSH alias of your dedicated graphical Linux VM")
    parser.add_argument("--proxy-port", type=int, required=True, choices=None,
                        help="Dedicated HTTP CONNECT relay on Mac loopback")
    parser.add_argument("--authenticated", action="store_true", help="Prompt for the relay's session password")
    parser.add_argument("--remember-login", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.proxy_port <= 65535 or args.guest.startswith("-"):
        parser.error("Invalid relay port or SSH alias")
    token = getpass.getpass("Local relay session password: ") if args.authenticated else None
    command = ["sudo", "-n", "/opt/bridge-chrome/launch-guest"]
    if args.remember_login:
        command.append("--remember-login")
    with subprocess.Popen(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes",
                           "-o", "ForwardAgent=no", args.guest, shlex.join(command)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as guest:
        try:
            Streams(guest.stdout, guest.stdin, args.proxy_port, token).run()
        finally:
            guest.stdin.close()
        return guest.wait()


if __name__ == "__main__":
    raise SystemExit(main())
