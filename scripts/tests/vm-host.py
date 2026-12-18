"""Boot two disposable guests and serve a WAN probe on QEMU's host alias."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

work = Path(sys.argv[1])
command = [work / "scripts/run-vm.sh", sys.argv[2], "-no-reboot"]
env = dict(os.environ, VM_RESET="1", VM_REBUILD="0", VM_CLIENT="0")
deadline = time.monotonic() + int(os.getenv("VM_TIMEOUT", "600"))
received = threading.Event()


class Probe(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/client":
            received.set()
        elif self.path != "/wait" or not received.wait(250):
            self.send_error(404)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"routed")


def check_log(log, marker):
    if marker not in log.read_bytes():
        raise RuntimeError(f"Missing {marker!r} in {log}")


with ThreadingHTTPServer(("127.0.0.1", 18087), Probe) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log = work / "log"
    client_log = work / "client.log"
    with log.open("wb") as output:
        router = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=output,
                                  stderr=subprocess.STDOUT)
    try:
        while b"GARDENWALL_ROUTER_READY" not in log.read_bytes():
            if router.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"Router failed to start, see {log}")
            time.sleep(1)
        print("Router ready, booting LAN client", flush=True)
        with client_log.open("wb") as output:
            subprocess.run(command, env=dict(env, VM_CLIENT="1"), stdin=subprocess.DEVNULL,
                           stdout=output, stderr=subprocess.STDOUT, check=True,
                           timeout=deadline - time.monotonic())
        check_log(client_log, b"GARDENWALL_CLIENT_PASS")
        if router.wait(timeout=deadline - time.monotonic()) != 0:
            raise RuntimeError(f"Router exited unsuccessfully, see {log}")
        check_log(log, b"GARDENWALL_VM_PASS")
        print("Router and LAN client passed")
    finally:
        if router.poll() is None:
            router.kill()
            router.wait()
