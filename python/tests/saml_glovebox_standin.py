"""A small program in the place of saml-glovebox, for the tests of `ProcessTransport`.

It reads one JSON-RPC request for each line of stdin, and stops at the end of stdin. The
method selects what it does. Environment variable:

- `STANDIN_STARTS`: a file. The program adds its pid as one line at start.
"""

import json
import os
import signal
import sys
import time


def write(reply):
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()


def main():
    starts = os.environ.get("STANDIN_STARTS")
    if starts:
        with open(starts, "a") as file:
            file.write(f"{os.getpid()}\n")
    for line in sys.stdin:
        request = json.loads(line)
        method = request["method"]
        params = request.get("params") or {}
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        for text in params.get("stderr", []):
            sys.stderr.write(text + "\n")
            sys.stderr.flush()
        if "stderr_raw" in params:
            sys.stderr.write(params["stderr_raw"])
            sys.stderr.flush()
        if method == "exit":
            sys.exit(0)
        if method == "trap":
            # As a Fil-C safety stop: SIGTRAP stops the process, with no exit status.
            signal.signal(signal.SIGTRAP, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGTRAP)
        if method == "crash":
            os._exit(params["status"] if params else 133)
        if method == "reply_then_stop":
            reply["result"] = params.get("value", 1)
            write(reply)
            sys.exit(params["status"])
        if method == "sleep":
            time.sleep(params["seconds"])
        if method == "partial":
            sys.stdout.write('{"jsonrpc": "2.0", ')
            sys.stdout.flush()
            time.sleep(60)
        if method == "not_json":
            print("not json", flush=True)
            continue
        if method == "twice":
            reply["result"] = 1
            write(reply)
            write(reply)
            continue
        if method == "twice_object":
            # Two reply lines in one write.
            reply["result"] = {}
            text = json.dumps(reply) + "\n"
            sys.stdout.write(text + text)
            sys.stdout.flush()
            continue
        if method == "late_second":
            # One correct reply, and a second line after the caller has it.
            reply["result"] = {}
            write(reply)
            time.sleep(params.get("seconds", 0.2))
            write(reply)
            continue
        if method == "child":
            # A descendant in the process group, as a wrapper has. It lives on its own.
            import subprocess

            child = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"]
            )
            reply["result"] = {"pid": os.getpid(), "child": child.pid}
            write(reply)
            continue
        if method == "wrong_id":
            reply["id"] = request["id"] + "x"
        if method == "numeric_id":
            reply["id"] = 7
        if method == "bad_version":
            reply["jsonrpc"] = "1.0"
        if method == "error":
            reply["error"] = {
                "code": params["code"],
                "message": "refused",
                "data": params.get("data"),
            }
        elif method == "error_null":
            reply["error"] = None
        elif method == "both":
            reply["result"] = 1
            reply["error"] = {"code": -32603, "message": "both"}
        elif method == "neither":
            pass
        elif method == "null":
            reply["result"] = None
        elif method == "environment":
            reply["result"] = dict(os.environ)
        elif method == "pid":
            reply["result"] = os.getpid()
        elif method == "pid_object":
            reply["result"] = {"pid": os.getpid()}
        else:
            reply["result"] = params
        write(reply)


main()
