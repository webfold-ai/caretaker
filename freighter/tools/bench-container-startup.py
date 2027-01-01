#!/usr/bin/env python3
"""Compare real OCI and Nydus container readiness on an isolated containerd daemon.

Use trusted, digest-pinned images containing the same non-root probe executable.
No cache eviction, node changes, host mounts, or production socket discovery.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import selectors
import shutil
import stat
import subprocess
import time
import uuid

PIN = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}")
DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_OUTPUT = 65536

def read_probe(command, expected, timeout):
    """Require exact READY/FULL receipts; first stdout marker is readiness, not process start."""
    start=time.monotonic()
    ready=full=None
    output=bytearray()
    with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as proc:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            try:
                pending=bytearray()
                while True:
                    remaining=timeout-(time.monotonic()-start)
                    if remaining<=0:raise TimeoutError("probe deadline")
                    if not sel.select(remaining):raise TimeoutError("probe deadline")
                    part=os.read(proc.stdout.fileno(),4096)
                    if not part:break
                    output.extend(part);pending.extend(part)
                    if len(output)>MAX_OUTPUT:raise ValueError("probe output bound")
                    while b"\n" in pending:
                        line,_,tail=pending.partition(b"\n");pending=bytearray(tail)
                        now=(time.monotonic()-start)*1000
                        if line==b"READY "+expected[0].encode():
                            if ready is not None or full is not None:raise ValueError("receipt order")
                            ready=now
                        if line==b"FULL "+expected[1].encode():
                            if ready is None or full is not None:raise ValueError("receipt order")
                            full=now
                status=proc.wait(timeout=max(.001,timeout-(time.monotonic()-start)))
                if status or ready is None or full is None:raise RuntimeError("probe failed or receipt missing")
                return dict(ready_ms=ready,full_ms=full,exit_ms=(time.monotonic()-start)*1000,
                            stdout_sha256=hashlib.sha256(output).hexdigest())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()

def run(args):
    # Explicit private socket; the operator supplies a disposable daemon.
    socket=Path(args.socket).resolve(strict=True)
    if not stat.S_ISSOCK(socket.stat().st_mode):raise ValueError("containerd socket required")
    if not shutil.which(args.nerdctl):raise FileNotFoundError("nerdctl")
    rng=random.Random(args.seed);rows=[]
    targets=[("oci",args.oci_snapshotter,args.oci),("nydus",args.nydus_snapshotter,args.nydus)]
    namespace="bench-"+uuid.uuid4().hex
    base=[args.nerdctl,"--address",str(socket),"--namespace",namespace]
    for trial in range(args.trials):
        order=targets.copy();rng.shuffle(order)
        for label,snapshotter,image in order:
            cli=base+["--snapshotter",snapshotter]
            name="bench-"+uuid.uuid4().hex
            command=cli+["run","--rm","--name",name,"--pull",args.pull,"--net","none","--read-only",
                "--cap-drop","ALL","--security-opt","no-new-privileges","--user","65534:65534",
                "--entrypoint",args.probe,image]
            try:
                receipt=read_probe(command,(args.ready_sha256,args.full_sha256),args.timeout)
                rows.append(dict(trial=trial,target=label,snapshotter=snapshotter,image=image,**receipt))
            except (OSError,RuntimeError,ValueError,TimeoutError,subprocess.TimeoutExpired) as e:
                rows.append(dict(trial=trial,target=label,snapshotter=snapshotter,image=image,error=type(e).__name__))
            finally:
                # Remove only the exact unique name created in our benchmark namespace.
                subprocess.run(cli+["rm","-f",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    return dict(host=os.uname().release,namespace=namespace,pull=args.pull,seed=args.seed,rows=rows,
        cache_note="Cache state not reset; --pull=always is not proof of cold storage. Use independent disposable daemons for cold trials.",
        scope="actual runtime readiness and full-content receipts; caller verifies image provenance and matching probe")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--socket",required=True);p.add_argument("--nerdctl",default="nerdctl")
    p.add_argument("--oci",required=True);p.add_argument("--nydus",required=True)
    p.add_argument("--oci-snapshotter",default="overlayfs");p.add_argument("--nydus-snapshotter",default="nydus")
    p.add_argument("--probe",required=True);p.add_argument("--ready-sha256",required=True);p.add_argument("--full-sha256",required=True)
    p.add_argument("--trials",type=int,default=10);p.add_argument("--timeout",type=int,default=120)
    p.add_argument("--pull",choices=["always","never"],default="always");p.add_argument("--seed",type=int,default=42)
    p.add_argument("--isolated-daemon-confirmed",action="store_true",required=True)
    a=p.parse_args()
    if not all(PIN.fullmatch(s) for s in [a.oci,a.nydus]) or a.oci==a.nydus:p.error("two distinct digest-pinned artifact references required")
    if not all(DIGEST.fullmatch(s) for s in [a.ready_sha256,a.full_sha256]):p.error("probe digest")
    if not a.probe.startswith("/") or not 1<=a.trials<=100 or not 1<=a.timeout<=3600:p.error("probe or trial bound")
    result=run(a);print(json.dumps(result,indent=2))
    if any("error" in r for r in result["rows"]):raise SystemExit(1)
if __name__=="__main__":main()
