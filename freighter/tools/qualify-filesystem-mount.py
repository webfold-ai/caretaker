#!/usr/bin/env python3
"""Host-only qualification of pinned EROFS/Nydus images (not a Worker binding).
Run in a dedicated private mount namespace on an authorized Linux host.
No sudo, device creation, host-path injection, or fallback to extraction.
"""
import argparse,hashlib,json,os,pathlib,re,shutil,subprocess,tempfile,time

def digest(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def qualify(kind,image,pin,relative,expected,nydus,reads):
    if not re.fullmatch(r"[0-9a-f]{64}",pin) or not re.fullmatch(r"[0-9a-f]{64}",expected):raise ValueError("SHA256 pins required")
    path=pathlib.PurePosixPath(relative)
    if path.is_absolute() or not path.parts or any(x in (".","..") for x in relative.split("/")):raise ValueError("invalid relative path")
    root=pathlib.Path(tempfile.mkdtemp(prefix="caretaker-mount-"))
    mountpoint=root/"mount";mountpoint.mkdir()
    try:
        copy=root/"image"
        shutil.copyfile(image,copy)
        if digest(copy)!=pin:raise ValueError("image SHA256 mismatch")
        copy.chmod(0o400)
        start=time.monotonic();proc=None
        try:
            if kind=="erofs":
                subprocess.run(["mount","-t","erofs","-o","loop,ro,nodev,nosuid,noexec",str(copy),str(mountpoint)],check=True,timeout=20)
            else:
                log=root/"logs";log.mkdir()
                proc=subprocess.Popen([nydus,"fuse","--blob",str(copy),"--mountpoint",str(mountpoint),"--log-dir",str(log)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                deadline=time.monotonic()+20
                while not os.path.ismount(mountpoint) and time.monotonic()<deadline:
                    if proc.poll() is not None:raise RuntimeError(f"Nydus mount failed ({proc.returncode})")
                    time.sleep(.05)
            if not os.path.ismount(mountpoint):raise RuntimeError("mount not established")
            if kind=="erofs" and not os.statvfs(mountpoint).f_flag & os.ST_RDONLY:raise RuntimeError("EROFS mount is not read-only")
            mount_ms=(time.monotonic()-start)*1000
            target=mountpoint.joinpath(*path.parts)
            if not target.resolve(strict=True).is_relative_to(mountpoint.resolve()) or not target.is_file():
                raise ValueError("invalid mounted file")
            start=time.monotonic()
            for _ in range(reads):
                if digest(target)!=expected:raise ValueError("mounted content digest mismatch")
            elapsed=time.monotonic()-start
            return dict(kind=kind,image_sha256=pin,mount_ms=mount_ms,read_ms=elapsed*1000,reads=reads,verified_bytes=target.stat().st_size*reads,materialized=False)
        finally:
            try:
                if os.path.ismount(mountpoint):
                    subprocess.run(["umount",str(mountpoint)],check=True,timeout=20)
            finally:
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
    finally:
        # Never recursively walk an actual mounted filesystem on cleanup failure.
        if not os.path.ismount(mountpoint):shutil.rmtree(root)

if __name__=="__main__":
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("kind",choices=["erofs","nydus"]);a.add_argument("image",type=pathlib.Path)
    a.add_argument("sha256");a.add_argument("relative");a.add_argument("file_sha256")
    a.add_argument("--nydus",default="nydus");a.add_argument("--reads",type=int,default=5)
    args=a.parse_args()
    if not 1<=args.reads<=100:raise ValueError("read count")
    print(json.dumps(qualify(args.kind,args.image,args.sha256,args.relative,args.file_sha256,args.nydus,args.reads)))
