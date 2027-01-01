"""Launch real native iotaDB, generate verified images and exercise Caretaker blob adapter."""
import hashlib,os,pathlib,socket,subprocess,tempfile,time
from pathlib import Path
import argparse
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--iotadb-bin-dir",type=Path,required=True)
parser.add_argument("--backend-test",type=Path,required=True,help="compiled filesystem_artifacts_real test executable")
args=parser.parse_args()
tools=Path(__file__).resolve().parent
bin=args.iotadb_bin_dir.resolve()
test=args.backend_test.resolve()
def port():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
with tempfile.TemporaryDirectory() as d:
    d=Path(d);src=d/"source";src.mkdir()
    common=hashlib.shake_256(b"duplicate filesystem block").digest(1<<20)
    for n in range(8):(src/f"file-{n}").write_bytes(common+hashlib.shake_256(bytes([n])).digest(65536))
    erofs=d/"fs.erofs";nydus=d/"fs.nydus"
    env=dict(os.environ)
    for script,out in [("build-erofs.sh",erofs),("build-nydus.sh",nydus)]:
        subprocess.run(["sh",str(tools/script),str(src),str(out)],env=env,check=True)
    subprocess.run([str(bin/"iotadb-mint-key"),str(d/"keys"),"tenant","caretaker",str(d/"key")],check=True,stdout=subprocess.DEVNULL)
    def start():
        ports=[port() for _ in range(4)]
        e=dict(os.environ,IOTADB_BIND="127.0.0.1",IOTADB_DATA_DIR=str(d/"data"),IOTADB_LAKE_DIR=str(d/"lake"),IOTADB_KLEIS_DIR=str(d/"keys"),IOTADB_AUTH_TENANT="tenant",IOTADB_BLOB_PORT=str(ports[3]))
        e.pop("IOTADB_ALLOW_UNAUTHENTICATED",None);e.pop("IOTADB_EPHEMERAL",None)
        child=subprocess.Popen([str(bin/"iotadb-server"),*map(str,ports[:3])],env=e,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(200):
            if child.poll() is not None:raise RuntimeError("iotadb exited")
            try:
                with socket.create_connection(("127.0.0.1",ports[3]),timeout=.1):return child,f"http://127.0.0.1:{ports[3]}"
            except OSError:time.sleep(.05)
        child.kill();child.wait();raise RuntimeError("not ready")
    for read_only in (False,True):
        child,url=start()
        try:
            e=dict(os.environ,IOTADB_BLOB_URL=url,IOTADB_KEY_FILE=str(d/"key"),EROFS=str(erofs),NYDUS=str(nydus))
            if read_only:e["READ_ONLY"]="1"
            subprocess.run([str(test),"--ignored","--nocapture"],env=e,check=True)
        finally:child.kill();child.wait()
