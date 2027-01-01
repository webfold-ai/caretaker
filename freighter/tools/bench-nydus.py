"""Upstream Nydus packaging + OCI export on the same synthetic EROFS fixture."""
import hashlib,json,os,pathlib,subprocess,tempfile,time,tarfile
here=pathlib.Path(__file__).resolve().parent;nydus=os.environ.get("NYDUS","nydus")
def timed(args):
    t=time.perf_counter();subprocess.run(args,check=True,stdout=subprocess.DEVNULL);return (time.perf_counter()-t)*1000
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp);src=root/"src";src.mkdir()
    data=hashlib.shake_256(b"common executable payload").digest(1024*1024)
    expected={}
    for i in range(32):
        f=src/f"layer-{i:02}.bin";b=data+hashlib.shake_256(str(i).encode()).digest(65536);f.write_bytes(b);expected[f.name]=hashlib.sha256(b).hexdigest()
    blob=root/"layer.nydus";tar=root/"export.tar"
    build=timed(["sh",str(here/"build-nydus.sh"),str(src),str(blob)])
    export=timed([nydus,"export","--output",str(tar),str(blob)])
    with tarfile.open(tar) as f:
        actual={pathlib.PurePosixPath(m.name).name:hashlib.sha256(f.extractfile(m).read()).hexdigest() for m in f if m.isfile()}
    assert actual==expected
    print(json.dumps(dict(source_bytes=sum(p.stat().st_size for p in src.iterdir()),nydus_bytes=blob.stat().st_size,build_verify_ms=build,export_ms=export,files=len(expected),all_digests_match=True)))
