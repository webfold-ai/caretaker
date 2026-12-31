"""Synthetic native EROFS packaging and extraction, not mount/startup benchmark."""
import hashlib,json,os,pathlib,subprocess,tempfile,time,tarfile
here=pathlib.Path(__file__).resolve().parent
def timed(args,**kw):
    t=time.perf_counter();subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**kw);return (time.perf_counter()-t)*1000
def inventory(root):
    return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp);src=root/'src';src.mkdir()
    data=hashlib.shake_256(b'common executable payload').digest(1024*1024)
    for i in range(32):
        (src/f'layer-{i:02}.bin').write_bytes(data+hashlib.shake_256(str(i).encode()).digest(65536))
    expected=inventory(src);size=sum(p.stat().st_size for p in src.iterdir())
    tar=root/'baseline.tar.gz';image=root/'image.erofs';dest=root/'out';dest.mkdir()
    t=timed(['tar','-czf',str(tar),'-C',str(src),'.'])
    e=timed(['sh',str(here/'build-erofs.sh'),str(src),str(image)])
    ext=timed([os.environ.get('FSCK_EROFS','fsck.erofs'),'--extract='+str(dest),'--no-preserve',str(image)])
    assert inventory(dest)==expected
    print(json.dumps(dict(source_bytes=size,tar_gz_bytes=tar.stat().st_size,tar_gz_ms=t,erofs_bytes=image.stat().st_size,erofs_build_verify_ms=e,erofs_extract_ms=ext,files=len(expected),all_digests_match=True)))
