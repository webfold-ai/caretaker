#!/usr/bin/env python3
"""Inert signed repository fixture, no global apt configuration or package installs."""
import datetime as dt, email.utils, gzip, hashlib, json, os, pathlib, shutil, subprocess, tempfile, time
from seal_snapshot import publish
def sha(data): return hashlib.sha256(data).hexdigest()
def cmd(*args, **kwargs):
    try:
        return subprocess.run(args,check=True,timeout=30,**kwargs)
    except subprocess.CalledProcessError as error:
        print(error.stderr)
        raise
def fixture(out):
    out.mkdir(parents=True,exist_ok=True)
    home=out/"gpg";home.mkdir(mode=0o700)
    gpg=["gpg","--batch","--homedir",str(home),"--pinentry-mode","loopback","--passphrase",""]
    cmd(*gpg,"--quick-generate-key","Freighter ephemeral fixture <fixture@invalid>","ed25519","sign","1d",capture_output=True)
    listed=cmd(*gpg,"--with-colons","--list-keys",capture_output=True,text=True).stdout
    fpr=next(x.split(":")[9] for x in listed.splitlines() if x.startswith("fpr:"))
    public=out/"archive.gpg"
    public.write_bytes(cmd(*gpg,"--export",fpr,capture_output=True).stdout)
    root=out/"repo";root.mkdir()
    distro=root/"dists/test/main/binary-amd64";distro.mkdir(parents=True)
    package=root/"pool/f/freighter-test/freighter-test_1.0_all.deb";package.parent.mkdir(parents=True)
    build=out/"package"; (build/"DEBIAN").mkdir(parents=True)
    (build/"DEBIAN/control").write_text("Package: freighter-test\nVersion: 1.0\nArchitecture: all\nMaintainer: Fixture <fixture@invalid>\nDescription: Inert signed cache fixture\n")
    cmd("dpkg-deb","--build","--root-owner-group",str(build),str(package),capture_output=True)
    raw=package.read_bytes()
    ptext=(f"Package: freighter-test\nVersion: 1.0\nArchitecture: all\nMaintainer: Fixture <fixture@invalid>\nFilename: {package.relative_to(root).as_posix()}\nSize: {len(raw)}\nSHA256: {sha(raw)}\nDescription: Inert signed cache fixture\n\n").encode()
    paths=[(distro/"Packages",ptext),(distro/"Packages.gz",gzip.compress(ptext,mtime=0))]
    for p,b in paths:
        p.write_bytes(b)
        alias=distro/"by-hash"/"SHA256"/sha(b);alias.parent.mkdir(parents=True,exist_ok=True);alias.write_bytes(b)
    date=email.utils.format_datetime(dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=1),usegmt=True)
    end=email.utils.format_datetime(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=1),usegmt=True)
    release=("Origin: Freighter Fixture\nLabel: Fixture\nSuite: test\nCodename: test\nDate: "+date+"\nValid-Until: "+end+
        "\nArchitectures: amd64\nComponents: main\nAcquire-By-Hash: yes\nSHA256:\n"+
        "".join(f" {sha(b)} {len(b)} {p.relative_to(root/'dists/test').as_posix()}\n" for p,b in paths))
    rel=out/"Release";rel.write_text(release)
    cmd(*gpg,"--output",str(root/"dists/test/InRelease"),"--clearsign",str(rel),capture_output=True)
    # Wrong signer and modified package must fail without manifest creation.
    indexes=[p.relative_to(root/"dists/test").as_posix() for p,_ in paths]
    try: publish(root,"test",public,"0"*40,indexes)
    except ValueError: pass
    else: raise AssertionError("accepted wrong signer")
    assert not (root/"snapshot.json").exists()
    package.write_bytes(raw+b"bad")
    try: publish(root,"test",public,fpr,indexes)
    except ValueError: pass
    else: raise AssertionError("accepted modified package")
    assert not (root/"snapshot.json").exists()
    package.write_bytes(raw)
    result=publish(root,"test",public,fpr,indexes)
    assert result["packages_admitted"]==1 and result["packages_cold"]==0
    assert result["files"]==6
    print(json.dumps(result))
    (out/"metadata.json").write_text(json.dumps({"root":str(root),"manifest_sha256":result["manifest_sha256"],"package":str(package.relative_to(root)),"keyring":str(public),"fpr":fpr}))
if __name__=="__main__":
    import sys
    fixture(pathlib.Path(sys.argv[1]))
