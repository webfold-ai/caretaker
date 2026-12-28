#!/usr/bin/env python3
"""Seal one operator-staged APT suite against its original signed InRelease.

Offline, no upstream fetch, no key retrieval, no trusted=yes. Only selected
binary Packages indexes and present authenticated packages are admitted. A
new snapshot directory is required for each publication. Never rewrite a
published root; the service pins the printed digest in config.
"""
import argparse
import email.utils
import gzip
import hashlib
import io
import json
import lzma
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import time

MAX_OBJECT = 64 * 1024 * 1024
MAX_MANIFEST = 8 * 1024 * 1024
MAX_FILES = 100_000
SAFE = re.compile(r"[A-Za-z0-9._+~:-]{1,255}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")

def valid_rel(value):
    return (len(value) <= 2048 and value and all(
        part not in (".", "..") and SAFE.fullmatch(part)
        for part in value.split("/")
    ))

def data(root, rel, limit=MAX_OBJECT):
    if not valid_rel(rel):
        raise ValueError("invalid relative path")
    p = root / rel
    if p.resolve(strict=True) != p:
        raise ValueError("nonliteral staged path")
    if not stat.S_ISREG(p.stat().st_mode):
        raise ValueError("non-regular staged file")
    with p.open("rb") as f:
        value = f.read(limit+1)
    if len(value) > limit:
        raise ValueError("staged file size limit")
    return value

def sha(value):
    return hashlib.sha256(value).hexdigest()

def fields(block):
    result, last = {}, None
    for line in block.splitlines():
        if line.startswith((" ","\t")):
            if last is None:
                raise ValueError("orphan continuation")
            result[last] += "\n" + line.strip()
        else:
            if ":" not in line:
                raise ValueError("invalid control field")
            key,value = line.split(":",1)
            if key in result:
                raise ValueError("duplicate control field")
            last = key
            result[key] = value.strip()
    return result

def utc_timestamp(s):
    t = email.utils.parsedate_to_datetime(s)
    if t.tzinfo is None:
        raise ValueError("signed timestamp has no timezone")
    return int(t.timestamp())

def verified_release(inrelease, keyring, fingerprints):
    # Use only the operator-specified public archive key, no user keyring,
    # no automatic retrieval. Require the exact signing or primary fingerprint.
    approved = set([fingerprints] if isinstance(fingerprints,str) else fingerprints)
    if not approved or not all(re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}",f) for f in approved):
        raise ValueError("expected full uppercase archive fingerprints")
    with tempfile.TemporaryDirectory(prefix="freighter-apt-gpg-") as homedir:
        result = subprocess.run(["gpg","--batch","--no-tty","--homedir",homedir,
            "--no-default-keyring","--keyring",str(keyring.resolve(strict=True)),
            "--no-auto-key-retrieve","--status-fd","2","--decrypt"],input=inrelease,
            capture_output=True,check=False,timeout=30)
    valid = [x.split() for x in result.stderr.decode("utf-8",errors="replace").splitlines()
        if x.startswith("[GNUPG:] VALIDSIG ")]
    refused = ("BADSIG","ERRSIG","EXPSIG","EXPKEYSIG","REVKEYSIG","KEYEXPIRED","SIGEXPIRED","NO_PUBKEY")
    status = result.stderr.decode("utf-8",errors="replace").splitlines()
    if result.returncode or any(any(x.startswith("[GNUPG:] "+r+" ") or x=="[GNUPG:] "+r for r in refused) for x in status):
        raise ValueError("archive signature rejected")
    if not valid or any(v[2] not in approved and v[-1] not in approved for v in valid):
        raise ValueError("archive signer fingerprint mismatch")
    if len(result.stdout)>MAX_MANIFEST:
        raise ValueError("signed Release too large")
    return fields(result.stdout.decode("utf-8").strip())

def expand_index(value, path):
    if path.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(value)) as f:
            plain = f.read(MAX_OBJECT+1)
    elif path.endswith(".xz"):
        with lzma.LZMAFile(io.BytesIO(value)) as f:
            plain = f.read(MAX_OBJECT+1)
    else:
        plain = value
    if len(plain)>MAX_OBJECT:
        raise ValueError("expanded Packages limit")
    return plain.decode("utf-8")

def publish(root, suite, keyring, fingerprint, indexes, origin=None):
    if origin not in (None,"debian"):
        raise ValueError("unsupported fixed warming origin")
    root = root.resolve(strict=True)
    if not SAFE.fullmatch(suite) or suite in (".",".."):
        raise ValueError("suite path refused")
    anchor = "dists/"+suite+"/InRelease"
    signed = data(root,anchor,MAX_MANIFEST)
    release = verified_release(signed,keyring,fingerprint)
    if suite not in (release.get("Suite"),release.get("Codename")):
        raise ValueError("signed suite mismatch")
    start,end = utc_timestamp(release["Date"]),utc_timestamp(release["Valid-Until"])
    now = int(time.time())
    if not (start<=now+600 and end>now and end>start):
        raise ValueError("signed time window refused")
    hashes={}
    for line in release["SHA256"].splitlines():
        if not line.strip():
            continue
        digest,size,rel=line.split()
        if not HEX.fullmatch(digest) or not size.isdecimal() or not valid_rel(rel) or rel in hashes:
            raise ValueError("malformed or duplicate signed index")
        hashes[rel]=(digest,int(size))
    entries={}
    def admit(rel,value,expected=None):
        actual=(sha(value),len(value))
        if expected is not None and actual!=expected:
            raise ValueError("signed digest or size mismatch: "+rel)
        if rel in entries and entries[rel]!=actual:
            raise ValueError("conflicting staged identity")
        entries[rel]=actual
        if len(entries)>MAX_FILES:
            raise ValueError("manifest file count limit")
    admit(anchor,signed)
    if not indexes or len(indexes)!=len(set(indexes)):
        raise ValueError("need explicit unique selected Packages indexes")
    packages={}
    for index in indexes:
        if (not valid_rel(index) or index.rsplit("/",1)[-1] not in ("Packages","Packages.gz","Packages.xz")
            or index not in hashes):
            raise ValueError("selected Packages is not authenticated by Release")
        rel="dists/"+suite+"/"+index
        value=data(root,rel)
        admit(rel,value,hashes[index])
        if release.get("Acquire-By-Hash","").lower()=="yes":
            alias=rel.rsplit("/",1)[0]+"/by-hash/SHA256/"+hashes[index][0]
            admit(alias,data(root,alias),hashes[index])
        for stanza in re.split(r"\n\s*\n",expand_index(value,index).strip()):
            if not stanza.strip():
                continue
            parsed=fields(stanza)
            rel,digest,size=parsed["Filename"],parsed["SHA256"],parsed["Size"]
            if (not rel.startswith("pool/") or not valid_rel(rel) or not HEX.fullmatch(digest)
                or not size.isdecimal()):
                raise ValueError("invalid authenticated package identity")
            pair=(digest,int(size))
            if rel in packages and packages[rel]!=pair:
                raise ValueError("conflicting package from selected indexes")
            packages[rel]=pair
    for rel,pair in packages.items():
        p=root/rel
        if not os.path.lexists(p):
            continue # cold packages deliberately not cached
        admit(rel,data(root,rel),pair)
    manifest={"expires_unix":end,"files":[{"path":path,"sha256":digest,"size":size}
        for path,(digest,size) in sorted(entries.items())]}
    if origin:
        manifest["origin"]=origin
        manifest["packages"]=[{"path":path,"sha256":digest,"size":size}
            for path,(digest,size) in sorted(packages.items()) if size<=MAX_OBJECT]
        if len(manifest["packages"])>MAX_FILES:
            raise ValueError("authenticated package descriptor count limit")
    raw=json.dumps(manifest,separators=(",",":"),sort_keys=True).encode()
    if len(raw)>MAX_MANIFEST:
        raise ValueError("manifest byte limit")
    # Atomic create, never overwrite active manifests. A new snapshot root and
    # operator-controlled read-only publication are mandatory.
    fd,temp=tempfile.mkstemp(prefix=".snapshot-",dir=root)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        os.link(temp,root/"snapshot.json")
        directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.unlink(temp)
    return {"manifest_sha256":sha(raw),"files":len(entries),"packages_admitted":sum(p in entries for p in packages),
        "packages_cold":sum(p not in entries for p in packages),"expires_unix":end}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=pathlib.Path,required=True)
    p.add_argument("--suite",required=True)
    p.add_argument("--keyring",type=pathlib.Path,required=True)
    p.add_argument("--fingerprint",action="append",required=True)
    p.add_argument("--index",action="append",required=True)
    p.add_argument("--origin",choices=["debian"],help="seal cold descriptors for fixed Debian origin")
    args=p.parse_args()
    print(json.dumps(publish(args.root,args.suite,args.keyring,args.fingerprint,args.index,args.origin),sort_keys=True))
