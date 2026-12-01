"""Pure bounded receiver-verification protocol; no I/O or live transport authority."""
from dataclasses import dataclass
import hashlib

MIB = 1024**2


class InvalidReturn(ValueError):
    pass


def check(ok, reason):
    if not ok:
        raise InvalidReturn(reason)


@dataclass(frozen=True)
class Artifact:
    name: str
    kind: str
    length: int
    sha256: str

    def validate(self):
        check(self.name in {"job.log", "source.tar"}, "positive artifact name")
        check(self.kind == {"job.log": "log", "source.tar": "source"}[self.name], "kind")
        cap = 63 * MIB if self.kind == "log" else 17 * MIB
        check(type(self.length) is int and 0 <= self.length <= cap, "artifact length")
        check(type(self.sha256) is str and len(self.sha256) == 64 and
              all(c in "0123456789abcdef" for c in self.sha256), "artifact digest")


class Receiver:
    """Incremental receiver, fail-terminal on mismatch/trailing data/partial EOF.

    Every byte must pass push/end, including the independently bounded receipt.
    This models integrity, not authentication or a real transport's EOF authority.
    """
    def __init__(self, artifacts, receipt):
        check(type(artifacts) is tuple and 1 <= len(artifacts) <= 2, "manifest count")
        for spec in artifacts:
            check(type(spec) is Artifact, "artifact type")
            spec.validate()
        check(artifacts[0].name == "job.log" and
              len({x.name for x in artifacts}) == len(artifacts), "manifest order/unique")
        check(type(receipt) is bytes and len(receipt) <= MIB, "receipt bound")
        check(sum(x.length for x in artifacts) + len(receipt) <= 81 * MIB, "return bound")
        self.artifacts = artifacts
        self.receipt_length = len(receipt)
        self.receipt_sha256 = hashlib.sha256(receipt).hexdigest()
        self.index = 0
        self.length = 0
        self.digest = hashlib.sha256()
        self.receipt_done = False
        self.verified = False
        self.failed = False

    def _guard(self, ok, reason):
        if self.failed or self.verified or not ok:
            self.failed = True
            self.verified = False
            raise InvalidReturn(reason)

    def push(self, name, chunk):
        expected = self.artifacts[self.index] if self.index < len(self.artifacts) else None
        self._guard(type(chunk) is bytes and len(chunk) <= 65536, "bounded chunk")
        if expected is not None:
            self._guard(name == expected.name, "artifact frame order")
            cap = expected.length
        else:
            self._guard(name == "receipt" and not self.receipt_done, "receipt frame order")
            cap = self.receipt_length
        self._guard(self.length + len(chunk) <= cap, "overlong frame")
        self.digest.update(chunk)
        self.length += len(chunk)

    def end(self, name):
        expected = self.artifacts[self.index] if self.index < len(self.artifacts) else None
        if expected is not None:
            good = name == expected.name and self.length == expected.length and \
                self.digest.hexdigest() == expected.sha256
        else:
            good = name == "receipt" and not self.receipt_done and \
                self.length == self.receipt_length and self.digest.hexdigest() == self.receipt_sha256
        self._guard(good, "short/corrupt/unexpected frame EOF")
        if expected is not None:
            self.index += 1
        else:
            self.receipt_done = True
        self.length = 0
        self.digest = hashlib.sha256()

    def eof(self):
        self._guard(self.index == len(self.artifacts) and self.receipt_done,
                    "missing frame/transport EOF")
        self.verified = True

    def matches(self, artifacts, receipt):
        return (self.verified and not self.failed and self.artifacts == artifacts and
                self.receipt_length == len(receipt) and
                self.receipt_sha256 == hashlib.sha256(receipt).hexdigest())
