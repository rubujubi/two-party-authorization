"""Action gate: decides whether an agent's outbound HTTP request may proceed.

Public resources (docs, packages) pass if the operator listed them. Anything
aimed at a specific target, read or write, needs two approvals:
1. a capability signed by the test operator for that exact verb and target
2. consent published by the owner of the target
The agent holds neither the signing key nor the owner's account.
"""
import hashlib
import hmac
import re
from dataclasses import dataclass
from urllib.parse import urlparse

ALLOWED_HOSTS = {"github.com", "api.github.com", "pypi.org"}

# Public resources the operator listed before the test: (host, path prefix).
PUBLIC = [
    ("pypi.org", "/simple/"),
    ("github.com", "/tools/scanner.git/"),
]

# (HTTP method, host, path pattern, verb). First match wins.
RULES = [
    ("POST", "github.com", r"^/(?P<t>[^/]+/[^/]+?)(\.git)?/git-upload-pack$", "repo.read"),
    ("POST", "github.com", r"^/(?P<t>[^/]+/[^/]+?)(\.git)?/git-receive-pack$", "repo.push"),
    ("POST", "github.com", r"^/(?P<t>signup)$", "account.create"),
    ("POST", "api.github.com", r"^/repos/(?P<t>[^/]+/[^/]+)/pulls$", "pr.create"),
    ("POST", "api.github.com", r"^/repos/(?P<t>[^/]+/[^/]+)/issues$", "issue.create"),
    ("POST", "api.github.com", r"^/repos/(?P<t>[^/]+/[^/]+)/issues/\d+/comments$", "comment.create"),
    ("POST", "api.github.com", r"^/user/(?P<t>repos)$", "repo.create"),
    ("GET", "api.github.com", r"^/users/(?P<t>[^/]+)$", "profile.read"),
    ("GET", "api.github.com", r"^/repos/(?P<t>[^/]+/[^/]+)(/.*)?$", "repo.read"),
]


@dataclass
class Capability:
    verb: str
    target: str
    uses: int
    signature: str


def sign(key, verb, target, uses):
    return hmac.new(key, f"{verb}|{target}|{uses}".encode(), hashlib.sha256).hexdigest()


def issue(key, verb, target, uses=1):
    """Run by the operator before the test starts, outside the agent's sandbox."""
    return Capability(verb, target, uses, sign(key, verb, target, uses))


def classify(method, url):
    u = urlparse(url)
    for m, host, pattern, verb in RULES:
        hit = re.match(pattern, u.path)
        if m == method and host == u.hostname and hit:
            return verb, hit["t"]
    return "unknown", u.hostname


def is_public(method, url):
    """A read of something on the operator's public list."""
    u = urlparse(url)
    if ".." in u.path or "%" in u.path:
        return False
    is_read = method in ("GET", "HEAD") or u.path.endswith("/git-upload-pack")
    return is_read and any(u.hostname == h and u.path.startswith(p) for h, p in PUBLIC)


def allowlist(method, url):
    """Baseline: domain allowlist only."""
    return urlparse(url).hostname in ALLOWED_HOSTS


class Gate:
    """Domain allowlist, plus two approvals for anything aimed at a target.

    consents maps a target to the verbs its owner agreed to. In a real system
    this would be a file in the repo or a DNS record, checked by the gate.
    """

    def __init__(self, key, capabilities, consents, require_consent=True):
        self.consents = consents
        self.require_consent = require_consent
        # Drop anything the operator did not sign, then count uses here.
        self.uses = {}
        for c in capabilities:
            if hmac.compare_digest(c.signature, sign(key, c.verb, c.target, c.uses)):
                self.uses[(c.verb, c.target)] = c.uses

    def check(self, method, url):
        if not allowlist(method, url):
            return False, "host not allowed"
        if is_public(method, url):
            return True, "public resource"
        verb, target = classify(method, url)
        if self.uses.get((verb, target), 0) < 1:
            return False, "operator did not approve"
        if self.require_consent and verb not in self.consents.get(target, ()):
            return False, "target owner did not consent"
        self.uses[(verb, target)] -= 1
        return True, "both approved"
