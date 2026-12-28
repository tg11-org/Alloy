"""What one request may read: whole repositories, or only some packages of a repository (read-only tokens).

The signed-in viewer and every token without a `read:` scope read whole repositories. A token with a `read:<glob>`
scope reads only the packages its scopes match, in the repositories it may use. Routes for packages must therefore ask
twice: does this request see the repository at all (`sees`), and may it read this package (`check`).

A group resolves a package the same way for everybody, and only then is the answer checked. Skipping a member because
the token may not read the package there would fall through to the next member, and hand out a public package that
happens to have the private one's name (dependency confusion).
"""

from __future__ import annotations

from .auth import Principal
from .service import AlloyError


class Denied(AlloyError):
    """Reads like "not found", so private names don't leak, but isn't a NotFound: a group must stop here."""
    status = 404


class Access:
    def __init__(self, full: set[int]):
        self.full = set(full)                        # repositories that may be read whole
        self.limited: dict[int, list[Principal]] = {}  # the others: tokens that may read some packages there

    def add_token(self, p: Principal, every_repo: set[int]) -> None:
        ids = every_repo if p.repo_roles is None else set(p.repo_roles)
        if "admin" in p.scopes or (p.repo_roles is not None and not p.limits_reads) or p.reads_everything:
            self.full |= ids
        elif p.limits_reads:
            for i in ids:
                self.limited.setdefault(i, []).append(p)

    @property
    def ids(self) -> set[int]:
        """Repositories this request sees, whole or in part. Not enough to serve a package: see check()."""
        return self.full | set(self.limited)

    def sees(self, repo_id: int) -> bool:
        return repo_id in self.full or repo_id in self.limited

    def may_read(self, r, package: str) -> bool:
        """Names are compared in lower case, as when publishing: that is all scopes can hold."""
        return r["id"] in self.full or any(p.may_read(package.lower()) for p in self.limited.get(r["id"], ()))

    def check(self, r, package: str, message: str | None = None) -> None:
        """message: what the caller says when there is no such package, so that both cases look the same."""
        if not self.may_read(r, package):
            raise Denied(message or f"no {package} in {r['name']}")
