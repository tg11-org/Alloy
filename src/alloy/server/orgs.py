"""Organizations, and the admin actions on users and repositories that the admin panel and CLI share.

An organization is a small group of people that owns repositories together, like a GitHub or GitLab org:

* owner       manages the organization (members, roles, visibility of its repositories) and is an
              admin of every repository it owns
* maintainer  may publish and promote in every repository it owns (write)
* member      may see every repository it owns, private ones included (read)

A repository is owned by one user (`owner_id`) or one organization (`org_id`), never both. People
can still be added to a single repository with `repository_members`; the higher of the two roles wins.
"""

from __future__ import annotations

import json
import re

from .. import metadata as md
from .service import AlloyError, Conflict, Forbidden, NotFound

ORG_ROLES = ("owner", "maintainer", "member")
REPO_ROLES = ("read", "write", "admin")
ORG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,38}$")
# What an organization role grants in the organization's repositories.
ORG_TO_REPO = {"owner": "admin", "maintainer": "write", "member": "read"}
_RANK = {"read": 1, "write": 2, "admin": 3, "owner": 4}


def stronger(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if _RANK[a] >= _RANK[b] else b


def _audit(conn, actor: str, action: str, target: str, detail: dict, ip: str | None = None) -> None:
    conn.execute("INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?,?,?,?,?,?)",
                 (md.iso(md.utcnow()), actor, action, target, json.dumps(detail, sort_keys=True), ip))


# --- lookups ---------------------------------------------------------------------------------------
def org_row(conn, name: str):
    r = conn.execute("SELECT * FROM organizations WHERE name=?", (name,)).fetchone()
    if r is None:
        raise NotFound(f"no organization {name}")
    return r


def user_row(conn, username: str):
    rows = conn.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchall()
    if not rows:
        raise NotFound(f"no user {username!r}: they need to sign in to Alloy once first")
    if len(rows) > 1:
        raise Conflict(f"more than one user is called {username!r}")
    return rows[0]


def org_role(conn, org_id: int, user_id: int) -> str | None:
    r = conn.execute("SELECT role FROM organization_members WHERE org_id=? AND user_id=?",
                     (org_id, user_id)).fetchone()
    return r["role"] if r else None


def user_orgs(conn, user_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT o.*, m.role FROM organization_members m JOIN organizations o ON o.id=m.org_id"
        " WHERE m.user_id=? ORDER BY o.name", (user_id,))]


def members(conn, org_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT u.id, u.username, u.display_name, u.email, u.disabled, m.role, m.added"
        " FROM organization_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=?"
        " ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'maintainer' THEN 1 ELSE 2 END, u.username", (org_id,))]


def repo_role(conn, user, repo_row) -> str | None:
    """This user's role in this repository: owner, admin, write, read or None. `user` has .id and .is_admin."""
    if user is None:
        return None
    if user.is_admin:
        return "admin"
    if repo_row["owner_id"] == user.id:
        return "owner"
    role = None
    m = conn.execute("SELECT role FROM repository_members WHERE repository_id=? AND user_id=?",
                     (repo_row["id"], user.id)).fetchone()
    if m:
        role = m["role"]
    if repo_row["org_id"] is not None:
        o = org_role(conn, repo_row["org_id"], user.id)
        if o:
            role = stronger(role, ORG_TO_REPO[o])
    return role


def can_manage_org(conn, user, org) -> bool:
    return user is not None and (user.is_admin or org_role(conn, org["id"], user.id) == "owner")


# --- organizations ---------------------------------------------------------------------------------
def create_org(conn, name: str, display_name: str = "", description: str = "", owner: str | None = None,
               actor: str = "cli", ip: str | None = None) -> int:
    name = (name or "").strip().lower()
    if not ORG_NAME_RE.match(name):
        raise AlloyError("organization name: lower-case letters, digits, . _ - (up to 39, starting with a letter or digit)")
    if conn.execute("SELECT 1 FROM organizations WHERE name=?", (name,)).fetchone():
        raise Conflict(f"organization {name} exists")
    owner_row = user_row(conn, owner) if owner else None
    now = md.iso(md.utcnow())
    oid = conn.execute("INSERT INTO organizations (name, display_name, description, created) VALUES (?,?,?,?)",
                       (name, (display_name or "").strip()[:100], (description or "").strip()[:500], now)).lastrowid
    if owner_row is not None:
        conn.execute("INSERT INTO organization_members (org_id, user_id, role, added) VALUES (?,?,?,?)",
                     (oid, owner_row["id"], "owner", now))
    _audit(conn, actor, "org.create", name, {"owner": owner} if owner else {}, ip)
    return oid


def update_org(conn, org, display_name: str, description: str, actor: str, ip: str | None = None) -> None:
    conn.execute("UPDATE organizations SET display_name=?, description=? WHERE id=?",
                 ((display_name or "").strip()[:100], (description or "").strip()[:500], org["id"]))
    _audit(conn, actor, "org.update", org["name"], {}, ip)


def delete_org(conn, org, actor: str, ip: str | None = None) -> None:
    n = conn.execute("SELECT count(*) FROM repositories WHERE org_id=?", (org["id"],)).fetchone()[0]
    if n:
        raise Conflict(f"{org['name']} still owns {n} repositor{'y' if n == 1 else 'ies'}; give them a new owner first")
    conn.execute("DELETE FROM organizations WHERE id=?", (org["id"],))
    _audit(conn, actor, "org.delete", org["name"], {}, ip)


def set_member(conn, org, username: str, role: str, actor: str, ip: str | None = None) -> None:
    """Add someone, change their role, or remove them (role 'remove'). An org always keeps an owner."""
    if role not in ORG_ROLES + ("remove",):
        raise AlloyError(f"role must be one of {', '.join(ORG_ROLES)} or remove")
    u = user_row(conn, username)
    current = org_role(conn, org["id"], u["id"])
    if current == "owner" and role != "owner":
        owners = conn.execute("SELECT count(*) FROM organization_members WHERE org_id=? AND role='owner'",
                              (org["id"],)).fetchone()[0]
        if owners <= 1:
            raise Conflict(f"{u['username']} is the last owner of {org['name']}; make someone else owner first")
    if role == "remove":
        if current is None:
            raise NotFound(f"{u['username']} is not in {org['name']}")
        conn.execute("DELETE FROM organization_members WHERE org_id=? AND user_id=?", (org["id"], u["id"]))
    else:
        conn.execute("INSERT INTO organization_members (org_id, user_id, role, added) VALUES (?,?,?,?)"
                     " ON CONFLICT(org_id, user_id) DO UPDATE SET role=excluded.role",
                     (org["id"], u["id"], role, md.iso(md.utcnow())))
    _audit(conn, actor, "org.member", org["name"], {"user": u["username"], "role": role}, ip)


# --- users -----------------------------------------------------------------------------------------
def set_user_flags(conn, user_id: int, admin: bool | None = None, disabled: bool | None = None,
                   actor: str = "cli", ip: str | None = None, acting_user_id: int | None = None) -> dict:
    u = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if u is None:
        raise NotFound("no such user")
    if acting_user_id == user_id and (admin is False or disabled is True):
        raise Forbidden("you can't take away your own admin or disable yourself (another admin, or the CLI, can)")
    detail = {}
    if admin is not None and bool(u["is_admin"]) != admin:
        conn.execute("UPDATE users SET is_admin=? WHERE id=?", (int(admin), user_id))
        detail["admin"] = "on" if admin else "off"
    if disabled is not None and bool(u["disabled"]) != disabled:
        conn.execute("UPDATE users SET disabled=? WHERE id=?", (int(disabled), user_id))
        if disabled:
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        detail["disabled"] = "on" if disabled else "off"
    if detail:
        _audit(conn, actor, "user.update", u["username"], detail, ip)
    return detail


def end_sessions(conn, user_id: int, actor: str, ip: str | None = None) -> int:
    u = conn.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
    if u is None:
        raise NotFound("no such user")
    n = conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,)).rowcount
    _audit(conn, actor, "user.sign_out", u["username"], {"sessions": n}, ip)
    return n


# --- repositories ----------------------------------------------------------------------------------
def set_repo_owner(conn, repo_row, owner: str, actor: str, ip: str | None = None) -> str:
    """owner: '' or '-' for nobody, 'user:NAME' / plain NAME for a user, 'org:NAME' for an organization."""
    owner = (owner or "").strip()
    if owner in ("", "-", "none"):
        conn.execute("UPDATE repositories SET owner_id=NULL, org_id=NULL WHERE id=?", (repo_row["id"],))
        label = "-"
    elif owner.startswith("org:"):
        o = org_row(conn, owner[4:])
        conn.execute("UPDATE repositories SET owner_id=NULL, org_id=? WHERE id=?", (o["id"], repo_row["id"]))
        label = f"org:{o['name']}"
    else:
        u = user_row(conn, owner.removeprefix("user:"))
        conn.execute("UPDATE repositories SET owner_id=?, org_id=NULL WHERE id=?", (u["id"], repo_row["id"]))
        label = f"user:{u['username']}"
    _audit(conn, actor, "repository.update", repo_row["name"], {"owner": label}, ip)
    return label


def set_repo_visibility(conn, repo_row, visibility: str, actor: str, ip: str | None = None) -> None:
    if visibility not in ("public", "private"):
        raise AlloyError("visibility is public or private")
    conn.execute("UPDATE repositories SET visibility=? WHERE id=?", (visibility, repo_row["id"]))
    _audit(conn, actor, "repository.update", repo_row["name"], {"visibility": visibility}, ip)


def set_repo_member(conn, repo_row, username: str, role: str, actor: str, ip: str | None = None) -> None:
    if role not in REPO_ROLES + ("remove",):
        raise AlloyError("role must be read, write, admin or remove")
    u = user_row(conn, username)
    if role == "remove":
        conn.execute("DELETE FROM repository_members WHERE repository_id=? AND user_id=?", (repo_row["id"], u["id"]))
    else:
        conn.execute("INSERT INTO repository_members (repository_id, user_id, role) VALUES (?,?,?)"
                     " ON CONFLICT(repository_id, user_id) DO UPDATE SET role=excluded.role",
                     (repo_row["id"], u["id"], role))
    _audit(conn, actor, "repository.member", repo_row["name"], {"user": u["username"], "role": role}, ip)


def owner_label(conn, repo_row) -> str:
    if repo_row["org_id"] is not None:
        o = conn.execute("SELECT name FROM organizations WHERE id=?", (repo_row["org_id"],)).fetchone()
        return f"org:{o['name']}" if o else "-"
    if repo_row["owner_id"] is not None:
        u = conn.execute("SELECT username FROM users WHERE id=?", (repo_row["owner_id"],)).fetchone()
        return f"user:{u['username']}" if u else "-"
    return "-"
