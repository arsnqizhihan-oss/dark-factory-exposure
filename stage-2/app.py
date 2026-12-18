#!/usr/bin/env python3
"""Exposure service, stage 2.

Python 3.12 standard library only. State is held in memory and every
committed transaction is appended (and fsynced) to an event journal in
DATA_DIR before its response is sent, so state survives a kill -9 restart.
The journal is replayed at startup before the HTTP server accepts requests.
"""

import bisect
import copy
import functools
import hashlib
import heapq
import itertools
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

# --------------------------------------------------------------------------
# Validation primitives
# --------------------------------------------------------------------------

PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$"
)
LIMIT_RE = re.compile(r"^[0-9]+$")


def is_int(value):
    return type(value) is int


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
_NUM = r"(?:0|[1-9][0-9]{0,8})"
WREN_RE = re.compile(
    r"^(" + _NUM + r")\.(" + _NUM + r")\.(" + _NUM + r")"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$")
HERON_RE = re.compile(
    r"^(?:(" + _NUM + r")!)?(" + _NUM + r"(?:\." + _NUM + r"){0,4})"
    r"(?:(a|b|rc)(" + _NUM + r")|\.(post|dev)(" + _NUM + r"))?$")
NUMBER_RE = re.compile(r"^" + _NUM + r"$")
CRANE_PART_RE = re.compile(r"^[0-9A-Za-z.+~]+$")
DIGIT_RUN_RE = re.compile(r"[0-9]+")


def valid_ecosystem(value):
    return value in ECOSYSTEMS


def pkg_key(ecosystem, package):
    return ecosystem + "/" + package


def split_pkg_key(composite):
    ecosystem, _, package = composite.partition("/")
    return ecosystem, package


@functools.lru_cache(maxsize=16384)
def _parse_version_str(value):
    m = VERSION_RE.match(value)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_version(value):
    """Plain-ecosystem version tuple, or None (kept for stage-1 import)."""
    if not isinstance(value, str):
        return None
    return _parse_version_str(value)


def _wren_key(text):
    m = WREN_RE.match(text)
    if not m:
        return None
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return (core, 1, ())
    ids = []
    for ident in pre.split("."):
        if ident.isdigit():
            if not NUMBER_RE.match(ident):
                return None
            # Numeric identifiers are newer than alphanumeric ones.
            ids.append((1, int(ident), ""))
        else:
            ids.append((0, 0, ident))
    return (core, 0, tuple(ids))


def _heron_key(text):
    m = HERON_RE.match(text)
    if not m:
        return None
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    release = [int(x) for x in m.group(2).split(".")]
    release += [0] * (5 - len(release))
    if m.group(3) is not None:
        rank = {"a": 1, "b": 2, "rc": 3}[m.group(3)]
        number = int(m.group(4))
    elif m.group(5) is not None:
        rank = 5 if m.group(5) == "post" else 0
        number = int(m.group(6))
    else:
        rank, number = 4, 0
    return (epoch, tuple(release), rank, number)


def _crane_part_key(part):
    pairs = []
    i, n = 0, len(part)
    while i < n:
        j = i
        while j < n and not part[j].isdigit():
            j += 1
        run = part[i:j]
        encoded = tuple(
            0 if c == "~" else 200 if c == "." else 201 if c == "+"
            else 2 + ord(c) for c in run) + (1,)
        k = j
        while k < n and part[k].isdigit():
            k += 1
        digit = int(part[j:k]) if k > j else 0
        pairs.append((encoded, digit))
        i = k
    # Padding pair: an exhausted part compares as empty runs, so
    # "1.0~" < "1.0" and "1" < "1a" while "1.2a" == "1.2a0".
    pairs.append(((1,), 0))
    return tuple(pairs)


def _crane_key(text):
    if text.count(":") > 1 or text.count("-") > 1:
        return None
    epoch = 0
    rest = text
    if ":" in text:
        epoch_text, rest = text.split(":", 1)
        if not NUMBER_RE.match(epoch_text):
            return None
        epoch = int(epoch_text)
    if "-" in rest:
        upstream, revision = rest.split("-", 1)
    else:
        upstream, revision = rest, "0"
    if not upstream or not revision:
        return None
    if not upstream[0].isdigit():
        return None
    for part in (upstream, revision):
        if not CRANE_PART_RE.match(part):
            return None
        for run in DIGIT_RUN_RE.findall(part):
            if len(run) > 9:
                return None
    return (epoch, _crane_part_key(upstream), _crane_part_key(revision))


@functools.lru_cache(maxsize=32768)
def _parse_version_key_str(ecosystem, text):
    if ecosystem == "plain":
        return _parse_version_str(text)
    if ecosystem == "wren":
        return _wren_key(text)
    if ecosystem == "heron":
        return _heron_key(text)
    return _crane_key(text)


def parse_version_key(ecosystem, value):
    """Canonical comparable key for a version, or None if invalid for the
    ecosystem (including text longer than 64 characters). Two versions
    are the same version exactly when their keys are equal."""
    if ecosystem not in ECOSYSTEMS:
        return None
    if not isinstance(value, str) or len(value) > 64:
        return None
    return _parse_version_key_str(ecosystem, value)


def valid_package(value):
    return isinstance(value, str) and PACKAGE_RE.match(value) is not None


def valid_id(value):
    return isinstance(value, str) and ID_RE.match(value) is not None


def valid_token(value):
    return isinstance(value, str) and len(value) > 0


def valid_day(value):
    return is_int(value) and value >= 0


def valid_windows(value):
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(is_int(w) and 0 <= w <= 6 for w in value)
        and len(set(value)) == len(value)
    )


def valid_criticality(value):
    return is_int(value) and 1 <= value <= 5


def valid_ranges(value, ecosystem="plain"):
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        return False
    for r in value:
        if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
            return False
        intro, fixed = r["introduced"], r["fixed"]
        intro_t = parse_version_key(ecosystem, intro) \
            if intro is not None else None
        fixed_t = parse_version_key(ecosystem, fixed) \
            if fixed is not None else None
        if intro is not None and intro_t is None:
            return False
        if fixed is not None and fixed_t is None:
            return False
        if intro_t is not None and fixed_t is not None and not intro_t < fixed_t:
            return False
    return True


def version_in_ranges(version_key, ranges, ecosystem="plain"):
    for r in ranges:
        intro, fixed = r["introduced"], r["fixed"]
        if intro is not None and \
                version_key < parse_version_key(ecosystem, intro):
            continue
        if fixed is not None and \
                not version_key < parse_version_key(ecosystem, fixed):
            continue
        return True
    return False


def fix_by_tier(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def normalize_path(raw_path):
    """Canonical form of a request path: each segment percent-decoded,
    exactly as routing sees it. Idempotency records store and compare this
    form, so /deployments/%64%31/scans is the same path as
    /deployments/d1/scans."""
    return "/" + "/".join(unquote(s) for s in raw_path.split("/")[1:])


def err(status, code, message):
    return status, {"error": {"code": code, "message": message}}


def validation_error(message="validation failed"):
    return err(422, "validation_failed", message)


# --------------------------------------------------------------------------
# State
# --------------------------------------------------------------------------

def empty_state():
    return {
        "highest_day": 0,
        "teams": {},            # team_id -> current token
        "deployments": {},      # deployment_id -> record
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "token_history": [],    # every token ever held, in order
        "releases": {},         # "ecosystem/package" -> {version: day}
        "yanked": {},           # "ecosystem/package" -> {version: day}
        "freezes": [],          # [{deployment_id, from, until, day}]
        "advisories": {},       # advisory_id -> record
        "open_exposures": {},   # "dep\x00adv" -> {deployment_id, advisory_id, opened_day, fix_by}
        "closed_exposures": [], # history, for export fidelity
        "plans": {},            # str(day) -> plan
        "idempotency": {},      # scope -> {key: {path, body, status, response}}
        "scan_history": [],
        "change_history": [],
        "token_events": [],
    }


def exposure_key(deployment_id, advisory_id):
    return deployment_id + "\x00" + advisory_id


class Service:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.journal_path = os.path.join(data_dir, "journal.log")
        self.lock = threading.Lock()
        self.state = empty_state()
        self.adv_by_package = {}   # composite -> set(advisory_id)
        self.dep_by_package = {}   # composite -> set(deployment_id)
        self.release_index = {}    # (composite, version_key) -> released text
        self.freeze_by_dep = {}    # deployment_id -> [(from, until)]
        os.makedirs(data_dir, exist_ok=True)
        self._replay()

    # -- persistence -------------------------------------------------------

    def _rebuild_indexes(self):
        self.adv_by_package = {}
        for aid, adv in self.state["advisories"].items():
            composite = pkg_key(adv.get("ecosystem", "plain"), adv["package"])
            self.adv_by_package.setdefault(composite, set()).add(aid)
        self.dep_by_package = {}
        for did, dep in self.state["deployments"].items():
            for composite in dep["packages"]:
                self.dep_by_package.setdefault(composite, set()).add(did)
        self.release_index = {}
        for composite, versions in self.state["releases"].items():
            ecosystem, _package = split_pkg_key(composite)
            for text in versions:
                key = parse_version_key(ecosystem, text)
                if key is not None:
                    self.release_index[(composite, key)] = text
        self.freeze_by_dep = {}
        for freeze in self.state.get("freezes", []):
            self.freeze_by_dep.setdefault(
                freeze["deployment_id"], []).append(
                    (freeze["from"], freeze["until"]))

    def find_release(self, ecosystem, package, text):
        """Released text of the same version, or None."""
        key = parse_version_key(ecosystem, text)
        if key is None:
            return None
        return self.release_index.get((pkg_key(ecosystem, package), key))

    def is_frozen(self, deployment_id, day):
        for start, until in self.freeze_by_dep.get(deployment_id, ()):
            if start <= day <= until:
                return True
        return False

    def _replay(self):
        self.state = empty_state()
        self._rebuild_indexes()
        if not os.path.exists(self.journal_path):
            return
        good_len = 0
        torn = False
        with open(self.journal_path, "rb") as fh:
            while True:
                line = fh.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    torn = True
                    break
                try:
                    event = json.loads(line.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    torn = True
                    break
                self._apply(event)
                good_len += len(line)
        if torn:
            # The torn tail's response was never sent; drop it so future
            # appends start on a clean line boundary.
            with open(self.journal_path, "r+b") as fh:
                fh.truncate(good_len)
                fh.flush()
                os.fsync(fh.fileno())

    def _append_journal(self, event):
        line = (json.dumps(event, ensure_ascii=False,
                           separators=(",", ":")) + "\n").encode("utf-8")
        existed = os.path.exists(self.journal_path)
        with open(self.journal_path, "ab") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        if not existed:
            dir_fd = os.open(self.data_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)

    def commit(self, event):
        """Journal an already-applied event before responding.

        On I/O failure the in-memory state is rebuilt from the journal so it
        never diverges from what is durable.
        """
        try:
            self._append_journal(event)
            return True
        except OSError:
            try:
                self._replay()
            except OSError:
                pass
            return False

    # -- event application (live path and replay share this) ---------------

    def _apply(self, event):
        kind = event["type"]
        st = self.state
        if kind == "replace":
            state = copy.deepcopy(event["state"])
            if "yanked" not in state or "freezes" not in state:
                # A stage-1 journal in the data directory: migrate so the
                # service keeps running instead of crashing on replay.
                state = migrate_stage1_state(state)
            self.state = state
            self._rebuild_indexes()
            st = self.state
        elif kind == "release":
            ecosystem = event.get("ecosystem", "plain")
            composite = pkg_key(ecosystem, event["package"])
            st["releases"].setdefault(composite, {})[event["version"]] = \
                event["day"]
            key = parse_version_key(ecosystem, event["version"])
            if key is not None:
                self.release_index[(composite, key)] = event["version"]
        elif kind == "yank":
            ecosystem = event.get("ecosystem", "plain")
            composite = pkg_key(ecosystem, event["package"])
            st["yanked"].setdefault(composite, {})[event["version"]] = \
                event["day"]
        elif kind == "freeze":
            freeze = {"deployment_id": event["deployment_id"],
                      "from": event["from"], "until": event["until"],
                      "day": event["day"]}
            st["freezes"].append(freeze)
            self.freeze_by_dep.setdefault(
                event["deployment_id"], []).append(
                    (event["from"], event["until"]))
        elif kind == "advisory":
            adv = copy.deepcopy(event["advisory"])
            adv.setdefault("ecosystem", "plain")
            st["advisories"][adv["advisory_id"]] = adv
            composite = pkg_key(adv["ecosystem"], adv["package"])
            self.adv_by_package.setdefault(composite, set()).add(
                adv["advisory_id"])
            for did in sorted(self.dep_by_package.get(composite, ())):
                dep = st["deployments"][did]
                version = dep["packages"].get(composite)
                if version is not None and version_in_ranges(
                        parse_version_key(adv["ecosystem"], version),
                        adv["ranges"], adv["ecosystem"]):
                    self._open_exposure(did, adv, adv["published_day"])
        elif kind == "exploited":
            st["advisories"][event["advisory_id"]]["exploited_day"] = event["day"]
        elif kind == "scan":
            self._apply_scan(event)
        elif kind == "change":
            dep = st["deployments"][event["deployment_id"]]
            if "criticality" in event:
                dep["criticality"] = event["criticality"]
            if "windows" in event:
                dep["windows"] = list(event["windows"])
            st["change_history"].append({
                "deployment_id": event["deployment_id"], "day": event["day"],
                "criticality": event.get("criticality"),
                "windows": event.get("windows"),
            })
        elif kind == "tokens":
            if event["kind"] == "team":
                st["teams"][event["target"]] = event["token"]
            elif event["kind"] == "feed":
                st["feed_token"] = event["token"]
            elif event["kind"] == "scanner":
                st["scanner_token"] = event["token"]
            if event["token"] not in st["token_history"]:
                st["token_history"].append(event["token"])
            st["token_events"].append({
                "kind": event["kind"], "target": event["target"],
                "token": event["token"], "day": event["day"],
            })
        elif kind == "plan":
            plan = copy.deepcopy(event["plan"])
            for upgrade in plan.get("upgrades", []):
                upgrade.setdefault("ecosystem", "plain")
            st["plans"][str(plan["day"])] = plan
        elif kind == "idem_only":
            pass
        else:  # pragma: no cover - journal is our own
            raise ValueError("unknown event type %r" % (kind,))
        if "success_day" in event:
            if event["success_day"] > st["highest_day"]:
                st["highest_day"] = event["success_day"]
        idem = event.get("idem")
        if idem:
            st["idempotency"].setdefault(idem["scope"], {})[idem["key"]] = \
                copy.deepcopy(idem["record"])

    def _open_exposure(self, deployment_id, adv, opened_day):
        key = exposure_key(deployment_id, adv["advisory_id"])
        if key not in self.state["open_exposures"]:
            self.state["open_exposures"][key] = {
                "deployment_id": deployment_id,
                "advisory_id": adv["advisory_id"],
                "opened_day": opened_day,
                "fix_by": opened_day + fix_by_tier(adv["severity"]),
            }

    def _apply_scan(self, event):
        st = self.state
        did = event["deployment_id"]
        dep = st["deployments"][did]
        old = dep["packages"]
        entries = []
        for entry in event["packages"]:
            entries.append({
                "ecosystem": entry.get("ecosystem", "plain"),
                "package": entry["package"],
                "version": entry["version"],
            })
        new = {pkg_key(e["ecosystem"], e["package"]): e["version"]
               for e in entries}
        for composite in sorted(set(old) | set(new)):
            ecosystem, package = split_pkg_key(composite)
            for aid in sorted(self.adv_by_package.get(composite, ())):
                adv = st["advisories"][aid]
                holds = composite in new and version_in_ranges(
                    parse_version_key(ecosystem, new[composite]),
                    adv["ranges"], ecosystem)
                key = exposure_key(did, aid)
                if holds:
                    self._open_exposure(did, adv, event["day"])
                elif key in st["open_exposures"]:
                    opened = st["open_exposures"].pop(key)
                    st["closed_exposures"].append({
                        "deployment_id": did, "advisory_id": aid,
                        "ecosystem": ecosystem, "package": package,
                        "opened_day": opened["opened_day"],
                        "fix_by": opened["fix_by"],
                        "closed_day": event["day"],
                    })
        for composite in set(old) - set(new):
            members = self.dep_by_package.get(composite)
            if members:
                members.discard(did)
        for composite in set(new) - set(old):
            self.dep_by_package.setdefault(composite, set()).add(did)
        dep["packages"] = new
        dep["last_scan_day"] = event["day"]
        st["scan_history"].append({
            "deployment_id": did, "day": event["day"],
            "packages": copy.deepcopy(entries),
        })

    # -- records ------------------------------------------------------------

    def deployment_record(self, deployment_id):
        dep = self.state["deployments"][deployment_id]
        return {
            "deployment_id": deployment_id,
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": [
                {"ecosystem": ecosystem, "package": package,
                 "version": dep["packages"][composite]}
                for composite in sorted(
                    dep["packages"],
                    key=lambda c: split_pkg_key(c))
                for ecosystem, package in [split_pkg_key(composite)]],
            "last_scan_day": dep["last_scan_day"],
        }

    def advisory_record(self, advisory_id):
        adv = self.state["advisories"][advisory_id]
        return {
            "advisory_id": advisory_id,
            "ecosystem": adv.get("ecosystem", "plain"),
            "package": adv["package"],
            "ranges": copy.deepcopy(adv["ranges"]),
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def exposure_record(self, opened):
        st = self.state
        adv = st["advisories"][opened["advisory_id"]]
        dep = st["deployments"][opened["deployment_id"]]
        ecosystem = adv.get("ecosystem", "plain")
        return {
            "deployment_id": opened["deployment_id"],
            "advisory_id": opened["advisory_id"],
            "ecosystem": ecosystem,
            "package": adv["package"],
            "version": dep["packages"][pkg_key(ecosystem, adv["package"])],
            "opened_day": opened["opened_day"],
            "fix_by": opened["fix_by"],
            "exploited": adv["exploited_day"] is not None,
            "overdue": st["highest_day"] > opened["fix_by"],
        }

    # -- auth ----------------------------------------------------------------

    def caller_for_token(self, token):
        """Return (kind, team_id_or_None) or None for an unknown token."""
        st = self.state
        if token == st["ops_token"] and token is not None:
            return ("ops", None)
        if token == st["feed_token"] and token is not None:
            return ("feed", None)
        if token == st["scanner_token"] and token is not None:
            return ("scanner", None)
        for team_id, team_token in st["teams"].items():
            if token == team_token:
                return ("team", team_id)
        return None


# --------------------------------------------------------------------------
# Planner: marginal avoidable loss (better than the spec's starting policy)
# --------------------------------------------------------------------------

def weight_sum(criticality, severity, exploited_day, fix_by, start, horizon):
    """Sum of daily weights over [start, start+horizon), exact integers."""
    if horizon <= 0:
        return 0
    end = start + horizon
    points = {start, end}
    if exploited_day is not None and start < exploited_day < end:
        points.add(exploited_day)
    overdue_from = fix_by + 1
    if start < overdue_from < end:
        points.add(overdue_from)
    ordered = sorted(points)
    total = 0
    for a, b in zip(ordered, ordered[1:]):
        factor = 1
        if exploited_day is not None and exploited_day <= a:
            factor *= 10
        if a > fix_by:
            factor *= 5
        total += criticality * severity * factor * (b - a)
    return total


def scaled_weight_sum(criticality, adv, fix_by, start, horizon):
    """weight_sum x1000, with a bounded likelihood uplift for advisories not
    yet flagged exploited (likelihood is absent from the loss formula; it
    can only predict a future exploited flag)."""
    base = weight_sum(criticality, adv["severity"], adv["exploited_day"],
                      fix_by, start, horizon)
    if adv["exploited_day"] is None:
        return base * (1000 + 2 * adv["likelihood"])
    return base * 1000


class _PackagePlanData:
    """Per-package precomputation shared by every (deployment, package)
    pair in one plan request.

    Releases are sorted once; each advisory's ranges become merged
    release-index intervals, so "version inside advisory" is interval
    membership instead of repeated range/version parsing.  For every
    release index t we precompute, via difference arrays:

    - inside_count[t]: how many advisories contain t (clean iff 0);
    - residual_base[t]: sum over advisories containing t of their
      newly-entered residual weight (criticality factored out);
    - penalty_gap[t]: sum over advisories containing t of their
      newly-entered penalty at horizon gap / long horizon (see
      new_values), again with criticality factored out.

    Representative target indices are the releases that are the smallest
    at/after some range boundary or the largest before some boundary,
    plus the newest release.  For a given current version the candidate
    set {first newer} u {representatives newer than current} is exactly
    the representative set a per-pair boundary scan would produce.
    """

    __slots__ = ("day", "ecosystem", "package", "composite",
                 "release_tuples", "release_strs", "advisories",
                 "inside_count", "residual_base", "representatives",
                 "_penalty_by_gap", "_new_values", "_close_values")

    def __init__(self, service, ecosystem, package, day):
        st = service.state
        self.day = day
        self.ecosystem = ecosystem
        self.package = package
        self.composite = pkg_key(ecosystem, package)
        # Yanked releases are never plan targets, so they are left out
        # of the candidate index space entirely.
        yanked = st["yanked"].get(self.composite, {})
        releases = sorted(
            (parse_version_key(ecosystem, v), v)
            for v in st["releases"].get(self.composite, {})
            if v not in yanked)
        self.release_tuples = [t for (t, _v) in releases]
        self.release_strs = [v for (_t, v) in releases]
        n = len(releases)
        self.advisories = {}
        count_diff = [0] * (n + 1)
        residual_diff = [0] * (n + 1)
        boundaries = set()
        for aid in service.adv_by_package.get(self.composite, ()):
            adv = st["advisories"][aid]
            intervals = []
            for r in adv["ranges"]:
                intro = parse_version_key(ecosystem, r["introduced"]) \
                    if r["introduced"] is not None else None
                fixed = parse_version_key(ecosystem, r["fixed"]) \
                    if r["fixed"] is not None else None
                if intro is not None:
                    boundaries.add(intro)
                if fixed is not None:
                    boundaries.add(fixed)
                s = bisect.bisect_left(self.release_tuples, intro) \
                    if intro is not None else 0
                e = bisect.bisect_left(self.release_tuples, fixed) \
                    if fixed is not None else n
                if s < e:
                    intervals.append((s, e))
            # Merge overlapping/duplicate ranges: membership is a set.
            merged = []
            for s, e in sorted(intervals):
                if merged and s <= merged[-1][1]:
                    if e > merged[-1][1]:
                        merged[-1] = (merged[-1][0], e)
                else:
                    merged.append((s, e))
            # switch = last release index outside this advisory (0 when
            # there is none, or only index 0).  A target t inside the
            # advisory can still be closed by a later release exactly
            # when t < switch: the last outside release's segment ends
            # at a representative candidate, so this matches checking
            # the representative set for a later outside version.  At
            # t >= switch the newly-entered penalty uses the long
            # horizon instead of the gap horizon.
            last_outside = -1
            prev_end = 0
            for s, e in merged:
                if s > prev_end:
                    last_outside = s - 1
                if e > prev_end:
                    prev_end = e
            if prev_end < n:
                last_outside = n - 1
            switch = last_outside if last_outside > 0 else 0
            residual_new = adv["severity"] * \
                (10 if adv["exploited_day"] is not None else 1)
            self.advisories[aid] = (merged, switch, residual_new, adv)
            for s, e in merged:
                count_diff[s] += 1
                count_diff[e] -= 1
                residual_diff[s] += residual_new
                residual_diff[e] -= residual_new
        self.inside_count = list(itertools.accumulate(count_diff))[:n]
        self.residual_base = list(itertools.accumulate(residual_diff))[:n]
        representatives = set()
        if n:
            representatives.add(n - 1)
        for bound in boundaries:
            idx = bisect.bisect_left(self.release_tuples, bound)
            if idx < n:
                representatives.add(idx)
            if idx > 0:
                representatives.add(idx - 1)
        self.representatives = sorted(representatives)
        self._penalty_by_gap = {}
        self._new_values = {}
        self._close_values = {}

    def new_values(self, advisory_id, gap):
        """(penalty at gap horizon, extra for long horizon) for entering
        this advisory, criticality factored out."""
        cache_key = (advisory_id, gap)
        cached = self._new_values.get(cache_key)
        if cached is not None:
            return cached
        adv = self.advisories[advisory_id][3]
        fix_by = self.day + fix_by_tier(adv["severity"])
        at_gap = scaled_weight_sum(1, adv, fix_by, self.day, gap)
        at_long = scaled_weight_sum(1, adv, fix_by, self.day, max(gap, 30))
        result = (at_gap, at_long - at_gap)
        self._new_values[cache_key] = result
        return result

    def close_value(self, advisory_id, fix_by, gap):
        """Benefit of closing an open exposure to this advisory with
        this fix-by day, criticality factored out."""
        cache_key = (advisory_id, fix_by, gap)
        cached = self._close_values.get(cache_key)
        if cached is None:
            adv = self.advisories[advisory_id][3]
            cached = scaled_weight_sum(1, adv, fix_by, self.day, gap)
            self._close_values[cache_key] = cached
        return cached

    def penalty(self, gap):
        """penalty[t] = sum of newly-entered penalties (gap or long
        horizon as applicable) over advisories containing release t."""
        cached = self._penalty_by_gap.get(gap)
        if cached is not None:
            return cached
        n = len(self.release_tuples)
        diff = [0] * (n + 1)
        for aid, (intervals, switch, _resid, _adv) in \
                self.advisories.items():
            at_gap, extra = self.new_values(aid, gap)
            for s, e in intervals:
                diff[s] += at_gap
                diff[e] -= at_gap
                if extra:
                    long_from = s if s > switch else switch
                    if long_from < e:
                        diff[long_from] += extra
                        diff[e] -= extra
        result = list(itertools.accumulate(diff))[:n]
        self._penalty_by_gap[gap] = result
        return result


def _target_options(data, current_version, gap, exposures, day, st):
    """Upgrade target options for one (deployment, package) pair.

    Returns a list of (version, version_key, benefit_per_criticality,
    today_weight_per_criticality, likelihood_sum, any_exploited,
    earliest_fix_by): the best-benefit target (the stage-1 choice),
    the newest closing target and the oldest closing target, deduped.
    The extra options let deployments coordinate on a shared-slot
    target. Empty when no newer released, non-yanked version closes an
    open exposure. Scoring is the marginal-avoidable-loss formula with
    criticality factored out (see the sweep decomposition):
    benefit = const_close - close_in(T) - penalty[T] + entered_in(T).
    """
    n = len(data.release_tuples)
    if n == 0:
        return []
    current_key = parse_version_key(data.ecosystem, current_version)
    first_newer = bisect.bisect_right(data.release_tuples, current_key)
    if first_newer >= n:
        return []
    representatives = data.representatives
    candidates = representatives[
        bisect.bisect_left(representatives, first_newer):]
    if not candidates or candidates[0] != first_newer:
        candidates = [first_newer] + candidates
    penalty = data.penalty(gap)
    residual_base = data.residual_base
    inside_count = data.inside_count

    events = []
    append_event = events.append
    const_close = 0
    for opened in exposures:
        aid = opened["advisory_id"]
        adv = st["advisories"][aid]
        info = data.advisories.get(aid)
        if info is None:
            const_close += scaled_weight_sum(
                1, adv, opened["fix_by"], day, gap)
            continue
        close_value = data.close_value(aid, opened["fix_by"], gap)
        const_close += close_value
        intervals, switch, residual_new, _adv = info
        residual_close = adv["severity"] * \
            (10 if adv["exploited_day"] is not None else 1) * \
            (5 if day > opened["fix_by"] else 1)
        residual_diff = residual_close - residual_new
        at_gap, extra = data.new_values(aid, gap)
        for s0, e0 in intervals:
            s = s0 if s0 > first_newer else first_newer
            if s >= e0:
                continue
            enter_penalty = at_gap + (extra if s >= switch else 0)
            append_event((s, close_value, enter_penalty, residual_diff, 1))
            if s < switch < e0:
                append_event((switch, 0, extra, 0, 0))
            leave_penalty = at_gap + (extra if switch < e0 else 0)
            append_event(
                (e0, -close_value, -leave_penalty, -residual_diff, -1))
    events.sort()

    total = len(exposures)
    close_in = entered_in = residual_in = count_in = 0
    event_idx = 0
    num_events = len(events)
    benefits = {}
    best_key = None
    best_idx = None
    release_tuples = data.release_tuples
    for t in candidates:
        while event_idx < num_events and events[event_idx][0] <= t:
            _at, d_close, d_entered, d_residual, d_count = events[event_idx]
            close_in += d_close
            entered_in += d_entered
            residual_in += d_residual
            count_in += d_count
            event_idx += 1
        if count_in >= total:
            continue  # closes no open exposure
        benefit = const_close - close_in - penalty[t] + entered_in
        benefits[t] = benefit
        residual = residual_base[t] + residual_in
        key = (benefit, 1 if inside_count[t] == 0 else 0,
               -residual, release_tuples[t])
        if best_key is None or key > best_key:
            best_key = key
            best_idx = t
    if best_key is None:
        return []

    chosen = []
    for idx in (best_idx, n - 1, min(benefits)):
        if idx in benefits and idx not in chosen:
            chosen.append(idx)
    options = []
    for idx in chosen:
        # Ranking statistics over the exposures this target closes;
        # today_weight is per unit criticality, the rest are shared.
        today_weight = 0
        likelihood_sum = 0
        any_exploited = 0
        earliest_fix_by = None
        for opened in exposures:
            intervals = data.advisories.get(opened["advisory_id"], ((),))[0]
            if any(s <= idx < e for (s, e) in intervals):
                continue
            adv = st["advisories"][opened["advisory_id"]]
            factor = 10 if adv["exploited_day"] is not None else 1
            if day > opened["fix_by"]:
                factor *= 5
            today_weight += adv["severity"] * factor
            likelihood_sum += adv["likelihood"]
            if adv["exploited_day"] is not None:
                any_exploited = 1
            if earliest_fix_by is None or opened["fix_by"] < earliest_fix_by:
                earliest_fix_by = opened["fix_by"]
        options.append((data.release_strs[idx], data.release_tuples[idx],
                        benefits[idx], today_weight, likelihood_sum,
                        any_exploited, earliest_fix_by))
    return options


def _next_eligible_gap(service, dep, deployment_id, day):
    """Days until the next day after `day` that is in the deployment's
    windows and not frozen, capped at 180. Jumps over freeze intervals
    instead of iterating day by day (a freeze may end arbitrarily far
    in the future)."""
    windows = dep["windows"]
    freezes = sorted(service.freeze_by_dep.get(deployment_id, ()))
    candidate = day + 1
    while candidate - day <= 180:
        candidate += min((w - candidate) % 7 for w in windows)
        if candidate - day > 180:
            break
        jump = None
        for start, until in freezes:
            if start <= candidate <= until:
                jump = until + 1
                break
            if start > candidate:
                break
        if jump is None:
            return candidate - day
        candidate = jump
    return 180


def compute_plan(service, day, slots):
    st = service.state
    if slots == 0:
        return []
    dow = day % 7
    eligible = {did for did, dep in st["deployments"].items()
                if dow in dep["windows"]
                and not service.is_frozen(did, day)}

    # Open exposures grouped by (deployment, ecosystem/package),
    # eligible deployments only.
    by_pair = {}
    for opened in st["open_exposures"].values():
        deployment_id = opened["deployment_id"]
        if deployment_id not in eligible:
            continue
        adv = st["advisories"][opened["advisory_id"]]
        composite = pkg_key(adv.get("ecosystem", "plain"), adv["package"])
        by_pair.setdefault((deployment_id, composite), []).append(opened)

    package_data = {}
    options_cache = {}
    pairs = []            # one dict per (deployment, package) with options
    pairs_by_composite = {}
    for (deployment_id, composite), exposures in by_pair.items():
        dep = st["deployments"][deployment_id]
        current_version = dep["packages"].get(composite)
        if current_version is None:
            continue
        ecosystem, package = split_pkg_key(composite)
        gap = _next_eligible_gap(service, dep, deployment_id, day)
        current_key = parse_version_key(ecosystem, current_version)
        cache_key = (composite, current_key, gap)
        options = None
        found = False
        for signature, cached in options_cache.get(cache_key, ()):
            if len(signature) == len(exposures) and all(
                    sig["advisory_id"] == opened["advisory_id"]
                    and sig["fix_by"] == opened["fix_by"]
                    for sig, opened in zip(signature, exposures)):
                options = cached
                found = True
                break
        if not found:
            data = package_data.get(composite)
            if data is None:
                data = _PackagePlanData(service, ecosystem, package, day)
                package_data[composite] = data
            options = _target_options(data, current_version, gap,
                                      exposures, day, st)
            options_cache.setdefault(cache_key, []).append(
                (exposures, options))
        if not options:
            continue
        if ecosystem == "plain":
            options = options[:1]  # plain upgrades never share a slot
        criticality = dep["criticality"]
        pair = {
            "deployment_id": deployment_id,
            "ecosystem": ecosystem,
            "package": package,
            "composite": composite,
            "current_key": current_key,
            "exposures": exposures,
            "options": [
                {"version": version, "key": key,
                 "benefit": criticality * benefit,
                 "today": criticality * today,
                 "likelihood": likelihood,
                 "exploited": any_exploited,
                 "earliest": earliest}
                for (version, key, benefit, today, likelihood,
                     any_exploited, earliest) in options],
            "selected": False,
        }
        pair["index"] = len(pairs)
        pairs.append(pair)
        pairs_by_composite.setdefault(composite, []).append(pair)

    # Actions competing for one slot: a plain pair, or a bundle of
    # non-plain pairs upgrading one package to one version (one shared
    # slot). A bundle's value is the sum of its remaining members'
    # benefits, negative members included: activating the group makes
    # every closing upgrade to that version a mandatory free rider.
    bundles = {}
    for pair in pairs:
        if pair["ecosystem"] == "plain":
            continue
        for option in pair["options"]:
            bundle_key = (pair["composite"], option["key"])
            bundle = bundles.get(bundle_key)
            if bundle is None:
                bundle = bundles[bundle_key] = {
                    "composite": pair["composite"],
                    "ecosystem": pair["ecosystem"],
                    "package": pair["package"],
                    "version": option["version"],
                    "key": option["key"],
                    "members": {},   # pair index -> option
                    "value": 0,
                    "today": 0,
                    "earliest": None,
                    "active": False,
                    "stamp": 0,
                }
            bundle["members"][pair["index"]] = option
            bundle["value"] += option["benefit"]
            bundle["today"] += option["today"]
            if bundle["earliest"] is None or \
                    option["earliest"] < bundle["earliest"]:
                bundle["earliest"] = option["earliest"]
    pair_bundles = {}
    for bundle in bundles.values():
        for index in bundle["members"]:
            pair_bundles.setdefault(index, []).append(bundle)

    heap = []

    def push_plain(pair):
        option = pair["options"][0]
        heapq.heappush(heap, (
            -option["benefit"], -option["today"], option["earliest"],
            pair["deployment_id"] + "/" + pair["composite"],
            "plain", pair["index"], 0))

    def push_bundle(bundle):
        heapq.heappush(heap, (
            -bundle["value"], -bundle["today"], bundle["earliest"],
            bundle["composite"] + "/" + bundle["version"],
            "bundle", id(bundle), bundle["stamp"]))

    bundle_by_id = {}
    for pair in pairs:
        if pair["ecosystem"] == "plain":
            push_plain(pair)
    for bundle in bundles.values():
        bundle_by_id[id(bundle)] = bundle
        push_bundle(bundle)

    upgrades = []

    def select(pair, version):
        pair["selected"] = True
        upgrades.append({
            "deployment_id": pair["deployment_id"],
            "ecosystem": pair["ecosystem"],
            "package": pair["package"],
            "version": version,
        })
        for bundle in pair_bundles.get(pair["index"], ()):
            option = bundle["members"].pop(pair["index"], None)
            if option is not None and not bundle["active"]:
                bundle["value"] -= option["benefit"]
                bundle["today"] -= option["today"]
                bundle["stamp"] += 1
                if bundle["members"]:
                    push_bundle(bundle)

    def free_rider_sweep(bundle):
        """Add every unselected eligible pair of this package that the
        bundle's version would close, at zero marginal slots. Rule 4
        requires these once the shared group is active."""
        data = package_data[bundle["composite"]]
        target_idx = bisect.bisect_left(data.release_tuples, bundle["key"])
        riders = []
        for pair in pairs_by_composite.get(bundle["composite"], ()):
            if pair["selected"] or not bundle["key"] > pair["current_key"]:
                continue
            for opened in pair["exposures"]:
                intervals = data.advisories.get(
                    opened["advisory_id"], ((),))[0]
                if not any(s <= target_idx < e for (s, e) in intervals):
                    riders.append(pair)
                    break
        riders.sort(key=lambda p: p["deployment_id"])
        for pair in riders:
            if not pair["selected"]:
                select(pair, bundle["version"])

    slots_used = 0
    active_bundles = []
    while slots_used < slots and heap:
        (_neg_value, _neg_today, _earliest, _tie, kind, ref,
         stamp) = heapq.heappop(heap)
        if kind == "plain":
            pair = pairs[ref]
            if pair["selected"]:
                continue
            select(pair, pair["options"][0]["version"])
            slots_used += 1
        else:
            bundle = bundle_by_id[ref]
            if bundle["active"] or not bundle["members"] or \
                    stamp != bundle["stamp"]:
                continue
            bundle["active"] = True
            active_bundles.append(bundle)
            members = sorted(
                (pairs[index] for index in list(bundle["members"])),
                key=lambda p: p["deployment_id"])
            for pair in members:
                if not pair["selected"]:
                    select(pair, bundle["version"])
            slots_used += 1
            free_rider_sweep(bundle)
    # Belt and braces: no active group may be missing a free rider.
    for bundle in active_bundles:
        free_rider_sweep(bundle)
    return upgrades


# --------------------------------------------------------------------------
# Request handling
# --------------------------------------------------------------------------

IDEMPOTENT_POSTS = {
    ("POST", "/tokens"), ("POST", "/releases"), ("POST", "/advisories"),
    ("POST", "/plans"),
}


def route(method, segments):
    """Return (name, path_id) or (None, None) for an unknown route."""
    if segments == ["health"] and method == "GET":
        return "health", None
    if segments == ["dashboard"] and method == "GET":
        return "dashboard", None
    if segments == ["yanks"] and method == "POST":
        return "yanks", None
    if segments == ["freezes"] and method == "POST":
        return "freezes", None
    if segments == ["_test", "reset"] and method == "POST":
        return "reset", None
    if segments == ["_test", "export"] and method == "GET":
        return "export", None
    if segments == ["_test", "import"] and method == "POST":
        return "import", None
    if segments == ["tokens"] and method == "POST":
        return "tokens", None
    if segments == ["releases"] and method == "POST":
        return "releases", None
    if segments == ["advisories"] and method == "POST":
        return "advisories", None
    if len(segments) == 2 and segments[0] == "advisories" and method == "GET":
        return "advisory_get", segments[1]
    if (len(segments) == 3 and segments[0] == "advisories"
            and segments[2] == "exploited" and method == "POST"):
        return "exploited", segments[1]
    if len(segments) == 2 and segments[0] == "deployments" and method == "GET":
        return "deployment_get", segments[1]
    if (len(segments) == 3 and segments[0] == "deployments"
            and segments[2] == "scans" and method == "POST"):
        return "scans", segments[1]
    if (len(segments) == 3 and segments[0] == "deployments"
            and segments[2] == "changes" and method == "POST"):
        return "changes", segments[1]
    if segments == ["exposures"] and method == "GET":
        return "exposures", None
    if segments == ["plans"] and method == "POST":
        return "plans", None
    if segments == ["summary"] and method == "GET":
        return "summary", None
    return None, None


PERMISSIONS = {
    "tokens": {"ops"},
    "releases": {"feed"},
    "yanks": {"feed"},
    "freezes": {"team", "ops"},
    "advisories": {"feed"},
    "exploited": {"feed"},
    "advisory_get": {"ops"},
    "scans": {"scanner"},
    "deployment_get": {"team", "ops"},
    "changes": {"ops"},
    "exposures": {"team", "ops"},
    "plans": {"ops"},
    "summary": {"ops"},
}

IDEMPOTENT_ROUTES = {"tokens", "releases", "advisories", "exploited",
                     "scans", "changes", "plans", "yanks", "freezes"}


def parse_json_body(raw):
    """Strict JSON: duplicate keys and non-JSON constants are malformed."""
    def no_duplicates(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k] = v
        return obj

    def no_constants(name):
        raise ValueError("invalid constant %s" % name)

    return json.loads(raw.decode("utf-8"),
                      object_pairs_hook=no_duplicates,
                      parse_constant=no_constants)



DASHBOARD_HTML = '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>Exposure dashboard</title>\n<style>\nbody { font-family: sans-serif; margin: 2em; color: #222; }\n.controls { display: flex; gap: 0.5em; align-items: center; flex-wrap: wrap; }\n#error { color: #b00020; margin: 1em 0; }\n.summary-row { margin: 0.25em 0; }\n.summary-label { display: inline-block; min-width: 12em; color: #555; }\n.exposure-row { display: flex; gap: 1em; padding: 0.25em 0; border-bottom: 1px solid #ddd; }\n</style>\n</head>\n<body>\n<h1>Exposure dashboard</h1>\n<div class="controls">\n<label>Ops token <input type="text" data-testid="dashboard-token"></label>\n<button type="button" data-testid="dashboard-open">Open</button>\n<button type="button" data-testid="dashboard-refresh">Refresh</button>\n<label>Ecosystem\n<select data-testid="exposures-ecosystem">\n<option value="">All ecosystems</option>\n<option value="plain">plain</option>\n<option value="wren">wren</option>\n<option value="heron">heron</option>\n<option value="crane">crane</option>\n</select>\n</label>\n</div>\n<div id="error" data-testid="dashboard-error" style="display:none"></div>\n<h2>Summary</h2>\n<div id="summary"></div>\n<h2>Exposures</h2>\n<div data-testid="exposures"></div>\n<script>\n(function () {\n  var tokenInput = document.querySelector(\'[data-testid="dashboard-token"]\');\n  var openButton = document.querySelector(\'[data-testid="dashboard-open"]\');\n  var refreshButton = document.querySelector(\'[data-testid="dashboard-refresh"]\');\n  var select = document.querySelector(\'[data-testid="exposures-ecosystem"]\');\n  var errorBox = document.querySelector(\'[data-testid="dashboard-error"]\');\n  var summaryBox = document.getElementById(\'summary\');\n  var exposuresBox = document.querySelector(\'[data-testid="exposures"]\');\n  var successfulToken = null;\n  var sequence = 0;\n\n  function exposuresUrl() {\n    var url = \'/exposures?limit=50\';\n    if (select.value !== \'\') {\n      url += \'&ecosystem=\' + encodeURIComponent(select.value);\n    }\n    return url;\n  }\n\n  function fetchJson(url, token) {\n    return fetch(url, {headers: {\'Authorization\': \'Bearer \' + token}})\n      .then(function (resp) {\n        if (!resp.ok) { throw new Error(\'request failed\'); }\n        return resp.json();\n      });\n  }\n\n  function clearFleet() {\n    summaryBox.textContent = \'\';\n    exposuresBox.textContent = \'\';\n  }\n\n  function showError() {\n    successfulToken = null;\n    clearFleet();\n    errorBox.textContent = \'Invalid ops token.\';\n    errorBox.style.display = \'block\';\n  }\n\n  function hideError() {\n    errorBox.textContent = \'\';\n    errorBox.style.display = \'none\';\n  }\n\n  function renderSummary(summary) {\n    var fields = [\n      [\'summary-day\', \'Day\', summary.day],\n      [\'summary-open-exposures\', \'Open exposures\', summary.open_exposures],\n      [\'summary-overdue\', \'Overdue\', summary.overdue],\n      [\'summary-exploited-open\', \'Exploited open\', summary.exploited_open],\n      [\'summary-risk\', \'Risk\', summary.risk]\n    ];\n    summaryBox.textContent = \'\';\n    fields.forEach(function (field) {\n      var row = document.createElement(\'div\');\n      row.className = \'summary-row\';\n      var label = document.createElement(\'span\');\n      label.className = \'summary-label\';\n      label.textContent = field[1];\n      var value = document.createElement(\'span\');\n      value.setAttribute(\'data-testid\', field[0]);\n      value.textContent = String(field[2]);\n      row.appendChild(label);\n      row.appendChild(value);\n      summaryBox.appendChild(row);\n    });\n  }\n\n  function renderExposures(exposures) {\n    exposuresBox.textContent = \'\';\n    exposures.forEach(function (exposure) {\n      var base = \'exposure-\' + exposure.deployment_id + \'/\' + exposure.advisory_id;\n      var row = document.createElement(\'div\');\n      row.className = \'exposure-row\';\n      row.setAttribute(\'data-testid\', base);\n      var pkg = document.createElement(\'span\');\n      pkg.setAttribute(\'data-testid\', base + \'-package\');\n      pkg.textContent = exposure.ecosystem + \' \' + exposure.package;\n      var version = document.createElement(\'span\');\n      version.setAttribute(\'data-testid\', base + \'-version\');\n      version.textContent = exposure.version;\n      var due = document.createElement(\'span\');\n      due.setAttribute(\'data-testid\', base + \'-due\');\n      due.textContent = String(exposure.fix_by);\n      var state = document.createElement(\'span\');\n      state.setAttribute(\'data-testid\', base + \'-state\');\n      state.textContent = exposure.exploited ? \'exploited\'\n        : (exposure.overdue ? \'overdue\' : \'open\');\n      row.appendChild(pkg);\n      row.appendChild(version);\n      row.appendChild(due);\n      row.appendChild(state);\n      exposuresBox.appendChild(row);\n    });\n  }\n\n  function loadFleet() {\n    var token = tokenInput.value;\n    var mine = ++sequence;\n    Promise.all([fetchJson(\'/summary\', token),\n                 fetchJson(exposuresUrl(), token)])\n      .then(function (results) {\n        if (mine !== sequence) { return; }\n        successfulToken = token;\n        hideError();\n        renderSummary(results[0]);\n        renderExposures(results[1].exposures);\n      })\n      .catch(function () {\n        if (mine !== sequence) { return; }\n        showError();\n      });\n  }\n\n  openButton.addEventListener(\'click\', loadFleet);\n  refreshButton.addEventListener(\'click\', loadFleet);\n  select.addEventListener(\'change\', function () {\n    if (successfulToken === null) { return; }\n    var mine = ++sequence;\n    fetchJson(exposuresUrl(), successfulToken)\n      .then(function (result) {\n        if (mine !== sequence) { return; }\n        hideError();\n        renderExposures(result.exposures);\n      })\n      .catch(function () {\n        if (mine !== sequence) { return; }\n        showError();\n      });\n  });\n})();\n</script>\n</body>\n</html>\n'

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/2"

    # -- plumbing -----------------------------------------------------------

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def do_PATCH(self):
        self._handle()

    def do_DELETE(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def do_OPTIONS(self):
        self._handle()

    def _read_body(self, cap):
        """Return body bytes, or None if it exceeds cap / is unreadable."""
        transfer = self.headers.get("Transfer-Encoding", "")
        if "chunked" in transfer.lower():
            chunks = []
            total = 0
            while True:
                size_line = self.rfile.readline(65536).strip()
                try:
                    size = int(size_line.split(b";")[0], 16)
                except ValueError:
                    return None
                if size == 0:
                    # Consume trailers up to the blank line.
                    while True:
                        trailer = self.rfile.readline(65536)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                total += size
                if total > cap:
                    return None
                data = self.rfile.read(size)
                self.rfile.read(2)  # CRLF
                chunks.append(data)
            return b"".join(chunks)
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        try:
            length = int(length)
        except ValueError:
            return None
        if length < 0 or length > cap:
            return None
        return self.rfile.read(length)

    def _send(self, status, body_obj):
        if status == 204 or body_obj is None:
            payload = b""
        else:
            payload = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            if payload:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if payload and self.command != "HEAD":
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def _send_html(self, html):
        payload = html.encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    # -- main pipeline --------------------------------------------------------

    def _handle(self):
        service = self.server.service
        parsed = urlsplit(self.path)
        raw_path = parsed.path
        segments = [unquote(s) for s in raw_path.split("/")[1:]]
        # Routing and idempotency both use the decoded-segment form.
        path = "/" + "/".join(segments)
        name, path_id = route(self.command, segments)
        query = parse_qsl(parsed.query, keep_blank_values=True)

        cap = 64 * 1024 * 1024 if name in ("reset", "import") else 8 * 1024 * 1024
        raw_body = b""
        if self.command in ("POST", "PUT", "PATCH"):
            raw_body = self._read_body(cap)
            if raw_body is None:
                self._send(*validation_error("body too large or unreadable"))
                return

        if name == "dashboard":
            self._send_html(DASHBOARD_HTML)
            return
        with service.lock:
            try:
                status, body, event = self._dispatch(
                    service, name, path_id, path, query, raw_body)
            except Exception:
                # Never leak a stack trace; state may have been mutated by
                # a partially applied event, so rebuild from the journal.
                try:
                    service._replay()
                except Exception:
                    pass
                status, body, event = 500, {
                    "error": {"code": "internal", "message": "internal error"}
                }, None
            if event is not None:
                if not service.commit(event):
                    status, body = 500, {
                        "error": {"code": "internal",
                                  "message": "could not persist state"}
                    }
        self._send(status, body)

    def _dispatch(self, service, name, path_id, path, query, raw_body):
        """Return (status, body, event_or_None). Event is journaled before
        the response is sent; the state change is already applied."""
        if name is None:
            status, body = err(404, "not_found", "unknown route")
            return status, body, None
        if name == "health":
            return 200, {"status": "ok"}, None
        if name == "export":
            return 200, export_document(service), None
        if name in ("reset", "import"):
            body = self._json_object(raw_body)
            if body is None:
                status, resp = validation_error()
                return status, resp, None
            if name == "reset":
                new_state = validate_reset(body)
            else:
                new_state = validate_import(body)
            if new_state is None:
                status, resp = validation_error()
                return status, resp, None
            event = {"type": "replace", "state": new_state}
            service._apply(event)
            return 204, None, event

        # 1. Token.
        caller = self._authenticate(service)
        if caller is None:
            status, body = err(401, "unauthenticated", "missing or unknown token")
            return status, body, None
        kind, team_id = caller
        # 2. Permission.
        if kind not in PERMISSIONS[name]:
            status, body = err(403, "forbidden", "caller may not do this")
            return status, body, None
        # 3. Path ids.
        if name in ("advisory_get", "exploited"):
            if path_id not in service.state["advisories"]:
                status, body = err(404, "not_found", "unknown advisory")
                return status, body, None
        if name in ("deployment_get", "scans", "changes"):
            dep = service.state["deployments"].get(path_id)
            if dep is None or (kind == "team" and dep["team_id"] != team_id):
                status, body = err(404, "not_found", "unknown deployment")
                return status, body, None

        if self.command == "GET":
            return self._handle_get(service, name, path_id, query, caller)

        # 4. Body and idempotency-key header.
        body = self._json_object(raw_body)
        if body is None:
            status, resp = validation_error()
            return status, resp, None
        validated = validate_post_body(name, body)
        if validated is None:
            status, resp = validation_error()
            return status, resp, None
        idem_key = None
        if name in IDEMPOTENT_ROUTES:
            keys = self.headers.get_all("Idempotency-Key") or []
            if len(keys) != 1 or not (1 <= len(keys[0]) <= 200):
                status, resp = validation_error("invalid Idempotency-Key")
                return status, resp, None
            idem_key = keys[0]

        scope = kind if kind != "team" else "team:" + team_id
        # 5. Idempotency repeat / reuse.
        if idem_key is not None:
            record = service.state["idempotency"].get(scope, {}).get(idem_key)
            if record is not None:
                # normalize_path also canonicalises records stored before
                # path normalisation (raw percent-encoded form).
                if normalize_path(record["path"]) == path and \
                        canonical(record["body"]) == canonical(body):
                    return record["status"], copy.deepcopy(record["response"]), None
                status, resp = err(409, "idempotency_key_reuse",
                                   "key already used for a different request")
                return status, resp, None

        def finish(status, resp, event):
            """Record the completed response (success or refusal) under the
            idempotency key and return the journal event to commit."""
            if idem_key is not None:
                record = {"path": path, "body": copy.deepcopy(body),
                          "status": status, "response": copy.deepcopy(resp)}
                if event is None:
                    event = {"type": "idem_only"}
                event["idem"] = {"scope": scope, "key": idem_key,
                                 "record": record}
                service.state["idempotency"].setdefault(scope, {})[idem_key] = \
                    copy.deepcopy(record)
            return status, resp, event

        # 6. Stale time.
        day = validated["day"]
        if day < service.state["highest_day"]:
            status, resp = err(409, "stale_time", "day is before the highest accepted day")
            return finish(status, resp, None)

        # 7. State checks, then apply.
        self._caller = caller
        return self._apply_post(service, name, path_id, validated, finish)

    def _authenticate(self, service):
        values = self.headers.get_all("Authorization") or []
        if len(values) != 1:
            return None
        value = values[0]
        if not value.startswith("Bearer "):
            return None
        token = value[len("Bearer "):]
        if not token:
            return None
        return service.caller_for_token(token)

    def _json_object(self, raw_body):
        try:
            body = parse_json_body(raw_body)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return None
        if not isinstance(body, dict):
            return None
        return body

    # -- GET endpoints --------------------------------------------------------

    def _handle_get(self, service, name, path_id, query, caller):
        kind, team_id = caller
        st = service.state
        if name == "advisory_get":
            return 200, {"advisory": service.advisory_record(path_id)}, None
        if name == "deployment_get":
            return 200, {"deployment": service.deployment_record(path_id)}, None
        if name == "summary":
            day = st["highest_day"]
            overdue = 0
            exploited_open = 0
            risk = 0
            for opened in st["open_exposures"].values():
                adv = st["advisories"][opened["advisory_id"]]
                dep = st["deployments"][opened["deployment_id"]]
                factor = 1
                if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
                    factor *= 10
                    exploited_open += 1
                if day > opened["fix_by"]:
                    factor *= 5
                    overdue += 1
                risk += dep["criticality"] * adv["severity"] * factor
            return 200, {
                "day": day,
                "open_exposures": len(st["open_exposures"]),
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            }, None
        if name == "exposures":
            params = {}
            duplicate = False
            for k, v in query:
                if k in params:
                    duplicate = True
                params.setdefault(k, v)
            deployment_id = params.get("deployment_id")
            # Deployment existence (404) before limit/after syntax (422).
            if deployment_id is not None:
                dep = st["deployments"].get(deployment_id)
                if dep is None or (kind == "team" and dep["team_id"] != team_id):
                    status, body = err(404, "not_found", "unknown deployment")
                    return status, body, None
            if duplicate or set(params) - {"deployment_id", "limit",
                                           "after", "ecosystem"}:
                status, body = validation_error()
                return status, body, None
            limit = 100
            if "limit" in params:
                if not LIMIT_RE.match(params["limit"]):
                    status, body = validation_error()
                    return status, body, None
                # Avoid int() on absurdly long digit strings (it raises
                # past Python's conversion limit): anything with more
                # than 3 significant digits is outside 1..500 anyway.
                digits = params["limit"].lstrip("0") or "0"
                if len(digits) > 3:
                    status, body = validation_error()
                    return status, body, None
                limit = int(digits)
                if not (1 <= limit <= 500):
                    status, body = validation_error()
                    return status, body, None
            ecosystem = params.get("ecosystem")
            if ecosystem is not None and not valid_ecosystem(ecosystem):
                status, body = validation_error()
                return status, body, None
            after = None
            if "after" in params:
                parts = params["after"].split("/")
                if len(parts) != 2 or not valid_id(parts[0]) or not valid_id(parts[1]):
                    status, body = validation_error()
                    return status, body, None
                after = (parts[0], parts[1])
            rows = []
            for opened in st["open_exposures"].values():
                did = opened["deployment_id"]
                if deployment_id is not None and did != deployment_id:
                    continue
                if kind == "team" and st["deployments"][did]["team_id"] != team_id:
                    continue
                if ecosystem is not None and \
                        st["advisories"][opened["advisory_id"]].get(
                            "ecosystem", "plain") != ecosystem:
                    continue
                if after is not None and (did, opened["advisory_id"]) <= after:
                    continue
                rows.append(opened)
            rows.sort(key=lambda o: (o["deployment_id"], o["advisory_id"]))
            page = rows[:limit]
            return 200, {
                "exposures": [service.exposure_record(o) for o in page],
                "has_more": len(rows) > limit,
            }, None
        status, body = err(404, "not_found", "unknown route")
        return status, body, None

    # -- POST endpoints (state checks + apply) --------------------------------

    def _apply_post(self, service, name, path_id, v, finish):
        st = service.state
        day = v["day"]

        if name == "releases":
            if service.find_release(v["ecosystem"], v["package"],
                                    v["version"]) is not None:
                return finish(*err(409, "already_released",
                                   "package version already released"), None)
            event = {"type": "release", "ecosystem": v["ecosystem"],
                     "package": v["package"], "version": v["version"],
                     "day": day, "success_day": day}
            service._apply(event)
            return finish(201, {"release": {"ecosystem": v["ecosystem"],
                                            "package": v["package"],
                                            "version": v["version"],
                                            "day": day}}, event)

        if name == "yanks":
            released = service.find_release(v["ecosystem"], v["package"],
                                            v["version"])
            if released is None:
                return finish(*err(409, "unknown_release",
                                   "package version has not been released"),
                              None)
            composite = pkg_key(v["ecosystem"], v["package"])
            if released in st["yanked"].get(composite, {}):
                return finish(*err(409, "already_yanked",
                                   "release already yanked"), None)
            event = {"type": "yank", "ecosystem": v["ecosystem"],
                     "package": v["package"], "version": released,
                     "day": day, "success_day": day}
            service._apply(event)
            return finish(200, {"yank": {"ecosystem": v["ecosystem"],
                                         "package": v["package"],
                                         "version": released,
                                         "day": day}}, event)

        if name == "freezes":
            dep = st["deployments"].get(v["deployment_id"])
            kind, team_id = self._caller
            if dep is None or (kind == "team"
                               and dep["team_id"] != team_id):
                return finish(*err(404, "not_found",
                                   "unknown deployment"), None)
            event = {"type": "freeze", "deployment_id": v["deployment_id"],
                     "from": v["from"], "until": v["until"], "day": day,
                     "success_day": day}
            service._apply(event)
            return finish(201, {"freeze": {
                "deployment_id": v["deployment_id"], "from": v["from"],
                "until": v["until"], "day": day}}, event)

        if name == "advisories":
            if v["advisory_id"] in st["advisories"]:
                return finish(*err(409, "already_exists",
                                   "advisory already exists"), None)
            adv = {
                "advisory_id": v["advisory_id"],
                "ecosystem": v["ecosystem"], "package": v["package"],
                "ranges": copy.deepcopy(v["ranges"]),
                "severity": v["severity"], "likelihood": v["likelihood"],
                "published_day": day, "exploited_day": None,
            }
            event = {"type": "advisory", "advisory": adv, "success_day": day}
            service._apply(event)
            return finish(201, {"advisory": service.advisory_record(v["advisory_id"])},
                          event)

        if name == "exploited":
            if st["advisories"][path_id]["exploited_day"] is not None:
                return finish(*err(409, "already_exploited",
                                   "advisory already flagged exploited"), None)
            event = {"type": "exploited", "advisory_id": path_id,
                     "day": day, "success_day": day}
            service._apply(event)
            return finish(200, {"advisory": service.advisory_record(path_id)}, event)

        if name == "scans":
            for entry in v["packages"]:
                if service.find_release(entry["ecosystem"],
                                        entry["package"],
                                        entry["version"]) is None:
                    return finish(*err(409, "unknown_release",
                                       "package version has not been released"),
                                  None)
            event = {"type": "scan", "deployment_id": path_id, "day": day,
                     "packages": copy.deepcopy(v["packages"]),
                     "success_day": day}
            service._apply(event)
            return finish(200, {"deployment": service.deployment_record(path_id)},
                          event)

        if name == "changes":
            event = {"type": "change", "deployment_id": path_id, "day": day,
                     "success_day": day}
            if "criticality" in v:
                event["criticality"] = v["criticality"]
            if "windows" in v:
                event["windows"] = list(v["windows"])
            service._apply(event)
            return finish(200, {"deployment": service.deployment_record(path_id)},
                          event)

        if name == "tokens":
            if v["kind"] == "team" and v["target"] not in st["teams"]:
                return finish(*err(404, "not_found", "unknown team"), None)
            if v["token"] in st["token_history"]:
                return finish(*err(409, "token_taken",
                                   "token has been held before"), None)
            event = {"type": "tokens", "kind": v["kind"], "target": v["target"],
                     "token": v["token"], "day": day, "success_day": day}
            service._apply(event)
            if v["kind"] == "team":
                resp = {"token": {"team_id": v["target"], "day": day}}
            else:
                resp = {"token": {"role": v["kind"], "day": day}}
            return finish(200, resp, event)

        if name == "plans":
            if str(day) in st["plans"]:
                return finish(*err(409, "already_planned",
                                   "a plan already exists for this day"), None)
            plan = {"day": day, "slots": v["slots"],
                    "upgrades": compute_plan(service, day, v["slots"])}
            event = {"type": "plan", "plan": plan, "success_day": day}
            service._apply(event)
            return finish(201, {"plan": copy.deepcopy(plan)}, event)

        status, body = err(404, "not_found", "unknown route")
        return status, body, None


# --------------------------------------------------------------------------
# Body validation per endpoint. Returns a normalised dict or None (422).
# --------------------------------------------------------------------------

def _body_ecosystem(body):
    """Optional ecosystem field, defaulting to plain; None if invalid."""
    ecosystem = body.get("ecosystem", "plain")
    return ecosystem if valid_ecosystem(ecosystem) else None


def validate_post_body(name, body):
    keys = set(body.keys())
    if name in ("releases", "yanks"):
        if keys not in ({"package", "version", "day"},
                        {"ecosystem", "package", "version", "day"}):
            return None
        ecosystem = _body_ecosystem(body)
        if ecosystem is None:
            return None
        if not valid_package(body["package"]):
            return None
        if parse_version_key(ecosystem, body["version"]) is None:
            return None
        if not valid_day(body["day"]):
            return None
        # A normalised copy; the original body is what idempotency
        # compares, so it must not be mutated.
        return {"ecosystem": ecosystem, "package": body["package"],
                "version": body["version"], "day": body["day"]}
    if name == "freezes":
        if keys != {"deployment_id", "from", "until", "day"}:
            return None
        if not valid_id(body["deployment_id"]):
            return None
        if not valid_day(body["day"]) or not valid_day(body["from"]) \
                or not valid_day(body["until"]):
            return None
        if body["from"] < body["day"] or body["until"] < body["from"]:
            return None
        return body
    if name == "advisories":
        if keys not in ({"advisory_id", "package", "ranges", "severity",
                         "likelihood", "day"},
                        {"advisory_id", "ecosystem", "package", "ranges",
                         "severity", "likelihood", "day"}):
            return None
        ecosystem = _body_ecosystem(body)
        if ecosystem is None:
            return None
        if not valid_id(body["advisory_id"]):
            return None
        if not valid_package(body["package"]):
            return None
        if not valid_ranges(body["ranges"], ecosystem):
            return None
        if not (is_int(body["severity"]) and 0 <= body["severity"] <= 100):
            return None
        if not (is_int(body["likelihood"]) and 0 <= body["likelihood"] <= 1000):
            return None
        if not valid_day(body["day"]):
            return None
        normalised = dict(body)
        normalised["ecosystem"] = ecosystem
        return normalised
    if name == "exploited":
        if keys != {"day"} or not valid_day(body["day"]):
            return None
        return body
    if name == "scans":
        if keys != {"day", "packages"} or not valid_day(body["day"]):
            return None
        packages = body["packages"]
        if not isinstance(packages, list) or len(packages) > 10000:
            return None
        seen = set()
        normalised = []
        for entry in packages:
            if not isinstance(entry, dict) or set(entry.keys()) not in (
                    {"package", "version"},
                    {"ecosystem", "package", "version"}):
                return None
            ecosystem = _body_ecosystem(entry)
            if ecosystem is None:
                return None
            if not valid_package(entry["package"]):
                return None
            if parse_version_key(ecosystem, entry["version"]) is None:
                return None
            composite = pkg_key(ecosystem, entry["package"])
            if composite in seen:
                return None
            seen.add(composite)
            normalised.append({"ecosystem": ecosystem,
                               "package": entry["package"],
                               "version": entry["version"]})
        return {"day": body["day"], "packages": normalised}
    if name == "changes":
        if not keys <= {"day", "criticality", "windows"}:
            return None
        if "day" not in keys or not valid_day(body["day"]):
            return None
        if "criticality" not in keys and "windows" not in keys:
            return None
        if "criticality" in keys and not valid_criticality(body["criticality"]):
            return None
        if "windows" in keys and not valid_windows(body["windows"]):
            return None
        return body
    if name == "plans":
        if keys != {"day", "slots"} or not valid_day(body["day"]):
            return None
        if not (is_int(body["slots"]) and 0 <= body["slots"] <= 1000):
            return None
        return body
    if name == "tokens":
        return validate_tokens_body(body)
    return None


def validate_tokens_body(body):
    """Union-accept the plausible selector shapes, strictly:
    exactly one of team_id / role feed|scanner / feed:true / scanner:true,
    with token and day always required."""
    keys = set(body.keys())
    if not keys <= {"team_id", "role", "feed", "scanner", "token", "day"}:
        return None
    if "token" not in keys or "day" not in keys:
        return None
    if not valid_token(body["token"]) or not valid_day(body["day"]):
        return None
    if "feed" in keys and body["feed"] is not True:
        return None
    if "scanner" in keys and body["scanner"] is not True:
        return None
    selectors = []
    if "team_id" in keys:
        if not valid_id(body["team_id"]):
            return None
        selectors.append(("team", body["team_id"]))
    if "role" in keys:
        role = body["role"]
        if role == "team":
            if "team_id" not in keys:
                return None
            # team selector already counted
        elif role in ("feed", "scanner"):
            selectors.append((role, role))
        else:
            return None
    if "feed" in keys:
        selectors.append(("feed", "feed"))
    if "scanner" in keys:
        selectors.append(("scanner", "scanner"))
    if len(selectors) != 1:
        return None
    kind, target = selectors[0]
    return {"kind": kind, "target": target,
            "token": body["token"], "day": body["day"]}


# --------------------------------------------------------------------------
# Reset / export / import
# --------------------------------------------------------------------------

def validate_reset(body):
    if set(body.keys()) != {"teams", "deployments", "feed_token",
                            "scanner_token", "ops_token"}:
        return None
    teams, deployments = body["teams"], body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        return None
    for field in ("feed_token", "scanner_token", "ops_token"):
        if not valid_token(body[field]):
            return None
    state = empty_state()
    tokens = [body["feed_token"], body["scanner_token"], body["ops_token"]]
    for team in teams:
        if not isinstance(team, dict) or set(team.keys()) != {"team_id", "token"}:
            return None
        if not valid_id(team["team_id"]) or not valid_token(team["token"]):
            return None
        if team["team_id"] in state["teams"]:
            return None
        state["teams"][team["team_id"]] = team["token"]
        tokens.append(team["token"])
    if len(set(tokens)) != len(tokens):
        return None
    for dep in deployments:
        if not isinstance(dep, dict) or set(dep.keys()) != {
                "deployment_id", "team_id", "criticality", "windows"}:
            return None
        if not valid_id(dep["deployment_id"]):
            return None
        if dep["deployment_id"] in state["deployments"]:
            return None
        if not valid_id(dep["team_id"]) or dep["team_id"] not in state["teams"]:
            return None
        if not valid_criticality(dep["criticality"]):
            return None
        if not valid_windows(dep["windows"]):
            return None
        state["deployments"][dep["deployment_id"]] = {
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": {},
            "last_scan_day": None,
        }
    state["feed_token"] = body["feed_token"]
    state["scanner_token"] = body["scanner_token"]
    state["ops_token"] = body["ops_token"]
    state["token_history"] = tokens
    return state


def export_document(service):
    payload = copy.deepcopy(service.state)
    checksum = hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()
    return {
        "magic": "exposure-stage2",
        "format_version": 2,
        "checksum": checksum,
        "payload": payload,
    }


def migrate_stage1_state(state):
    """Stage-1 state -> stage-2 state: every package is plain.
    Idempotency records carry over verbatim, so responses completed
    before the export replay exactly as they were (without ecosystem
    fields)."""
    result = empty_state()
    result.update(copy.deepcopy(state))
    result["releases"] = {
        pkg_key("plain", package): versions
        for package, versions in result["releases"].items()}
    result["yanked"] = {}
    result["freezes"] = []
    for adv in result["advisories"].values():
        adv.setdefault("ecosystem", "plain")
    for dep in result["deployments"].values():
        dep["packages"] = {
            pkg_key("plain", package): version
            for package, version in dep["packages"].items()}
    for closed in result["closed_exposures"]:
        if isinstance(closed, dict):
            closed.setdefault("ecosystem", "plain")
    for entry in result["scan_history"]:
        if isinstance(entry, dict) and isinstance(
                entry.get("packages"), list):
            for package_entry in entry["packages"]:
                if isinstance(package_entry, dict):
                    package_entry.setdefault("ecosystem", "plain")
    for plan in result["plans"].values():
        if isinstance(plan, dict):
            for upgrade in plan.get("upgrades", []):
                if isinstance(upgrade, dict):
                    upgrade.setdefault("ecosystem", "plain")
    return result


def validate_import(body):
    if set(body.keys()) != {"magic", "format_version", "checksum", "payload"}:
        return None
    if not is_int(body["format_version"]):
        return None
    payload = body["payload"]
    if not isinstance(payload, dict) or not isinstance(body["checksum"], str):
        return None
    try:
        digest = hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()
    except (ValueError, TypeError):
        return None
    if digest != body["checksum"]:
        return None
    if body["magic"] == "exposure-stage2" and body["format_version"] == 2:
        if not deep_validate_state(payload):
            return None
        return copy.deepcopy(payload)
    if body["magic"] == "exposure-stage1" and body["format_version"] == 1:
        if not deep_validate_state_v1(payload):
            return None
        migrated = migrate_stage1_state(payload)
        if not deep_validate_state(migrated):
            return None
        return migrated
    return None


def deep_validate_state_v1(st):
    if set(st.keys()) != set(empty_state().keys()) - {"yanked", "freezes"}:
        return False
    if not valid_day(st["highest_day"]):
        return False
    # Teams and tokens.
    if not isinstance(st["teams"], dict):
        return False
    current_tokens = []
    for team_id, token in st["teams"].items():
        if not valid_id(team_id) or not valid_token(token):
            return False
        current_tokens.append(token)
    for field in ("feed_token", "scanner_token", "ops_token"):
        if st[field] is not None:
            if not valid_token(st[field]):
                return False
            current_tokens.append(st[field])
    if len(set(current_tokens)) != len(current_tokens):
        return False
    history = st["token_history"]
    if not isinstance(history, list) or \
            not all(valid_token(t) for t in history) or \
            len(set(history)) != len(history):
        return False
    if not set(current_tokens) <= set(history):
        return False
    # Releases.
    if not isinstance(st["releases"], dict):
        return False
    for package, versions in st["releases"].items():
        if not valid_package(package) or not isinstance(versions, dict):
            return False
        for version, day in versions.items():
            if parse_version(version) is None or not valid_day(day):
                return False
    # Advisories.
    if not isinstance(st["advisories"], dict):
        return False
    for aid, adv in st["advisories"].items():
        if not valid_id(aid) or not isinstance(adv, dict):
            return False
        if set(adv.keys()) != {"advisory_id", "package", "ranges", "severity",
                               "likelihood", "published_day", "exploited_day"}:
            return False
        if adv["advisory_id"] != aid or not valid_package(adv["package"]):
            return False
        if not valid_ranges(adv["ranges"]):
            return False
        if not (is_int(adv["severity"]) and 0 <= adv["severity"] <= 100):
            return False
        if not (is_int(adv["likelihood"]) and 0 <= adv["likelihood"] <= 1000):
            return False
        if not valid_day(adv["published_day"]):
            return False
        if adv["exploited_day"] is not None and not valid_day(adv["exploited_day"]):
            return False
    # Deployments.
    if not isinstance(st["deployments"], dict):
        return False
    for did, dep in st["deployments"].items():
        if not valid_id(did) or not isinstance(dep, dict):
            return False
        if set(dep.keys()) != {"team_id", "criticality", "windows",
                               "packages", "last_scan_day"}:
            return False
        if not valid_id(dep["team_id"]) or dep["team_id"] not in st["teams"]:
            return False
        if not valid_criticality(dep["criticality"]):
            return False
        if not valid_windows(dep["windows"]):
            return False
        if not isinstance(dep["packages"], dict):
            return False
        for package, version in dep["packages"].items():
            if not valid_package(package) or parse_version(version) is None:
                return False
            if version not in st["releases"].get(package, {}):
                return False
        if dep["last_scan_day"] is not None and not valid_day(dep["last_scan_day"]):
            return False
    # Open exposures must be exactly those rule 2 currently implies.
    if not isinstance(st["open_exposures"], dict):
        return False
    adv_by_package = {}
    for aid, adv in st["advisories"].items():
        adv_by_package.setdefault(adv["package"], []).append(aid)
    expected = set()
    for did, dep in st["deployments"].items():
        for package, version in dep["packages"].items():
            for aid in adv_by_package.get(package, ()):
                if version_in_ranges(parse_version(version),
                                     st["advisories"][aid]["ranges"]):
                    expected.add(exposure_key(did, aid))
    if set(st["open_exposures"].keys()) != expected:
        return False
    for key, opened in st["open_exposures"].items():
        if not isinstance(opened, dict) or set(opened.keys()) != {
                "deployment_id", "advisory_id", "opened_day", "fix_by"}:
            return False
        if not valid_id(opened["deployment_id"]) or \
                not valid_id(opened["advisory_id"]):
            return False
        if opened["deployment_id"] not in st["deployments"] or \
                opened["advisory_id"] not in st["advisories"]:
            return False
        if key != exposure_key(opened["deployment_id"], opened["advisory_id"]):
            return False
        if not valid_day(opened["opened_day"]):
            return False
        adv = st["advisories"][opened["advisory_id"]]
        if opened["fix_by"] != opened["opened_day"] + fix_by_tier(adv["severity"]):
            return False
    # Closed exposures and histories: shape only.
    if not isinstance(st["closed_exposures"], list):
        return False
    for closed in st["closed_exposures"]:
        if not isinstance(closed, dict) or set(closed.keys()) != {
                "deployment_id", "advisory_id", "package", "opened_day",
                "fix_by", "closed_day"}:
            return False
        if not valid_id(closed["deployment_id"]) or \
                closed["deployment_id"] not in st["deployments"]:
            return False
        if not valid_id(closed["advisory_id"]) or \
                closed["advisory_id"] not in st["advisories"]:
            return False
        if not valid_package(closed["package"]):
            return False
        if not all(valid_day(closed[f])
                   for f in ("opened_day", "fix_by", "closed_day")):
            return False
    for field in ("scan_history", "change_history", "token_events"):
        if not isinstance(st[field], list) or \
                not all(isinstance(e, dict) for e in st[field]):
            return False
    # Plans.
    if not isinstance(st["plans"], dict):
        return False
    for day_key, plan in st["plans"].items():
        if not isinstance(plan, dict) or set(plan.keys()) != {
                "day", "slots", "upgrades"}:
            return False
        if not valid_day(plan["day"]) or str(plan["day"]) != day_key:
            return False
        if not (is_int(plan["slots"]) and 0 <= plan["slots"] <= 1000):
            return False
        if not isinstance(plan["upgrades"], list):
            return False
        seen_pairs = set()
        for upgrade in plan["upgrades"]:
            if not isinstance(upgrade, dict) or set(upgrade.keys()) != {
                    "deployment_id", "package", "version"}:
                return False
            if not valid_id(upgrade["deployment_id"]) or \
                    upgrade["deployment_id"] not in st["deployments"]:
                return False
            if not valid_package(upgrade["package"]):
                return False
            if parse_version(upgrade["version"]) is None:
                return False
            pair = (upgrade["deployment_id"], upgrade["package"])
            if pair in seen_pairs:
                return False
            seen_pairs.add(pair)
    # Idempotency records.
    if not isinstance(st["idempotency"], dict):
        return False
    for scope, records in st["idempotency"].items():
        if scope not in ("ops", "feed", "scanner") and not (
                isinstance(scope, str) and scope.startswith("team:")
                and scope[5:] in st["teams"]):
            return False
        if not isinstance(records, dict):
            return False
        for key, record in records.items():
            if not isinstance(key, str) or not (1 <= len(key) <= 200):
                return False
            if not isinstance(record, dict) or set(record.keys()) != {
                    "path", "body", "status", "response"}:
                return False
            if not isinstance(record["path"], str) or \
                    not record["path"].startswith("/"):
                return False
            if not isinstance(record["body"], dict):
                return False
            if not (is_int(record["status"]) and 100 <= record["status"] <= 599):
                return False
            if not isinstance(record["response"], dict):
                return False
    return True



def deep_validate_state(st):
    """Deep validation of a stage-2 state document (our own export
    format). Anything foreign or tampered is rejected."""
    if set(st.keys()) != set(empty_state().keys()):
        return False
    if not valid_day(st["highest_day"]):
        return False
    if not isinstance(st["teams"], dict):
        return False
    current_tokens = []
    for team_id, token in st["teams"].items():
        if not valid_id(team_id) or not valid_token(token):
            return False
        current_tokens.append(token)
    for field in ("feed_token", "scanner_token", "ops_token"):
        if st[field] is not None:
            if not valid_token(st[field]):
                return False
            current_tokens.append(st[field])
    if len(set(current_tokens)) != len(current_tokens):
        return False
    history = st["token_history"]
    if not isinstance(history, list) or \
            not all(valid_token(t) for t in history) or \
            len(set(history)) != len(history):
        return False
    if not set(current_tokens) <= set(history):
        return False
    # Releases, keyed by composite, no two texts the same version.
    if not isinstance(st["releases"], dict):
        return False
    release_keys = {}
    for composite, versions in st["releases"].items():
        if not isinstance(composite, str):
            return False
        ecosystem, package = split_pkg_key(composite)
        if not valid_ecosystem(ecosystem) or not valid_package(package) \
                or composite != pkg_key(ecosystem, package):
            return False
        if not isinstance(versions, dict):
            return False
        keys = set()
        for version, day in versions.items():
            key = parse_version_key(ecosystem, version)
            if key is None or not valid_day(day) or key in keys:
                return False
            keys.add(key)
        release_keys[composite] = keys
    # Yanks refer to released texts.
    if not isinstance(st["yanked"], dict):
        return False
    for composite, versions in st["yanked"].items():
        if composite not in st["releases"] or not isinstance(versions, dict):
            return False
        for version, day in versions.items():
            if version not in st["releases"][composite] \
                    or not valid_day(day):
                return False
    # Advisories.
    if not isinstance(st["advisories"], dict):
        return False
    for aid, adv in st["advisories"].items():
        if not valid_id(aid) or not isinstance(adv, dict):
            return False
        if set(adv.keys()) != {"advisory_id", "ecosystem", "package",
                               "ranges", "severity", "likelihood",
                               "published_day", "exploited_day"}:
            return False
        if adv["advisory_id"] != aid or not valid_ecosystem(adv["ecosystem"]) \
                or not valid_package(adv["package"]):
            return False
        if not valid_ranges(adv["ranges"], adv["ecosystem"]):
            return False
        if not (is_int(adv["severity"]) and 0 <= adv["severity"] <= 100):
            return False
        if not (is_int(adv["likelihood"]) and 0 <= adv["likelihood"] <= 1000):
            return False
        if not valid_day(adv["published_day"]):
            return False
        if adv["exploited_day"] is not None and not valid_day(adv["exploited_day"]):
            return False
    # Deployments.
    if not isinstance(st["deployments"], dict):
        return False
    for did, dep in st["deployments"].items():
        if not valid_id(did) or not isinstance(dep, dict):
            return False
        if set(dep.keys()) != {"team_id", "criticality", "windows",
                               "packages", "last_scan_day"}:
            return False
        if not valid_id(dep["team_id"]) or dep["team_id"] not in st["teams"]:
            return False
        if not valid_criticality(dep["criticality"]):
            return False
        if not valid_windows(dep["windows"]):
            return False
        if not isinstance(dep["packages"], dict):
            return False
        for composite, version in dep["packages"].items():
            if not isinstance(composite, str):
                return False
            ecosystem, package = split_pkg_key(composite)
            if not valid_ecosystem(ecosystem) \
                    or not valid_package(package) \
                    or composite != pkg_key(ecosystem, package):
                return False
            key = parse_version_key(ecosystem, version)
            if key is None:
                return False
            if key not in release_keys.get(composite, set()):
                return False
        if dep["last_scan_day"] is not None and not valid_day(dep["last_scan_day"]):
            return False
    # Freezes.
    if not isinstance(st["freezes"], list):
        return False
    for freeze in st["freezes"]:
        if not isinstance(freeze, dict) or set(freeze.keys()) != {
                "deployment_id", "from", "until", "day"}:
            return False
        if freeze["deployment_id"] not in st["deployments"]:
            return False
        if not all(valid_day(freeze[f]) for f in ("from", "until", "day")):
            return False
        if freeze["from"] < freeze["day"] or freeze["until"] < freeze["from"]:
            return False
    # Open exposures must be exactly those rule 2 currently implies.
    if not isinstance(st["open_exposures"], dict):
        return False
    adv_by_package = {}
    for aid, adv in st["advisories"].items():
        adv_by_package.setdefault(
            pkg_key(adv["ecosystem"], adv["package"]), []).append(aid)
    expected = set()
    for did, dep in st["deployments"].items():
        for composite, version in dep["packages"].items():
            ecosystem, _package = split_pkg_key(composite)
            for aid in adv_by_package.get(composite, ()):
                if version_in_ranges(
                        parse_version_key(ecosystem, version),
                        st["advisories"][aid]["ranges"], ecosystem):
                    expected.add(exposure_key(did, aid))
    if set(st["open_exposures"].keys()) != expected:
        return False
    for key, opened in st["open_exposures"].items():
        if not isinstance(opened, dict) or set(opened.keys()) != {
                "deployment_id", "advisory_id", "opened_day", "fix_by"}:
            return False
        if not valid_id(opened["deployment_id"]) or \
                not valid_id(opened["advisory_id"]):
            return False
        if opened["deployment_id"] not in st["deployments"] or \
                opened["advisory_id"] not in st["advisories"]:
            return False
        if key != exposure_key(opened["deployment_id"], opened["advisory_id"]):
            return False
        if not valid_day(opened["opened_day"]):
            return False
        adv = st["advisories"][opened["advisory_id"]]
        if opened["fix_by"] != opened["opened_day"] + fix_by_tier(adv["severity"]):
            return False
    # Closed exposures and histories: shape only.
    if not isinstance(st["closed_exposures"], list):
        return False
    for closed in st["closed_exposures"]:
        if not isinstance(closed, dict) or set(closed.keys()) != {
                "deployment_id", "advisory_id", "ecosystem", "package",
                "opened_day", "fix_by", "closed_day"}:
            return False
        if not valid_id(closed["deployment_id"]) or \
                closed["deployment_id"] not in st["deployments"]:
            return False
        if not valid_id(closed["advisory_id"]) or \
                closed["advisory_id"] not in st["advisories"]:
            return False
        if not valid_ecosystem(closed["ecosystem"]) \
                or not valid_package(closed["package"]):
            return False
        if not all(valid_day(closed[f])
                   for f in ("opened_day", "fix_by", "closed_day")):
            return False
    for field in ("scan_history", "change_history", "token_events"):
        if not isinstance(st[field], list) or \
                not all(isinstance(e, dict) for e in st[field]):
            return False
    # Plans.
    if not isinstance(st["plans"], dict):
        return False
    for day_key, plan in st["plans"].items():
        if not isinstance(plan, dict) or set(plan.keys()) != {
                "day", "slots", "upgrades"}:
            return False
        if not valid_day(plan["day"]) or str(plan["day"]) != day_key:
            return False
        if not (is_int(plan["slots"]) and 0 <= plan["slots"] <= 1000):
            return False
        if not isinstance(plan["upgrades"], list):
            return False
        seen_pairs = set()
        for upgrade in plan["upgrades"]:
            if not isinstance(upgrade, dict) or set(upgrade.keys()) != {
                    "deployment_id", "ecosystem", "package", "version"}:
                return False
            if not valid_id(upgrade["deployment_id"]) or \
                    upgrade["deployment_id"] not in st["deployments"]:
                return False
            if not valid_ecosystem(upgrade["ecosystem"]) \
                    or not valid_package(upgrade["package"]):
                return False
            if parse_version_key(upgrade["ecosystem"],
                                 upgrade["version"]) is None:
                return False
            pair = (upgrade["deployment_id"], upgrade["ecosystem"],
                    upgrade["package"])
            if pair in seen_pairs:
                return False
            seen_pairs.add(pair)
    # Idempotency records: response bodies are opaque, which is what
    # lets stage-1 responses ride along inside a stage-2 document.
    if not isinstance(st["idempotency"], dict):
        return False
    for scope, records in st["idempotency"].items():
        if scope not in ("ops", "feed", "scanner") and not (
                isinstance(scope, str) and scope.startswith("team:")
                and scope[5:] in st["teams"]):
            return False
        if not isinstance(records, dict):
            return False
        for key, record in records.items():
            if not isinstance(key, str) or not (1 <= len(key) <= 200):
                return False
            if not isinstance(record, dict) or set(record.keys()) != {
                    "path", "body", "status", "response"}:
                return False
            if not isinstance(record["path"], str) or \
                    not record["path"].startswith("/"):
                return False
            if not isinstance(record["body"], dict):
                return False
            if not (is_int(record["status"]) and 100 <= record["status"] <= 599):
                return False
            if not isinstance(record["response"], dict):
                return False
    return True


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def main():
    port = int(os.environ.get("PORT", "8000"))
    data_dir = os.environ.get("DATA_DIR") or os.path.join(os.getcwd(), "data")
    service = Service(data_dir)
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    server.service = service
    print("exposure stage-2 listening on 0.0.0.0:%d, data dir %s"
          % (port, data_dir), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
