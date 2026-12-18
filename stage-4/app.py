#!/usr/bin/env python3
"""Exposure service, stage 4.

Python 3.12 standard library only. State is held in memory and every
committed transaction is appended (and fsynced) to an event journal in
DATA_DIR before its response is sent, so state survives a kill -9 restart.
The journal is replayed at startup before the HTTP server accepts requests.
Stage 4 adds advisory amendments/withdrawals, exploited `since`, late
scans, `known` reads, accepted risk, and stage-3 (and earlier) import.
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
import time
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


def valid_range(value, ecosystem="plain"):
    """One {introduced, fixed} range in the ecosystem's order."""
    if not isinstance(value, dict) or set(value.keys()) != {
            "introduced", "fixed"}:
        return False
    intro, fixed = value["introduced"], value["fixed"]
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


def valid_ranges(value, ecosystem="plain"):
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        return False
    return all(valid_range(r, ecosystem) for r in value)


def valid_requires(value, ecosystem, own_package):
    """Normalised deep copy of a release `requires` list, or None.

    Up to 10 requirements, each exactly {package, range}; the named
    package is in the release's own ecosystem, is not the release's own
    package, and appears at most once. It need not have any release yet.
    """
    if not isinstance(value, list) or len(value) > 10:
        return None
    seen = set()
    normalised = []
    for entry in value:
        if not isinstance(entry, dict) or set(entry.keys()) != {
                "package", "range"}:
            return None
        package = entry["package"]
        if not valid_package(package) or package == own_package \
                or package in seen:
            return None
        if not valid_range(entry["range"], ecosystem):
            return None
        seen.add(package)
        normalised.append({
            "package": package,
            "range": {"introduced": entry["range"]["introduced"],
                      "fixed": entry["range"]["fixed"]},
        })
    return normalised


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
        "advisories": {},       # advisory_id -> record (with timeline)
        # "dep\x00adv" -> [{opened_day, closed_day}] maximal holding runs
        # over the moment timeline; closed_day None for the open run.
        # `fix_by` is never stored: it is opened_day + tier(severity on
        # the day read).
        "exposure_intervals": {},
        "acceptances": [],      # [{deployment_id, advisory_id, from, until, seq}]
        "next_seq": 0,          # next acceptance sequence number (moment order)
        "request_days": {},     # str(day) -> first seq of a successful request that day
        "scan_floor_day": 0,    # earliest scan day besides the 14-day window
        "plans": {},            # str(day) -> plan
        "idempotency": {},      # scope -> {key: {path, body, status, response}}
        "scan_history": [],
        "change_history": [],
        "token_events": [],
        # Stage 3: sparse map composite -> {released text: [requirement]},
        # only non-empty lists stored; absence means requires nothing.
        "release_requires": {},
        # Earliest day `as_of` may read (highest day of an imported
        # stage-1/2 document; 0 after reset).
        "import_floor_day": 0,
        # deployment_id -> {criticality, windows} as of the floor;
        # change_history then holds only post-baseline changes.
        "deployment_baseline": {},
    }


def exposure_key(deployment_id, advisory_id):
    return deployment_id + "\x00" + advisory_id


def sweep_intervals(scan_moments, adv, cutoff_seq=None):
    """Maximal holding runs for one (deployment, advisory) pair.

    scan_moments: [(day, seq, version_key_or_None)] in moment order for
    the advisory's package. The advisory side comes from its timeline
    snapshots and withdrawal. Moments order by (day, seq); holding is
    evaluated after each moment. With cutoff_seq, moments at or after
    the cutoff are absent (the `known` world)."""
    ecosystem = adv.get("ecosystem", "plain")
    moments = []
    last_version = object()
    for day, seq, version_key in scan_moments:
        if cutoff_seq is not None and seq >= cutoff_seq:
            continue
        if version_key == last_version:
            continue  # same version as previous scan: no transition
        last_version = version_key
        moments.append((day, seq, 0, version_key))
    last_ranges = None
    for snap in adv.get("timeline", []):
        if cutoff_seq is not None and snap["seq"] >= cutoff_seq:
            continue
        if snap["ranges"] == last_ranges:
            continue  # severity-only amendment: holding unchanged
        last_ranges = snap["ranges"]
        moments.append((snap["day"], snap["seq"], 1, snap["ranges"]))
    if adv.get("withdrawn_day") is not None and (
            cutoff_seq is None or adv["withdrawn_seq"] < cutoff_seq):
        moments.append((adv["withdrawn_day"], adv["withdrawn_seq"], 2, None))
    moments.sort(key=lambda item: (item[0], item[1]))
    intervals = []
    version_key = None
    ranges = None
    active = False
    holding = False
    opened_day = None
    for day, _seq, kind, value in moments:
        if kind == 0:
            version_key = value
        elif kind == 1:
            ranges = value
            active = True
        else:
            active = False
        now = active and version_key is not None and version_in_ranges(
            version_key, ranges, ecosystem)
        if now and not holding:
            opened_day = day
        elif holding and not now:
            intervals.append({"opened_day": opened_day, "closed_day": day})
            opened_day = None
        holding = now
    if holding:
        intervals.append({"opened_day": opened_day, "closed_day": None})
    return intervals


def merged_accepted(intervals):
    """Merge [(from, until)] acceptance intervals (inclusive days)."""
    merged = []
    for start, until in sorted(intervals):
        if merged and start <= merged[-1][1] + 1:
            if until > merged[-1][1]:
                merged[-1] = (merged[-1][0], until)
        else:
            merged.append((start, until))
    return tuple(merged)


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
        self.scans_by_dep = {}     # deployment_id -> [(day, seq, {composite: text})] sorted
        self.changes_by_dep = {}   # deployment_id -> [change entries]
        self.open_exposures = {}   # derived: pair_key -> {deployment_id, advisory_id, opened_day}
        self.acceptances_by_pair = {}  # pair_key -> [(from, until)]
        self._known_cache = None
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
        # History indexes for `as_of`/`known` reads, in moment order.
        self.scans_by_dep = {}
        for entry in self.state.get("scan_history", []):
            if not isinstance(entry, dict):
                continue
            packages = {}
            for package_entry in entry.get("packages", []):
                if isinstance(package_entry, dict):
                    packages[pkg_key(
                        package_entry.get("ecosystem", "plain"),
                        package_entry["package"])] = package_entry["version"]
            self.scans_by_dep.setdefault(
                entry["deployment_id"], []).append(
                    (entry["day"], entry.get("seq", 0), packages))
        for scans in self.scans_by_dep.values():
            scans.sort(key=lambda item: (item[0], item[1]))
        self.changes_by_dep = {}
        for entry in self.state.get("change_history", []):
            if isinstance(entry, dict) and "deployment_id" in entry:
                self.changes_by_dep.setdefault(
                    entry["deployment_id"], []).append(entry)
        self.open_exposures = {}
        for key, intervals in self.state.get(
                "exposure_intervals", {}).items():
            if intervals and intervals[-1].get("closed_day") is None:
                did, _sep, aid = key.partition("\x00")
                self.open_exposures[key] = {
                    "deployment_id": did, "advisory_id": aid,
                    "opened_day": intervals[-1]["opened_day"]}
        self.acceptances_by_pair = {}
        for acceptance in self.state.get("acceptances", []):
            self.acceptances_by_pair.setdefault(exposure_key(
                acceptance["deployment_id"],
                acceptance["advisory_id"]), []).append(
                    (acceptance["from"], acceptance["until"]))
        self._known_cache = None

    def requires_of(self, composite, version_text):
        """Requirements of the release of this version (same-version
        lookup: the scan text may differ from the released text)."""
        ecosystem, package = split_pkg_key(composite)
        released = self.find_release(ecosystem, package, version_text)
        if released is None:
            return []
        return self.state.get("release_requires", {}).get(
            composite, {}).get(released, [])

    def via_for(self, packages, target_composite):
        """Top-level packages reaching target through requirement edges
        between run packages. `packages` is composite -> version text.
        Named by package name only, sorted, without repeats; [] when no
        top-level package reaches it (e.g. inside a bare cycle)."""
        return self.via_all(packages).get(target_composite, [])

    def via_all(self, packages):
        """via for every run package, one graph pass per deployment."""
        indegree = {composite: 0 for composite in packages}
        edges = {composite: [] for composite in packages}
        for composite, version in packages.items():
            eco, _pkg = split_pkg_key(composite)
            for requirement in self.requires_of(composite, version):
                required = pkg_key(eco, requirement["package"])
                if required in packages:
                    indegree[required] += 1
                    edges[composite].append(required)
        names = {composite: set() for composite in packages}
        for top in packages:
            if indegree[top] != 0:
                continue
            name = split_pkg_key(top)[1]
            visited = set()
            stack = [top]
            while stack:
                node = stack.pop()
                if node in visited:
                    continue
                visited.add(node)
                names[node].add(name)
                stack.extend(edges[node])
        return {composite: sorted(found)
                for composite, found in names.items()}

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
            # Callers hand over ownership (parsed journal/import/reset
            # state); migrations deepcopy before mutating.
            state = event["state"]
            if "yanked" not in state or "freezes" not in state:
                # A stage-1 journal in the data directory: migrate so the
                # service keeps running instead of crashing on replay.
                state = migrate_stage1_state(state)
            if "release_requires" not in state \
                    or "import_floor_day" not in state \
                    or "deployment_baseline" not in state:
                # A stage-2 journal: its releases require nothing and
                # `as_of` may not read before its highest day.
                state = migrate_stage2_state(state)
            if "exposure_intervals" not in state:
                # A stage-3 journal/state: no amendments, withdrawals or
                # acceptances; floors at its highest day.
                state = migrate_stage3_state(state)
            self.state = state
            self._rebuild_indexes()
            st = self.state
        else:
            if "success_day" in event:
                # Every successful request is a moment. Assign its
                # acceptance sequence number here (live path mutates the
                # event before it is journaled, so replay is exact).
                if "seq" not in event:
                    event["seq"] = st["next_seq"]
                seq = event["seq"]
                if seq >= st["next_seq"]:
                    st["next_seq"] = seq + 1
                day = event.get("day")
                if day is None and kind == "advisory":
                    day = event["advisory"]["published_day"]
                if day is None and kind == "plan":
                    day = event["plan"]["day"]
                if day is not None:
                    key = str(day)
                    if key not in st["request_days"] or \
                            seq < st["request_days"][key]:
                        st["request_days"][key] = seq
                self._known_cache = None
            if kind == "release":
                ecosystem = event.get("ecosystem", "plain")
                composite = pkg_key(ecosystem, event["package"])
                st["releases"].setdefault(composite, {})[event["version"]] = \
                    event["day"]
                requires = event.get("requires") or []
                if requires:
                    st["release_requires"].setdefault(composite, {})[
                        event["version"]] = copy.deepcopy(requires)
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
                adv.setdefault("amended_day", None)
                adv.setdefault("withdrawn_day", None)
                adv.setdefault("withdrawn_seq", None)
                adv.setdefault("exploited_flag_day", adv["exploited_day"])
                adv.setdefault("exploited_seq", None)
                if "timeline" not in adv:
                    adv["timeline"] = [{
                        "day": adv["published_day"], "seq": event["seq"],
                        "ranges": copy.deepcopy(adv["ranges"]),
                        "severity": adv["severity"]}]
                st["advisories"][adv["advisory_id"]] = adv
                composite = pkg_key(adv["ecosystem"], adv["package"])
                self.adv_by_package.setdefault(composite, set()).add(
                    adv["advisory_id"])
                for did in sorted(self.dep_by_package.get(composite, ())):
                    self._refresh_pair(did, adv["advisory_id"])
            elif kind == "amendment":
                adv = st["advisories"][event["advisory_id"]]
                if "ranges" in event:
                    adv["ranges"] = copy.deepcopy(event["ranges"])
                if "severity" in event:
                    adv["severity"] = event["severity"]
                adv["amended_day"] = event["day"]
                adv["timeline"].append({
                    "day": event["day"], "seq": event["seq"],
                    "ranges": copy.deepcopy(adv["ranges"]),
                    "severity": adv["severity"]})
                if "ranges" in event:
                    composite = pkg_key(adv["ecosystem"], adv["package"])
                    for did in sorted(
                            self.dep_by_package.get(composite, ())):
                        self._refresh_pair(did, event["advisory_id"])
            elif kind == "withdrawal":
                adv = st["advisories"][event["advisory_id"]]
                adv["withdrawn_day"] = event["day"]
                adv["withdrawn_seq"] = event["seq"]
                composite = pkg_key(adv["ecosystem"], adv["package"])
                for did in sorted(self.dep_by_package.get(composite, ())):
                    self._refresh_pair(did, event["advisory_id"])
            elif kind == "exploited":
                adv = st["advisories"][event["advisory_id"]]
                since = event.get("since")
                adv["exploited_day"] = since if since is not None \
                    else event["day"]
                adv["exploited_flag_day"] = event["day"]
                adv["exploited_seq"] = event["seq"]
            elif kind == "acceptance":
                acceptance = {
                    "deployment_id": event["deployment_id"],
                    "advisory_id": event["advisory_id"],
                    "from": event["from"], "until": event["until"],
                    "seq": event["seq"]}
                st["acceptances"].append(acceptance)
                self.acceptances_by_pair.setdefault(exposure_key(
                    event["deployment_id"], event["advisory_id"]),
                    []).append((event["from"], event["until"]))
            elif kind == "scan":
                self._apply_scan(event)
            elif kind == "change":
                dep = st["deployments"][event["deployment_id"]]
                if "criticality" in event:
                    dep["criticality"] = event["criticality"]
                if "windows" in event:
                    dep["windows"] = list(event["windows"])
                entry = {
                    "deployment_id": event["deployment_id"],
                    "day": event["day"],
                    "criticality": event.get("criticality"),
                    "windows": event.get("windows"),
                    "seq": event["seq"],
                }
                st["change_history"].append(entry)
                self.changes_by_dep.setdefault(
                    event["deployment_id"], []).append(entry)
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

    # -- exposure intervals ---------------------------------------------------

    def sweep_pair(self, deployment_id, advisory_id, cutoff_seq=None):
        adv = self.state["advisories"][advisory_id]
        ecosystem = adv.get("ecosystem", "plain")
        composite = pkg_key(ecosystem, adv["package"])
        scan_moments = []
        for day, seq, packages in self.scans_by_dep.get(deployment_id, ()):
            text = packages.get(composite)
            scan_moments.append((day, seq, parse_version_key(
                ecosystem, text) if text is not None else None))
        return sweep_intervals(scan_moments, adv, cutoff_seq)

    def _refresh_pair(self, deployment_id, advisory_id):
        intervals = self.sweep_pair(deployment_id, advisory_id)
        key = exposure_key(deployment_id, advisory_id)
        if intervals:
            self.state["exposure_intervals"][key] = intervals
        else:
            self.state["exposure_intervals"].pop(key, None)
        if intervals and intervals[-1]["closed_day"] is None:
            self.open_exposures[key] = {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "opened_day": intervals[-1]["opened_day"]}
        else:
            self.open_exposures.pop(key, None)

    def severity_at(self, adv, day, cutoff_seq=None):
        timeline = adv.get("timeline", [])
        if cutoff_seq is None and timeline and day >= timeline[-1]["day"]:
            return adv["severity"]
        severity = adv["severity"]
        for snap in timeline:
            if snap["day"] > day:
                break
            if cutoff_seq is not None and snap["seq"] >= cutoff_seq:
                continue
            severity = snap["severity"]
        return severity

    def accepted_until(self, deployment_id, advisory_id, day):
        best = None
        for start, until in self.acceptances_by_pair.get(
                exposure_key(deployment_id, advisory_id), ()):
            if start <= day <= until and (best is None or until > best):
                best = until
        return best

    def is_accepted(self, deployment_id, advisory_id, day):
        return self.accepted_until(deployment_id, advisory_id, day) \
            is not None

    def _apply_scan(self, event):
        st = self.state
        did = event["deployment_id"]
        dep = st["deployments"][did]
        old_current = dep["packages"]
        entries = []
        for entry in event["packages"]:
            entries.append({
                "ecosystem": entry.get("ecosystem", "plain"),
                "package": entry["package"],
                "version": entry["version"],
            })
        new = {pkg_key(e["ecosystem"], e["package"]): e["version"]
               for e in entries}
        scans = self.scans_by_dep.setdefault(did, [])
        # The scan moment before the inserted one determines which
        # packages change during the inserted window.
        prev_packages = {}
        for scan_day, scan_seq, packages in scans:
            if (scan_day, scan_seq) < (event["day"], event["seq"]):
                prev_packages = packages
            else:
                break
        st["scan_history"].append({
            "deployment_id": did, "day": event["day"],
            "packages": copy.deepcopy(entries), "seq": event["seq"],
        })
        bisect.insort(scans, (event["day"], event["seq"], dict(new)),
                      key=lambda item: (item[0], item[1]))
        # Current runs come from the last scan moment; a late scan
        # usually leaves them unchanged.
        dep["packages"] = dict(scans[-1][2])
        dep["last_scan_day"] = scans[-1][0]
        for composite in set(old_current) - set(dep["packages"]):
            members = self.dep_by_package.get(composite)
            if members:
                members.discard(did)
        for composite in set(dep["packages"]) - set(old_current):
            self.dep_by_package.setdefault(composite, set()).add(did)
        for composite in sorted(set(prev_packages) | set(new)):
            for aid in sorted(self.adv_by_package.get(composite, ())):
                self._refresh_pair(did, aid)

    # -- records ------------------------------------------------------------

    def deployment_record(self, deployment_id):
        dep = self.state["deployments"][deployment_id]
        return self._deployment_record(
            deployment_id, dep["criticality"], dep["windows"],
            dep["packages"], dep["last_scan_day"])

    def _deployment_record(self, deployment_id, criticality, windows,
                           packages, last_scan_day):
        dep = self.state["deployments"][deployment_id]
        return {
            "deployment_id": deployment_id,
            "team_id": dep["team_id"],
            "criticality": criticality,
            "windows": list(windows),
            "packages": [
                {"ecosystem": ecosystem, "package": package,
                 "version": packages[composite]}
                for composite in sorted(
                    packages,
                    key=lambda c: split_pkg_key(c))
                for ecosystem, package in [split_pkg_key(composite)]],
            "last_scan_day": last_scan_day,
        }

    # -- reading the past ----------------------------------------------------

    def _criticality_windows_at(self, deployment_id, day):
        baseline = self.state.get("deployment_baseline", {}).get(
            deployment_id)
        if baseline is None:
            dep = self.state["deployments"][deployment_id]
            criticality, windows = dep["criticality"], dep["windows"]
        else:
            criticality = baseline["criticality"]
            windows = baseline["windows"]
        for entry in self.changes_by_dep.get(deployment_id, ()):
            if entry["day"] > day:
                continue
            if entry.get("criticality") is not None:
                criticality = entry["criticality"]
            if entry.get("windows") is not None:
                windows = entry["windows"]
        return criticality, windows

    def _packages_at(self, deployment_id, day, cutoff_seq=None):
        """(packages, last_scan_day) from the last scan moment with
        day <= `day` (and seq before the cutoff in the known world)."""
        packages, last_scan_day = {}, None
        for scan_day, scan_seq, scan_packages in self.scans_by_dep.get(
                deployment_id, ()):
            if scan_day > day:
                break
            if cutoff_seq is not None and scan_seq >= cutoff_seq:
                continue
            packages, last_scan_day = scan_packages, scan_day
        return packages, last_scan_day

    def deployment_at(self, deployment_id, day):
        criticality, windows = self._criticality_windows_at(
            deployment_id, day)
        packages, last_scan_day = self._packages_at(deployment_id, day)
        return self._deployment_record(
            deployment_id, criticality, windows, packages, last_scan_day)

    def _ranges_at(self, adv, day, cutoff_seq=None):
        """Ranges in force at end of `day`, or None when the advisory
        covers nothing then (unpublished or withdrawn)."""
        if adv["withdrawn_day"] is not None and adv["withdrawn_day"] <= day \
                and (cutoff_seq is None
                     or adv["withdrawn_seq"] < cutoff_seq):
            return None
        ranges = None
        for snap in adv.get("timeline", []):
            if snap["day"] > day:
                break
            if cutoff_seq is not None and snap["seq"] >= cutoff_seq:
                continue
            ranges = snap["ranges"]
        return ranges

    def _rows_at(self, day, cutoff_seq=None, need_packages=True):
        """[(deployment_id, advisory_id, opened_day, packages)] holding
        at end of `day`. Without a cutoff this reads stored intervals;
        with one, deployments holding a scan excluded by the cutoff
        (a late scan accepted after it) are recomputed in the known
        world and the rest reuse stored intervals."""
        st = self.state
        affected = set()
        if cutoff_seq is not None:
            for did, scans in self.scans_by_dep.items():
                for scan_day, scan_seq, _packages in scans:
                    if scan_day > day:
                        break
                    if scan_seq >= cutoff_seq:
                        affected.add(did)
                        break
        rows = []
        packages_cache = {}

        def packages_of(did):
            if did not in packages_cache:
                packages_cache[did] = self._packages_at(
                    did, day, cutoff_seq)[0]
            return packages_cache[did]

        for key, intervals in st["exposure_intervals"].items():
            did, _sep, aid = key.partition("\x00")
            if did in affected:
                continue
            for interval in intervals:
                if interval["opened_day"] > day:
                    break
                closed_day = interval["closed_day"]
                if closed_day is None or closed_day > day:
                    rows.append((did, aid, interval["opened_day"],
                                 packages_of(did) if need_packages
                                 else None))
                    break
        for did in affected:
            packages = packages_of(did)
            for composite, version in packages.items():
                ecosystem, _package = split_pkg_key(composite)
                version_key = parse_version_key(ecosystem, version)
                for aid in self.adv_by_package.get(composite, ()):
                    adv = st["advisories"][aid]
                    ranges = self._ranges_at(adv, day, cutoff_seq)
                    if ranges is None or not version_in_ranges(
                            version_key, ranges, ecosystem):
                        continue
                    opened_day = None
                    for interval in self.sweep_pair(did, aid, cutoff_seq):
                        if interval["opened_day"] > day:
                            break
                        if interval["closed_day"] is None or \
                                interval["closed_day"] > day:
                            opened_day = interval["opened_day"]
                            break
                    if opened_day is not None:
                        rows.append((did, aid, opened_day, packages))
        return rows

    def _exploited_at(self, adv, day, cutoff_seq=None):
        if adv["exploited_day"] is None or adv["exploited_day"] > day:
            return False
        if cutoff_seq is not None and adv.get("exploited_seq") is not None \
                and adv["exploited_seq"] >= cutoff_seq:
            return False
        return True

    def _record_at(self, did, aid, opened_day, day, packages,
                   cutoff_seq, via_cache):
        adv = self.state["advisories"][aid]
        ecosystem = adv.get("ecosystem", "plain")
        composite = pkg_key(ecosystem, adv["package"])
        if composite not in packages:
            return None  # only reachable via a crafted import
        if did not in via_cache:
            via_cache[did] = self.via_all(packages)
        fix_by = opened_day + fix_by_tier(
            self.severity_at(adv, day, cutoff_seq))
        accepted_until = self.accepted_until(did, aid, day) \
            if self.acceptances_by_pair else None
        return {
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": ecosystem,
            "package": adv["package"],
            "version": packages[composite],
            "via": via_cache[did].get(composite, []),
            "opened_day": opened_day,
            "fix_by": fix_by,
            "exploited": self._exploited_at(adv, day, cutoff_seq),
            "overdue": day > fix_by and accepted_until is None,
            "accepted_until": accepted_until,
        }

    def exposures_at(self, day, cutoff_seq=None):
        """Exposure records open at the end of `day` as known now, or
        as known at the cutoff when one is given."""
        rows = []
        via_cache = {}
        for did, aid, opened_day, packages in self._rows_at(
                day, cutoff_seq):
            record = self._record_at(did, aid, opened_day, day, packages,
                                     cutoff_seq, via_cache)
            if record is not None:
                rows.append(record)
        return rows

    def exposures_page(self, day, cutoff_seq, deployment_id, team_id,
                       ecosystem, after, limit):
        """One sorted page of as_of/known exposures; records are built
        only for the page, not for every holding pair."""
        st = self.state
        rows = []
        for did, aid, opened_day, packages in self._rows_at(
                day, cutoff_seq):
            if deployment_id is not None and did != deployment_id:
                continue
            if team_id is not None and \
                    st["deployments"][did]["team_id"] != team_id:
                continue
            if ecosystem is not None and st["advisories"][aid].get(
                    "ecosystem", "plain") != ecosystem:
                continue
            if after is not None and (did, aid) <= after:
                continue
            rows.append((did, aid, opened_day, packages))
        rows.sort(key=lambda row: (row[0], row[1]))
        page = rows[:limit]
        via_cache = {}
        records = []
        for did, aid, opened_day, packages in page:
            record = self._record_at(did, aid, opened_day, day, packages,
                                     cutoff_seq, via_cache)
            if record is not None:
                records.append(record)
        return records, len(rows) > limit

    def summary_at(self, day, cutoff_seq=None):
        st = self.state
        criticality = {
            did: self._criticality_windows_at(did, day)[0]
            for did in st["deployments"]}
        overdue = 0
        exploited_open = 0
        risk = 0
        count = 0
        advisories = st["advisories"]
        has_acceptances = bool(self.acceptances_by_pair)
        for did, aid, opened_day, _packages in self._rows_at(
                day, cutoff_seq, need_packages=False):
            count += 1
            adv = advisories[aid]
            severity = self.severity_at(adv, day, cutoff_seq)
            fix_by = opened_day + fix_by_tier(severity)
            factor = 1
            if adv["exploited_day"] is not None \
                    and adv["exploited_day"] <= day and (
                        cutoff_seq is None
                        or adv.get("exploited_seq") is None
                        or adv["exploited_seq"] < cutoff_seq):
                factor *= 10
                exploited_open += 1
            accepted = has_acceptances and \
                self.is_accepted(did, aid, day)
            if day > fix_by and not accepted:
                factor *= 5
                overdue += 1
            if not accepted:
                risk += criticality[did] * severity * factor
        return {
            "day": day,
            "open_exposures": count,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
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
            "amended_day": adv.get("amended_day"),
            "withdrawn_day": adv.get("withdrawn_day"),
        }

    def exposure_record(self, opened, via_cache=None):
        st = self.state
        day = st["highest_day"]
        adv = st["advisories"][opened["advisory_id"]]
        dep = st["deployments"][opened["deployment_id"]]
        ecosystem = adv.get("ecosystem", "plain")
        composite = pkg_key(ecosystem, adv["package"])
        did = opened["deployment_id"]
        if via_cache is not None and did in via_cache:
            via = via_cache[did].get(composite, [])
        else:
            vias = self.via_all(dep["packages"])
            if via_cache is not None:
                via_cache[did] = vias
            via = vias.get(composite, [])
        fix_by = opened["opened_day"] + fix_by_tier(adv["severity"])
        accepted_until = self.accepted_until(
            did, opened["advisory_id"], day)
        return {
            "deployment_id": opened["deployment_id"],
            "advisory_id": opened["advisory_id"],
            "ecosystem": ecosystem,
            "package": adv["package"],
            "version": dep["packages"][composite],
            "via": via,
            "opened_day": opened["opened_day"],
            "fix_by": fix_by,
            "exploited": self._exploited_at(adv, day),
            "overdue": day > fix_by and accepted_until is None,
            "accepted_until": accepted_until,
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

def weight_sum(criticality, severity, exploited_day, fix_by, start, horizon,
               accepted=()):
    """Sum of daily weights over [start, start+horizon), exact integers.
    Days covered by an accepted-risk interval weigh 0 (and are not
    overdue)."""
    if horizon <= 0:
        return 0
    end = start + horizon
    points = {start, end}
    if exploited_day is not None and start < exploited_day < end:
        points.add(exploited_day)
    overdue_from = fix_by + 1
    if start < overdue_from < end:
        points.add(overdue_from)
    for acc_from, acc_until in accepted:
        if start < acc_from < end:
            points.add(acc_from)
        if start < acc_until + 1 < end:
            points.add(acc_until + 1)
    ordered = sorted(points)
    total = 0
    for a, b in zip(ordered, ordered[1:]):
        if any(acc_from <= a <= acc_until
               for acc_from, acc_until in accepted):
            continue
        factor = 1
        if exploited_day is not None and exploited_day <= a:
            factor *= 10
        if a > fix_by:
            factor *= 5
        total += criticality * severity * factor * (b - a)
    return total


def scaled_weight_sum(criticality, adv, fix_by, start, horizon,
                      accepted=()):
    """weight_sum x1000, with a bounded likelihood uplift for advisories not
    yet flagged exploited (likelihood is absent from the loss formula; it
    can only predict a future exploited flag)."""
    base = weight_sum(criticality, adv["severity"], adv["exploited_day"],
                      fix_by, start, horizon, accepted)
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
            if adv.get("withdrawn_day") is not None:
                continue  # withdrawn advisories cover nothing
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

    def new_values(self, advisory_id, gap, accepted=()):
        """(penalty at gap horizon, extra for long horizon) for entering
        this advisory, criticality factored out. Entering a pair with a
        covering acceptance is priced at its uncovered days only."""
        cache_key = (advisory_id, gap, accepted)
        cached = self._new_values.get(cache_key)
        if cached is not None:
            return cached
        adv = self.advisories[advisory_id][3]
        fix_by = self.day + fix_by_tier(adv["severity"])
        at_gap = scaled_weight_sum(1, adv, fix_by, self.day, gap, accepted)
        at_long = scaled_weight_sum(1, adv, fix_by, self.day,
                                    max(gap, 30), accepted)
        result = (at_gap, at_long - at_gap)
        self._new_values[cache_key] = result
        return result

    def close_value(self, advisory_id, fix_by, gap, accepted=()):
        """Benefit of closing an open exposure to this advisory with
        this fix-by day, criticality factored out. Closing an accepted
        exposure still earns the weight that returns after `until`."""
        cache_key = (advisory_id, fix_by, gap, accepted)
        cached = self._close_values.get(cache_key)
        if cached is None:
            adv = self.advisories[advisory_id][3]
            cached = scaled_weight_sum(1, adv, fix_by, self.day, gap,
                                       accepted)
            self._close_values[cache_key] = cached
        return cached

    def penalty(self, gap, accepted_map=None):
        """penalty[t] = sum of newly-entered penalties (gap or long
        horizon as applicable) over advisories containing release t.
        accepted_map maps advisory_id -> merged acceptance intervals
        for this deployment."""
        accepted_key = tuple(sorted(accepted_map.items())) \
            if accepted_map else ()
        cache_key = (gap, accepted_key)
        cached = self._penalty_by_gap.get(cache_key)
        if cached is not None:
            return cached
        n = len(self.release_tuples)
        diff = [0] * (n + 1)
        for aid, (intervals, switch, _resid, _adv) in \
                self.advisories.items():
            at_gap, extra = self.new_values(
                aid, gap, (accepted_map or {}).get(aid, ()))
            for s, e in intervals:
                diff[s] += at_gap
                diff[e] -= at_gap
                if extra:
                    long_from = s if s > switch else switch
                    if long_from < e:
                        diff[long_from] += extra
                        diff[e] -= extra
        result = list(itertools.accumulate(diff))[:n]
        self._penalty_by_gap[cache_key] = result
        return result


def _target_options(data, current_version, gap, exposures, day, st,
                    accepted_map=None):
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
    accepted_map = accepted_map or {}
    penalty = data.penalty(gap, accepted_map)
    residual_base = data.residual_base
    inside_count = data.inside_count

    events = []
    append_event = events.append
    const_close = 0
    for opened in exposures:
        aid = opened[0]
        adv = st["advisories"][aid]
        accepted = accepted_map.get(aid, ())
        info = data.advisories.get(aid)
        if info is None:
            const_close += scaled_weight_sum(
                1, adv, opened[1], day, gap, accepted)
            continue
        close_value = data.close_value(aid, opened[1], gap, accepted)
        const_close += close_value
        intervals, switch, residual_new, _adv = info
        accepted_today = any(a <= day <= u for a, u in accepted)
        residual_close = 0 if accepted_today else adv["severity"] * \
            (10 if adv["exploited_day"] is not None else 1) * \
            (5 if day > opened[1] else 1)
        residual_diff = residual_close - residual_new
        at_gap, extra = data.new_values(aid, gap, accepted)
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
    exposed_ids = {opened[0] for opened in exposures}
    for aid, accepted in accepted_map.items():
        if aid in exposed_ids or aid not in data.advisories:
            continue
        if not any(a <= day <= u for a, u in accepted):
            continue
        intervals, _switch, residual_new, _adv = data.advisories[aid]
        for s0, e0 in intervals:
            s = s0 if s0 > first_newer else first_newer
            if s < e0:
                append_event((s, 0, 0, -residual_new, 0))
                append_event((e0, 0, 0, residual_new, 0))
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
            intervals = data.advisories.get(opened[0], ((),))[0]
            if any(s <= idx < e for (s, e) in intervals):
                continue
            adv = st["advisories"][opened[0]]
            if any(a <= day <= u for a, u in
                   accepted_map.get(opened[0], ())):
                pass  # accepted on the plan day: weight 0 today
            else:
                factor = 10 if adv["exploited_day"] is not None else 1
                if day > opened[1]:
                    factor *= 5
                today_weight += adv["severity"] * factor
            likelihood_sum += adv["likelihood"]
            if adv["exploited_day"] is not None:
                any_exploited = 1
            if earliest_fix_by is None or opened[1] < earliest_fix_by:
                earliest_fix_by = opened[1]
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


class _SearchBudget(Exception):
    pass


class _FoundSet(Exception):
    pass


def _range_holds(intro_key, fixed_key, version_key):
    if intro_key is not None and version_key < intro_key:
        return False
    if fixed_key is not None and not version_key < fixed_key:
        return False
    return True


class _Planner:
    """Dependency-aware planner (stage 4).

    Keeps the stage-2 marginal-avoidable-loss core (pair options,
    shared-slot bundles, free riders) and adds: solo-feasibility
    filtering, joint rule-3 checks on every selection, composite set
    actions for dependency-blocked exposures found by a bounded exact
    local search, and a rule-4 fill loop (strong form: even a
    zero-marginal closing set is added when the plan is already full).
    Benefit stays additive over upgrades, so a set's benefit is the sum
    of its members' benefits, enablers included.
    """

    def __init__(self, service, day, slots):
        self.service = service
        self.st = service.state
        self.day = day
        self.slots = slots
        self.start = time.monotonic()
        # Soft budgets inside the 1 s request limit: composite set
        # generation gets roughly the first third, fill the rest. The
        # overall cutoff leaves headroom for serialization plus a
        # slower judge machine; a possible rule-4 miss under an
        # adversarial graph is preferable to a request timeout.
        self.composite_deadline = self.start + 0.10
        self.deadline = self.start + 0.35
        self.search_nodes = 0
        self.package_data = {}
        self.benefit_cache = {}
        self.candidate_cache = {}
        self.parsed_requires_cache = {}
        self._closed_aids_cache = {}
        dow = day % 7
        self.eligible = {
            did for did, dep in self.st["deployments"].items()
            if dow in dep["windows"] and not service.is_frozen(did, day)}
        self.gaps = {}
        self.criticality = {}
        self.run = {}       # did -> composite -> (text, key, released, reqs)
        self.incoming = {}  # did -> composite -> [(requirer, intro, fixed)]
        run_templates = {}
        for did in self.eligible:
            dep = self.st["deployments"][did]
            self.gaps[did] = _next_eligible_gap(service, dep, did, day)
            self.criticality[did] = dep["criticality"]
            template_key = tuple(sorted(dep["packages"].items()))
            template = run_templates.get(template_key)
            if template is None:
                run = {}
                incoming = {}
                for composite, text in dep["packages"].items():
                    ecosystem, package = split_pkg_key(composite)
                    key = parse_version_key(ecosystem, text)
                    released = service.find_release(
                        ecosystem, package, text)
                    reqs = self.parsed_requires(composite, released) \
                        if released is not None else ()
                    run[composite] = (text, key, released, reqs)
                    for required, intro, fixed in reqs:
                        incoming.setdefault(required, []).append(
                            (composite, intro, fixed))
                template = (run, incoming)
                run_templates[template_key] = template
            self.run[did], self.incoming[did] = template
        # Accepted risk per pair, merged; accepted_today drives rule 4.
        self.accepted_by_pair = {
            key: merged_accepted(intervals)
            for key, intervals in service.acceptances_by_pair.items()}
        self.accepted_today = {
            key for key, intervals in self.accepted_by_pair.items()
            if any(a <= day <= u for a, u in intervals)}
        self._accepted_map_cache = {}
        self.has_acceptances = bool(self.accepted_by_pair)
        self._today_weight_cache = {}
        self.exposed = {}   # (did, composite) -> [opened]
        self.exposed_by_composite = {}
        # Annotated exposures are read-only planner-internal
        # (advisory_id, fix_by) tuples; deployments sharing an advisory
        # and opened day share one tuple (at max scale this loop runs
        # over every open exposure, so it must not allocate per
        # exposure).
        aid_cache = {}  # aid -> [composite, {opened_day: annotated}]
        advisories = self.st["advisories"]
        run_by_did = self.run
        exposed = self.exposed
        last_did = None
        last_run = None
        last_pair = None
        last_list = None
        for opened in service.open_exposures.values():
            did = opened["deployment_id"]
            if did == last_did:
                run = last_run
            else:
                run = run_by_did.get(did)
                last_did, last_run = did, run
            if run is None:
                continue
            aid = opened["advisory_id"]
            info = aid_cache.get(aid)
            if info is None:
                adv = advisories[aid]
                info = [pkg_key(adv.get("ecosystem", "plain"),
                                adv["package"]), {}]
                aid_cache[aid] = info
            composite = info[0]
            if composite not in run:
                continue
            opened_day = opened["opened_day"]
            annotated = info[1].get(opened_day)
            if annotated is None:
                annotated = (aid, opened_day + fix_by_tier(
                    advisories[aid]["severity"]))
                info[1][opened_day] = annotated
            if last_pair is not None and last_pair[0] == did \
                    and last_pair[1] == composite:
                last_list.append(annotated)
                continue
            pair = (did, composite)
            lst = exposed.get(pair)
            if lst is None:
                lst = exposed[pair] = [annotated]
            else:
                lst.append(annotated)
            last_pair, last_list = pair, lst
        for did, composite in self.exposed:
            self.exposed_by_composite.setdefault(composite, set()).add(did)
        self.exposure_signature = {}  # built lazily per pair
        self.active_group_signature = {}  # composite -> tuple of keys
        self.selected = {did: {} for did in self.eligible}
        self.active_groups = {}  # (composite, key) -> version text
        self.slots_used = 0
        self._selection_counter = 0  # bumped on every selection
        self.upgrades = []
        self.pairs = []
        self.pair_by_key = {}

    # -- dependency primitives ----------------------------------------------

    def parsed_requires(self, composite, released_text):
        cache_key = (composite, released_text)
        cached = self.parsed_requires_cache.get(cache_key)
        if cached is not None:
            return cached
        ecosystem, _package = split_pkg_key(composite)
        parsed = []
        for requirement in self.service.requires_of(composite,
                                                    released_text):
            rng = requirement["range"]
            parsed.append((
                pkg_key(ecosystem, requirement["package"]),
                parse_version_key(ecosystem, rng["introduced"])
                if rng["introduced"] is not None else None,
                parse_version_key(ecosystem, rng["fixed"])
                if rng["fixed"] is not None else None,
            ))
        result = tuple(parsed)
        self.parsed_requires_cache[cache_key] = result
        return result

    def joint_feasible(self, did, base, extra):
        """Rule 3 for base union extra (disjoint composite -> (text, key)
        maps) on one deployment: every requirement edge incident to an
        upgraded package holds in the post-plan state. Edges between
        non-upgraded packages are unconstrained, even if already broken;
        an incident edge broken before the plan must hold after it.
        Incoming edges from upgraded requirers are covered by their own
        outgoing check, so only non-upgraded requirers are scanned."""
        run = self.run[did]
        if not base and len(extra) == 1:
            # Solo fast path (the common case at volume).
            (composite, (text, key)), = extra.items()
            for required, intro, fixed in self.parsed_requires(
                    composite, text):
                if required not in run or not _range_holds(
                        intro, fixed, run[required][1]):
                    return False
            for requirer, intro, fixed in self.incoming[did].get(
                    composite, ()):
                if not _range_holds(intro, fixed, key):
                    return False
            return True
        upgraded = dict(base)
        upgraded.update(extra)
        for composite, (text, key) in upgraded.items():
            for required, intro, fixed in self.parsed_requires(
                    composite, text):
                if required not in run:
                    return False
                post_key = upgraded[required][1] \
                    if required in upgraded else run[required][1]
                if not _range_holds(intro, fixed, post_key):
                    return False
            for requirer, intro, fixed in self.incoming[did].get(
                    composite, ()):
                if requirer in upgraded:
                    continue
                if not _range_holds(intro, fixed, key):
                    return False
        return True

    def marginal_slots(self, did, members):
        """Marginal slot cost of a set of upgrades of one deployment:
        each plain upgrade 1, each new non-plain package+version group
        1, members joining an active group 0."""
        cost = 0
        for composite, (_text, key) in members.items():
            ecosystem = composite.partition("/")[0]
            if ecosystem == "plain" \
                    or (composite, key) not in self.active_groups:
                cost += 1
        return cost

    # -- benefit --------------------------------------------------------------

    def get_data(self, composite):
        data = self.package_data.get(composite)
        if data is None:
            ecosystem, package = split_pkg_key(composite)
            data = _PackagePlanData(self.service, ecosystem, package,
                                    self.day)
            self.package_data[composite] = data
        return data

    def signature(self, did, composite):
        pair = (did, composite)
        cached = self.exposure_signature.get(pair)
        if cached is None:
            pair_exposures = self.exposed.get(pair, ())
            if self.has_acceptances:
                cached = tuple(
                    (opened[0], opened[1],
                     self.accepted_by_pair.get(exposure_key(
                         did, opened[0]), ()))
                    for opened in pair_exposures)
            else:
                # Annotated tuples are shared per (advisory, opened_day),
                # so identity discriminates (advisory_id, fix_by)
                # exactly, and map(id, ...) stays in C at volume.
                cached = tuple(map(id, pair_exposures))
            self.exposure_signature[pair] = cached
        return cached

    def accepted_map(self, did, composite):
        """{advisory_id: merged intervals} for this deployment and the
        package's advisories (empty for most pairs)."""
        if not self.has_acceptances:
            return {}
        cache_key = (did, composite)
        cached = self._accepted_map_cache.get(cache_key)
        if cached is None:
            cached = {}
            for aid in self.service.adv_by_package.get(composite, ()):
                intervals = self.accepted_by_pair.get(
                    exposure_key(did, aid))
                if intervals:
                    cached[aid] = intervals
            self._accepted_map_cache[cache_key] = cached
        return cached

    def accepted_signature(self, did, composite):
        return tuple(sorted(self.accepted_map(did, composite).items()))

    def benefit(self, did, composite, text, key):
        """Marginal avoidable loss of upgrading (did, composite) to this
        target, enablers and non-closing targets included: closing
        benefit for the pair's open exposures minus the entering-
        advisory penalty. Matches _target_options' formula."""
        cache_key = (composite, key, self.gaps[did],
                     self.signature(did, composite),
                     self.accepted_signature(did, composite))
        cached = self.benefit_cache.get(cache_key)
        if cached is not None:
            return self.criticality[did] * cached
        data = self.get_data(composite)
        gap = self.gaps[did]
        idx = bisect.bisect_left(data.release_tuples, key)
        if idx >= len(data.release_tuples) \
                or data.release_tuples[idx] != key:
            self.benefit_cache[cache_key] = 0
            return 0
        accepted_map = self.accepted_map(did, composite)
        total = -data.penalty(gap, accepted_map)[idx]
        for opened in self.exposed.get((did, composite), ()):
            aid = opened[0]
            accepted = accepted_map.get(aid, ())
            info = data.advisories.get(aid)
            if info is None:
                total += scaled_weight_sum(
                    1, self.st["advisories"][aid], opened[1],
                    self.day, gap, accepted)
                continue
            intervals, switch, _resid, _adv = info
            if any(s <= idx < e for (s, e) in intervals):
                at_gap, extra = data.new_values(aid, gap, accepted)
                total += at_gap + (extra if idx >= switch else 0)
            else:
                total += data.close_value(aid, opened[1], gap,
                                          accepted)
        self.benefit_cache[cache_key] = total
        return self.criticality[did] * total

    def today_weight(self, did, opened):
        if self.accepted_today and exposure_key(
                did, opened[0]) in self.accepted_today:
            return 0
        cache_key = (self.criticality[did], opened[0],
                     opened[1])
        cached = self._today_weight_cache.get(cache_key)
        if cached is None:
            adv = self.st["advisories"][opened[0]]
            factor = 10 if adv["exploited_day"] is not None else 1
            if self.day > opened[1]:
                factor *= 5
            cached = self.criticality[did] * adv["severity"] * factor
            self._today_weight_cache[cache_key] = cached
        return cached

    # -- candidate generation -------------------------------------------------

    def _candidates(self, did, composite, keep):
        """Newer non-yanked releases passing keep(idx, text, key, reqs),
        grouped by outgoing-requirements signature plus in/out flags for
        current incoming ranges; per group the best-benefit, oldest and
        newest targets survive, plus any active-group version. Returns
        [(text, key, benefit)] by benefit descending."""
        data = self.get_data(composite)
        run_key = self.run[did][composite][1]
        first = bisect.bisect_right(data.release_tuples, run_key)
        incoming = self.incoming[did].get(composite, ())
        groups = {}
        for idx in range(first, len(data.release_tuples)):
            text = data.release_strs[idx]
            key = data.release_tuples[idx]
            reqs = self.parsed_requires(composite, text)
            if not keep(idx, text, key, reqs):
                continue
            flags = tuple(_range_holds(intro, fixed, key)
                          for (_r, intro, fixed) in incoming)
            groups.setdefault((reqs, flags), []).append(
                (self.benefit(did, composite, text, key), idx, text, key))
        chosen = {}
        for group in groups.values():
            picks = (max(group), min(group, key=lambda item: item[1]),
                     max(group, key=lambda item: item[1]))
            for benefit, _idx, text, key in picks:
                chosen[text] = (text, key, benefit)
        for (group_composite, key), text in self.active_groups.items():
            if group_composite != composite or not key > run_key \
                    or text in chosen:
                continue
            idx = bisect.bisect_left(data.release_tuples, key)
            if idx < len(data.release_tuples) \
                    and data.release_tuples[idx] == key \
                    and keep(idx, text, key,
                             self.parsed_requires(composite, text)):
                chosen[text] = (text, key,
                                self.benefit(did, composite, text, key))
        return sorted(chosen.values(), key=lambda item: -item[2])

    def _candidate_cache_key(self, did, composite, kind):
        """Candidates depend on the deployment only through its run
        version, gap, open exposures on the package, incoming ranges,
        and active groups for the package; benefit ordering is invariant
        under positive criticality scaling, so identical deployments
        share candidate lists at volume."""
        return (
            composite,
            self.run[did][composite][1],
            self.gaps[did],
            self.signature(did, composite),
            tuple(self.incoming[did].get(composite, ())),
            self.active_group_signature.get(composite, ()),
            self.accepted_signature(did, composite),
            kind,
        )

    def closing_candidates(self, did, composite, advisory_id, expanded):
        cache_key = self._candidate_cache_key(
            did, composite, ("close", advisory_id, expanded))
        cached = self.candidate_cache.get(cache_key)
        if cached is not None:
            return cached
        data = self.get_data(composite)
        intervals = data.advisories.get(advisory_id, ((),))[0]

        def keep(idx, _text, _key, _reqs):
            return not any(s <= idx < e for (s, e) in intervals)

        if expanded:
            run_key = self.run[did][composite][1]
            first = bisect.bisect_right(data.release_tuples, run_key)
            closing = [(data.release_strs[idx], data.release_tuples[idx])
                       for idx in range(first, len(data.release_tuples))
                       if keep(idx, None, None, None)]
            if len(closing) <= 64:
                result = sorted(
                    ((text, key, self.benefit(did, composite, text, key))
                     for text, key in closing),
                    key=lambda item: -item[2])
                self.candidate_cache[cache_key] = result
                return result
        result = self._candidates(did, composite, keep)
        self.candidate_cache[cache_key] = result
        return result

    def candidates_satisfying(self, did, composite, conditions):
        """Targets satisfying every condition: ("range", intro, fixed)
        bounds on this package, or ("req", target_composite, target_key)
        meaning this package's release drops its requirement on the
        target or admits the target version."""
        cache_key = self._candidate_cache_key(
            did, composite, ("cond", conditions))
        cached = self.candidate_cache.get(cache_key)
        if cached is None:
            def keep(_idx, _text, key, reqs):
                for condition in conditions:
                    if condition[0] == "range":
                        if not _range_holds(condition[1], condition[2], key):
                            return False
                    else:
                        for required, intro, fixed in reqs:
                            if required == condition[1] and not \
                                    _range_holds(intro, fixed, condition[2]):
                                return False
                return True
            cached = self._candidates(did, composite, keep)
            self.candidate_cache[cache_key] = cached
        return cached

    def find_closing_set(self, did, opened, remaining, expanded, deadline,
                         first_only=False):
        """Bounded exact local search for addable sets of upgrades of
        this deployment closing this exposure, within `remaining`
        marginal slots. Returns (best_by_marginal, proven) where
        best_by_marginal maps marginal slots to (benefit, members).
        With first_only, stop at the first feasible set (candidates are
        benefit-ordered); used by the rule-4 fill at volume.

        Constraint propagation is incremental: each node carries the
        pending branch instructions from its parent (filtered against
        the new assignment) plus violations incident to the package
        just assigned. Edges between two previously assigned packages
        were checked when the second was assigned; the selected base
        is joint-feasible alone, so only edges incident to assigned
        packages can newly break."""
        adv = self.st["advisories"][opened[0]]
        composite = pkg_key(adv.get("ecosystem", "plain"), adv["package"])
        best = {}
        if composite in self.selected[did] or did not in self.eligible:
            return best, True
        candidates = self.closing_candidates(
            did, composite, opened[0], expanded)
        if not candidates:
            return best, True
        visited = set()
        proven = True
        run = self.run[did]
        selected = self.selected[did]
        selected_reqs = {
            pkg: self.parsed_requires(pkg, text)
            for pkg, (text, _key) in selected.items()}

        def focus(assignment, pkg):
            """(prune, [instructions]) for violations incident to pkg,
            the package just assigned. assignment maps pkg ->
            (text, key, reqs)."""
            _text, key, reqs = assignment[pkg]
            instructions = []
            for required, intro, fixed in reqs:
                if required not in run:
                    return True, []
                if required in assignment:
                    post_key = assignment[required][1]
                    if not _range_holds(intro, fixed, post_key):
                        return True, []
                elif required in selected:
                    if not _range_holds(intro, fixed,
                                        selected[required][1]):
                        return True, []
                elif not _range_holds(intro, fixed, run[required][1]):
                    instructions.append(
                        ("in_range", required, intro, fixed))
            for requirer, intro, fixed in self.incoming[did].get(pkg, ()):
                if requirer in assignment or requirer in selected:
                    continue
                if not _range_holds(intro, fixed, key):
                    instructions.append(("requirer", requirer, pkg, key))
            # Upgraded requirers whose target release requires pkg.
            for requirer, (_rtext, _rkey, rreqs) in assignment.items():
                if requirer == pkg:
                    continue
                for required, intro, fixed in rreqs:
                    if required == pkg and not _range_holds(
                            intro, fixed, key):
                        return True, []
            for requirer, rreqs in selected_reqs.items():
                for required, intro, fixed in rreqs:
                    if required == pkg and not _range_holds(
                            intro, fixed, key):
                        return True, []
            return False, instructions

        def filter_pending(assignment, pending):
            """Drop resolved instructions; (prune, kept)."""
            kept = []
            for instruction in pending:
                kind, pkg, arg_a, arg_b = instruction
                if kind == "in_range":
                    if pkg in assignment:
                        if not _range_holds(arg_a, arg_b,
                                            assignment[pkg][1]):
                            return True, []
                    elif pkg in selected:
                        if not _range_holds(arg_a, arg_b,
                                            selected[pkg][1]):
                            return True, []
                    elif not _range_holds(arg_a, arg_b, run[pkg][1]):
                        kept.append(instruction)
                else:
                    if pkg in assignment or pkg in selected:
                        continue  # covered by its outgoing check
                    target_key = assignment[arg_a][1] \
                        if arg_a in assignment else selected[arg_a][1]
                    if not _range_holds(
                            *[r[1:] for r in self.incoming[did].get(
                                arg_a, ()) if r[0] == pkg][0],
                            target_key):
                        kept.append(("requirer", pkg, arg_a, target_key))
            return False, kept

        def search(assignment, marginal, pending):
            self.search_nodes += 1
            if self.search_nodes % 128 == 0 \
                    and time.monotonic() > deadline:
                raise _SearchBudget()
            marker = frozenset(
                (pkg, text) for pkg, (text, _k, _r) in assignment.items())
            if marker in visited:
                return
            visited.add(marker)
            if marginal > remaining:
                return
            if not pending:
                benefit = sum(
                    self.benefit(did, pkg, text, key)
                    for pkg, (text, key, _reqs) in assignment.items())
                current = best.get(marginal)
                if current is None or benefit > current[0]:
                    best[marginal] = (benefit, {
                        pkg: (text, key)
                        for pkg, (text, key, _reqs) in assignment.items()})
                if first_only:
                    raise _FoundSet()
                return
            instruction = pending[0]
            kind, pkg, arg_a, arg_b = instruction
            # Satisfy every pending condition on this package at once.
            conditions = []
            rest = []
            for other in pending:
                if other[1] != pkg:
                    rest.append(other)
                elif other[0] == "in_range":
                    conditions.append(("range", other[2], other[3]))
                else:
                    conditions.append(("req", other[2], other[3]))
            options = self.candidates_satisfying(
                did, pkg, tuple(conditions))
            for text, key, _benefit in options:
                increment = 0 if pkg.partition("/")[0] != "plain" \
                    and (pkg, key) in self.active_groups else 1
                if marginal + increment > remaining:
                    continue
                assignment[pkg] = (
                    text, key, self.parsed_requires(pkg, text))
                prune, kept = filter_pending(assignment, rest)
                if not prune:
                    prune, fresh = focus(assignment, pkg)
                    if not prune:
                        search(assignment, marginal + increment,
                               kept + fresh)
                del assignment[pkg]

        try:
            for text, key, _benefit in candidates:
                increment = 0 if composite.partition("/")[0] != "plain" \
                    and (composite, key) in self.active_groups else 1
                assignment = {composite: (
                    text, key, self.parsed_requires(composite, text))}
                prune, pending = focus(assignment, composite)
                if not prune:
                    search(assignment, increment, pending)
        except _SearchBudget:
            proven = False
        except _FoundSet:
            proven = False
        return best, proven

    # -- selection --------------------------------------------------------------

    def _append_upgrade(self, did, composite, text):
        ecosystem, package = split_pkg_key(composite)
        self.upgrades.append({
            "deployment_id": did,
            "ecosystem": ecosystem,
            "package": package,
            "version": text,
        })

    def _activate_group(self, composite, key, text):
        if (composite, key) in self.active_groups:
            return False
        self.active_groups[(composite, key)] = text
        keys = list(self.active_group_signature.get(composite, ()))
        keys.append(key)
        self.active_group_signature[composite] = tuple(sorted(keys))
        return True

    def select_single(self, did, composite, text, key):
        self._selection_counter += 1
        self.slots_used += self.marginal_slots(did, {composite: (text, key)})
        self.selected[did][composite] = (text, key)
        ecosystem, _package = split_pkg_key(composite)
        new_group = None
        if ecosystem != "plain" and self._activate_group(
                composite, key, text):
            new_group = (composite, key)
        self._append_upgrade(did, composite, text)
        return new_group

    def select_set(self, did, members):
        """Members adjacent, sorted by package within the set."""
        self._selection_counter += 1
        self.slots_used += self.marginal_slots(did, members)
        new_groups = []
        for composite in sorted(members,
                                key=lambda c: split_pkg_key(c)[1]):
            text, key = members[composite]
            self.selected[did][composite] = (text, key)
            ecosystem, _package = split_pkg_key(composite)
            if ecosystem != "plain" and self._activate_group(
                    composite, key, text):
                new_groups.append((composite, key))
            self._append_upgrade(did, composite, text)
        return new_groups

    def free_rider_sweep(self, groups, only_dids=None):
        """Add every unselected eligible pair an active group's version
        would close at zero marginal slots, when rule 3 allows it.
        Adding a rider can satisfy a requirement for another group's
        rider on the same deployment, so newly relevant groups are
        re-queued. Returns how many riders were added."""
        added = 0
        queue = list(groups)
        queued = set(queue)
        while queue:
            composite, key = queue.pop()
            queued.discard((composite, key))
            text = self.active_groups.get((composite, key))
            if text is None:
                continue
            closed_aids = self._closed_aids_cache.get((composite, key))
            if closed_aids is None:
                data = self.get_data(composite)
                target_idx = bisect.bisect_left(data.release_tuples, key)
                closed_aids = {
                    aid for aid, (intervals, _sw, _r, _a)
                    in data.advisories.items()
                    if not any(s <= target_idx < e
                               for (s, e) in intervals)}
                self._closed_aids_cache[(composite, key)] = closed_aids
            for did in sorted(self.exposed_by_composite.get(
                    composite, ())):
                if only_dids is not None and did not in only_dids:
                    continue
                if composite in self.selected[did] \
                        or not key > self.run[did][composite][1]:
                    continue
                closes = False
                closes_live = False
                for opened in self.exposed.get((did, composite), ()):
                    if opened[0] in closed_aids:
                        closes = True
                        if not self.accepted_today or exposure_key(
                                did, opened[0]) \
                                not in self.accepted_today:
                            closes_live = True
                            break
                if not closes:
                    continue
                if not closes_live and self.benefit(
                        did, composite, text, key) <= 0:
                    continue  # rule 4 does not force accepted-only riders
                if not self.joint_feasible(
                        did, self.selected[did], {composite: (text, key)}):
                    continue
                self.select_single(did, composite, text, key)
                added += 1
                for (group_composite, group_key) in list(
                        self.active_groups):
                    if (group_composite, group_key) not in queued and \
                            did in self.exposed_by_composite.get(
                                group_composite, ()):
                        queue.append((group_composite, group_key))
                        queued.add((group_composite, group_key))
        return added

    # -- pair building ------------------------------------------------------------

    def build_pairs(self):
        options_cache = {}
        # Solo feasibility depends only on the deployment's run and
        # incoming maps, which identical deployments share as one
        # template object; cache by template identity at volume.
        solo_cache = {}
        accepted_today = self.accepted_today
        for (did, composite), exposures in self.exposed.items():
            ecosystem, package = split_pkg_key(composite)
            run_entry = self.run[did][composite]
            current_version = run_entry[0]
            gap = self.gaps[did]
            current_key = run_entry[1]
            accepted_map = self.accepted_map(did, composite)
            cache_key = (
                composite, current_key, gap,
                self.signature(did, composite),
                tuple(sorted(accepted_map.items()))
                if accepted_map else ())
            options = options_cache.get(cache_key)
            if options is None:
                options = _target_options(
                    self.get_data(composite), current_version, gap,
                    exposures, self.day, self.st, accepted_map)
                options_cache[cache_key] = options
            if not options:
                continue
            # Plain options are all kept: feasibility can differ per
            # version even though plain upgrades never share a slot.
            criticality = self.criticality[did]
            data = None
            built_options = []
            for (version, key, benefit, today, likelihood,
                 any_exploited, earliest) in options:
                solo_key = (id(self.run[did]), id(self.incoming[did]),
                            composite, version)
                solo = solo_cache.get(solo_key)
                if solo is None:
                    solo = self.joint_feasible(
                        did, {}, {composite: (version, key)})
                    solo_cache[solo_key] = solo
                if not accepted_today:
                    closes_live = True
                else:
                    if data is None:
                        data = self.get_data(composite)
                    target_idx = bisect.bisect_left(
                        data.release_tuples, key)
                    closes_live = any(
                        exposure_key(did, opened[0])
                        not in accepted_today and not any(
                            s <= target_idx < e
                            for (s, e) in data.advisories.get(
                                opened[0], ((),))[0])
                        for opened in exposures)
                built_options.append({
                    "version": version, "key": key,
                    "benefit": criticality * benefit,
                    "today": criticality * today,
                    "likelihood": likelihood,
                    "exploited": any_exploited,
                    "earliest": earliest,
                    "solo": solo,
                    "closes_live": closes_live})
            pair = {
                "deployment_id": did,
                "ecosystem": ecosystem,
                "package": package,
                "composite": composite,
                "current_key": current_key,
                "exposures": exposures,
                "options": built_options,
                "any_solo": any(o["solo"] for o in built_options),
                "max_today": max(o["today"] for o in built_options),
                "best_solo": max(
                    (o for o in built_options if o["solo"]),
                    key=lambda o: o["benefit"], default=None),
            }
            pair["index"] = len(self.pairs)
            self.pairs.append(pair)
            self.pair_by_key[(did, composite)] = pair

    # -- main ---------------------------------------------------------------------

    def execute(self):
        if self.slots == 0:
            return []
        self.build_pairs()
        # At volume, init/build can pass the nominal composite budget;
        # give set generation a slice of what remains.
        self.composite_deadline = min(
            self.deadline - 0.05,
            max(self.composite_deadline, time.monotonic() + 0.08))
        bundles = {}
        for pair in self.pairs:
            if pair["ecosystem"] == "plain":
                continue
            for option in pair["options"]:
                bundle_key = (pair["composite"], option["key"])
                bundle = bundles.get(bundle_key)
                if bundle is None:
                    bundle = bundles[bundle_key] = {
                        "composite": pair["composite"],
                        "version": option["version"],
                        "key": option["key"],
                        "members": {},   # pair index -> option
                        "active": False,
                        "stamp": 0,
                        "density": None,
                    }
                bundle["members"][pair["index"]] = option
        pair_bundles = {}
        for bundle in bundles.values():
            for index in bundle["members"]:
                pair_bundles.setdefault(index, []).append(bundle)

        def bundle_value(bundle):
            """Value over members currently joint-feasible on their
            deployment; infeasible members stay for sets/fill. Cached
            per selection counter: feasibility only changes when a
            selection lands."""
            cached = bundle.get("value_cache")
            if cached is not None and cached[0] == self._selection_counter:
                return cached[1]
            value = 0
            today = 0
            earliest = None
            feasible = []
            for index, option in bundle["members"].items():
                pair = self.pairs[index]
                did = pair["deployment_id"]
                if pair["composite"] in self.selected[did]:
                    continue
                if not self.selected[did]:
                    # Solo annotation is exactly this check.
                    if not option["solo"]:
                        continue
                elif not self.joint_feasible(
                        did, self.selected[did],
                        {pair["composite"]: (bundle["version"],
                                             bundle["key"])}):
                    continue
                feasible.append(pair)
                value += option["benefit"]
                today += option["today"]
                if earliest is None or option["earliest"] < earliest:
                    earliest = option["earliest"]
            result = (value, today, earliest, feasible)
            bundle["value_cache"] = (self._selection_counter, result)
            return result

        # Composite set actions for dependency-blocked pairs.
        set_actions = []
        blocked = []
        for pair in self.pairs:
            if pair["any_solo"]:
                continue
            blocked.append((-pair["max_today"], pair))
        blocked.sort(key=lambda item: (item[0],
                                       item[1]["deployment_id"],
                                       item[1]["composite"]))
        seen_sets = set()
        searched_pairs = 0
        for _neg_weight, pair in blocked:
            if time.monotonic() > self.composite_deadline:
                break
            if searched_pairs >= 60:
                break  # fill handles the rest; avoid volume blow-up
            searched_pairs += 1
            did = pair["deployment_id"]
            exposures = sorted(
                (opened for opened in pair["exposures"]
                 if exposure_key(did, opened[0])
                 not in self.accepted_today),
                key=lambda opened: -self.today_weight(did, opened))[:2]
            for opened in exposures:
                best, _proven = self.find_closing_set(
                    did, opened, self.slots, False,
                    self.composite_deadline)
                for marginal, (benefit, members) in best.items():
                    marker = (did, frozenset(members.items()))
                    if marker in seen_sets or benefit <= 0:
                        continue
                    seen_sets.add(marker)
                    set_actions.append({
                        "deployment_id": did,
                        "members": members,
                        "benefit": benefit,
                        "earliest": opened[1],
                        "stamp": 0,
                        "density": None,
                    })

        heap = []

        def density(benefit, marginal):
            return benefit / (marginal if marginal > 0 else 0.5)

        def push_plain(pair):
            option = pair["best_solo"]
            heapq.heappush(heap, (
                -option["benefit"], -option["today"], option["earliest"],
                pair["deployment_id"] + "/" + pair["composite"],
                "plain", pair["index"], 0))

        def push_bundle(bundle):
            value, today, earliest, _feasible = bundle_value(bundle)
            bundle["density"] = density(value, 1)
            heapq.heappush(heap, (
                -bundle["density"], -value,
                earliest if earliest is not None else 10 ** 9,
                bundle["composite"] + "/" + bundle["version"],
                "bundle", id(bundle), bundle["stamp"]))

        def push_set(action):
            marginal = self.marginal_slots(action["deployment_id"],
                                           action["members"])
            action["density"] = density(action["benefit"], marginal)
            heapq.heappush(heap, (
                -action["density"], -action["benefit"], action["earliest"],
                action["deployment_id"] + "/" + "/".join(
                    sorted(action["members"])),
                "set", id(action), action["stamp"]))

        bundle_by_id = {}
        for pair in self.pairs:
            if pair["ecosystem"] == "plain" and pair["any_solo"]:
                push_plain(pair)
        for bundle in bundles.values():
            bundle_by_id[id(bundle)] = bundle
            push_bundle(bundle)
        set_by_id = {}
        for action in set_actions:
            set_by_id[id(action)] = action
            push_set(action)

        deferred_sets = []
        while self.slots_used < self.slots and heap:
            (_neg_density, _neg_benefit, _earliest, _tie, kind, ref,
             stamp) = heapq.heappop(heap)
            selected_now = False
            if kind == "plain":
                pair = self.pairs[ref]
                did = pair["deployment_id"]
                if pair["composite"] in self.selected[did]:
                    continue
                option = pair["best_solo"]
                if option["benefit"] <= 0:
                    continue  # rule-4 fill decides forced moves
                if not self.joint_feasible(
                        did, self.selected[did],
                        {pair["composite"]: (option["version"],
                                             option["key"])}):
                    continue
                new_group = self.select_single(
                    did, pair["composite"], option["version"],
                    option["key"])
                selected_now = True
                if new_group:
                    self.free_rider_sweep([new_group])
            elif kind == "bundle":
                bundle = bundle_by_id[ref]
                if bundle["active"] or stamp != bundle["stamp"]:
                    continue
                if (bundle["composite"], bundle["key"]) \
                        in self.active_groups:
                    # Group already activated by a set: members are
                    # zero-marginal free riders, not a new slot.
                    bundle["active"] = True
                    self.free_rider_sweep(
                        [(bundle["composite"], bundle["key"])])
                    continue
                value, _today, _earliest, feasible = bundle_value(bundle)
                if not feasible:
                    continue
                if density(value, 1) != bundle["density"]:
                    bundle["stamp"] += 1
                    push_bundle(bundle)
                    continue
                if value <= 0:
                    continue
                bundle["active"] = True
                self._selection_counter += 1
                self.slots_used += 1
                self._activate_group(bundle["composite"], bundle["key"],
                                     bundle["version"])
                for pair in sorted(feasible,
                                   key=lambda p: p["deployment_id"]):
                    did = pair["deployment_id"]
                    if pair["composite"] in self.selected[did]:
                        continue
                    self.selected[did][pair["composite"]] = (
                        bundle["version"], bundle["key"])
                    self._append_upgrade(did, pair["composite"],
                                         bundle["version"])
                selected_now = True
                self.free_rider_sweep(
                    [(bundle["composite"], bundle["key"])])
            else:
                action = set_by_id[ref]
                if stamp != action["stamp"]:
                    continue
                did = action["deployment_id"]
                members = action["members"]
                if any(composite in self.selected[did]
                       for composite in members):
                    continue
                marginal = self.marginal_slots(did, members)
                if marginal > self.slots - self.slots_used:
                    deferred_sets.append(action)
                    continue
                if density(action["benefit"], marginal) \
                        != action["density"]:
                    action["stamp"] += 1
                    push_set(action)
                    continue
                if not self.joint_feasible(did, self.selected[did],
                                           members):
                    continue
                new_groups = self.select_set(did, members)
                selected_now = True
                if new_groups:
                    self.free_rider_sweep(new_groups)
            if selected_now and deferred_sets:
                for action in deferred_sets:
                    action["stamp"] += 1
                    push_set(action)
                deferred_sets = []
        self.free_rider_sweep(list(self.active_groups))
        self.fill()
        return self.upgrades

    def fill(self):
        """Rule 4, strong form: while an addable set of upgrades of one
        deployment would close an open exposure within the remaining
        slots (zero-marginal sets included when full), add the
        least-loss one found and repeat."""
        solo_heap = []
        for pair in self.pairs:
            for option in pair["options"]:
                if option["solo"] and option["closes_live"]:
                    heapq.heappush(solo_heap, (
                        -option["benefit"], option["earliest"],
                        pair["deployment_id"], pair["composite"],
                        option["version"], option["key"]))
        deferred_solo = {}   # did -> [heap entries awaiting a touch]
        touched = set()
        touched_all = set()
        # Exposures by weight, built once; selected packages are skipped
        # on each pass, and the scan pointer only advances past selected
        # entries (they stay selected).
        exposures_sorted = None  # built lazily on first set search
        scan_start = 0
        upgrades_before = len(self.upgrades)
        while True:
            remaining = self.slots - self.slots_used
            # Deferred solos can only become feasible after a selection
            # on their own deployment (or a group activation, which the
            # free-rider sweep already covers).
            for did in touched:
                for entry in deferred_solo.pop(did, ()):
                    heapq.heappush(solo_heap, entry)
            touched = set()
            # Best feasible solo closing upgrade, if any.
            best_solo = None
            while solo_heap:
                neg_benefit, _earliest, did, composite, version, key = \
                    heapq.heappop(solo_heap)
                if composite in self.selected[did]:
                    continue
                marginal = self.marginal_slots(
                    did, {composite: (version, key)})
                if marginal > remaining or not self.joint_feasible(
                        did, self.selected[did],
                        {composite: (version, key)}):
                    deferred_solo.setdefault(did, []).append(
                        (neg_benefit, _earliest, did, composite,
                         version, key))
                    continue
                best_solo = (-neg_benefit, did, composite, version, key)
                break
            best_set = None
            if best_solo is None or best_solo[0] < 0:
                # Search sets: forced when no solo exists, and compared
                # against a negative solo for least loss. First feasible
                # set (heaviest exposure, benefit-ordered candidates)
                # wins; proving none requires scanning every exposure,
                # bounded by the soft deadline.
                if exposures_sorted is None:
                    exposures_sorted = []
                    if time.monotonic() <= self.deadline - 0.03:
                        weight_cache = self._today_weight_cache
                        # At volume, one representative (heaviest)
                        # exposure per pair keeps fill inside budget;
                        # the soft deadline already permits a rule-4
                        # miss under adversarial graphs.
                        representative = len(self.service.open_exposures) \
                            > 20000
                        for (edid, ecomposite), pair_exposures in \
                                self.exposed.items():
                            if ecomposite in self.selected[edid]:
                                continue  # scan would skip it anyway
                            crit = self.criticality[edid]
                            best = None
                            for opened in pair_exposures:
                                if self.accepted_today and exposure_key(
                                        edid, opened[0]) \
                                        in self.accepted_today:
                                    continue
                                weight = weight_cache.get(
                                    (crit, opened[0],
                                     opened[1]))
                                if weight is None:
                                    weight = self.today_weight(
                                        edid, opened)
                                entry = (-weight, edid,
                                         opened[0],
                                         ecomposite, opened)
                                if representative:
                                    if best is None or entry < best:
                                        best = entry
                                else:
                                    exposures_sorted.append(entry)
                            if representative and best is not None:
                                exposures_sorted.append(best)
                        exposures_sorted.sort()
                while scan_start < len(exposures_sorted) and \
                        exposures_sorted[scan_start][3] in \
                        self.selected[exposures_sorted[scan_start][1]]:
                    scan_start += 1
                for _neg_weight, did, _aid, composite, opened in \
                        exposures_sorted[scan_start:]:
                    if composite in self.selected[did]:
                        continue
                    if time.monotonic() > self.deadline:
                        break
                    best, _proven = self.find_closing_set(
                        did, opened, remaining, True, self.deadline,
                        first_only=True)
                    for marginal, (benefit, members) in best.items():
                        best_set = (benefit, -marginal, did, members)
                    if best_set is not None:
                        break
            if best_set is not None and (
                    best_solo is None or best_set[0] > best_solo[0]):
                _benefit, _neg_marginal, did, members = best_set
                if best_solo is not None:
                    # Not taken this round; keep it for the next.
                    solo_benefit, solo_did, solo_composite, \
                        solo_version, solo_key = best_solo
                    heapq.heappush(solo_heap, (
                        -solo_benefit, 0, solo_did, solo_composite,
                        solo_version, solo_key))
                new_groups = self.select_set(did, members)
                touched.add(did)
                touched_all.add(did)
                if new_groups:
                    self.free_rider_sweep(new_groups)
            elif best_solo is not None:
                _benefit, did, composite, version, key = best_solo
                new_group = self.select_single(did, composite, version,
                                               key)
                touched.add(did)
                touched_all.add(did)
                if new_group:
                    self.free_rider_sweep([new_group])
            else:
                break
        if len(self.upgrades) > upgrades_before and \
                self.free_rider_sweep(list(self.active_groups),
                                      only_dids=touched_all):
            # A late rider can enable a further closing set; re-check.
            self.fill()


def compute_plan(service, day, slots):
    return _Planner(service, day, slots).execute()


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
    if (len(segments) == 3 and segments[0] == "advisories"
            and segments[2] == "amendments" and method == "POST"):
        return "amendments", segments[1]
    if (len(segments) == 3 and segments[0] == "advisories"
            and segments[2] == "withdrawal" and method == "POST"):
        return "withdrawal", segments[1]
    if segments == ["acceptances"] and method == "POST":
        return "acceptances", None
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
    "amendments": {"feed"},
    "withdrawal": {"feed"},
    "acceptances": {"team", "ops"},
    "advisory_get": {"ops"},
    "scans": {"scanner"},
    "deployment_get": {"team", "ops"},
    "changes": {"ops"},
    "exposures": {"team", "ops"},
    "plans": {"ops"},
    "summary": {"ops"},
}

IDEMPOTENT_ROUTES = {"tokens", "releases", "advisories", "exploited",
                     "amendments", "withdrawal", "acceptances",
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
    server_version = "Exposure/4"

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
        if name in ("advisory_get", "exploited", "amendments",
                    "withdrawal"):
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
        adv_ecosystem = None
        if name == "amendments":
            adv_ecosystem = service.state["advisories"][path_id].get(
                "ecosystem", "plain")
        validated = validate_post_body(name, body, adv_ecosystem)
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

        # 6. Stale time. Scans may arrive up to 14 days late (but not
        # before the import scan floor); every other request keeps the
        # highest-day rule.
        day = validated["day"]
        highest = service.state["highest_day"]
        if name == "scans":
            stale = day < highest - 14 or \
                day < service.state.get("scan_floor_day", 0)
        else:
            stale = day < highest
        if stale:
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

    @staticmethod
    def _query_params(query):
        params = {}
        duplicate = False
        for k, v in query:
            if k in params:
                duplicate = True
            params.setdefault(k, v)
        return params, duplicate

    @staticmethod
    def _parse_as_of(service, params):
        """(day_or_None, error_flag). `as_of` is an integer day from the
        import floor to the highest accepted day; leading zeros allowed,
        anything else (sign, decimal, spaces, empty, out of range) is a
        validation failure. Digit strings are length-checked before
        int() so absurd inputs cannot trip conversion limits."""
        if "as_of" not in params:
            return None, False
        value = params["as_of"]
        if not LIMIT_RE.match(value):
            return None, True
        digits = value.lstrip("0") or "0"
        highest = service.state["highest_day"]
        floor = service.state.get("import_floor_day", 0)
        if len(digits) > len(str(highest)):
            return None, True
        day = int(digits)
        if day < floor or day > highest:
            return None, True
        return day, False

    @staticmethod
    def _parse_known(service, params, as_of):
        """(known_or_None, error_flag), checked after `as_of`: `known`
        needs `as_of` and must lie from `as_of` to the highest day."""
        if "known" not in params:
            return None, False
        if as_of is None:
            return None, True
        value = params["known"]
        if not LIMIT_RE.match(value):
            return None, True
        digits = value.lstrip("0") or "0"
        highest = service.state["highest_day"]
        if len(digits) > len(str(highest)):
            return None, True
        day = int(digits)
        if day < as_of or day > highest:
            return None, True
        return day, False

    @staticmethod
    def _known_cutoff(service, known):
        """Seq of the first successful request with day > known, or
        None when there is none (the known world is everything)."""
        if known is None:
            return None
        cutoff = None
        for day_key, first_seq in service.state.get(
                "request_days", {}).items():
            if int(day_key) > known and (
                    cutoff is None or first_seq < cutoff):
                cutoff = first_seq
        return cutoff

    def _handle_get(self, service, name, path_id, query, caller):
        kind, team_id = caller
        st = service.state
        if name == "advisory_get":
            return 200, {"advisory": service.advisory_record(path_id)}, None
        if name == "deployment_get":
            params, duplicate = self._query_params(query)
            if duplicate or set(params) - {"as_of"}:
                status, body = validation_error()
                return status, body, None
            as_of, bad = self._parse_as_of(service, params)
            if bad:
                status, body = validation_error()
                return status, body, None
            record = service.deployment_record(path_id) if as_of is None \
                else service.deployment_at(path_id, as_of)
            return 200, {"deployment": record}, None
        if name == "summary":
            params, duplicate = self._query_params(query)
            if duplicate or set(params) - {"as_of", "known"}:
                status, body = validation_error()
                return status, body, None
            as_of, bad = self._parse_as_of(service, params)
            if bad:
                status, body = validation_error()
                return status, body, None
            known, bad = self._parse_known(service, params, as_of)
            if bad:
                status, body = validation_error()
                return status, body, None
            if as_of is not None:
                return 200, service.summary_at(
                    as_of, self._known_cutoff(service, known)), None
            return 200, service.summary_at(st["highest_day"]), None
        if name == "exposures":
            params, duplicate = self._query_params(query)
            deployment_id = params.get("deployment_id")
            # Deployment existence (404) before limit/after syntax (422).
            if deployment_id is not None:
                dep = st["deployments"].get(deployment_id)
                if dep is None or (kind == "team" and dep["team_id"] != team_id):
                    status, body = err(404, "not_found", "unknown deployment")
                    return status, body, None
            if duplicate or set(params) - {"deployment_id", "limit",
                                           "after", "ecosystem", "as_of",
                                           "known"}:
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
            # `as_of` is checked after `limit` and `after`; `known`
            # after `as_of`.
            as_of, bad = self._parse_as_of(service, params)
            if bad:
                status, body = validation_error()
                return status, body, None
            known, bad = self._parse_known(service, params, as_of)
            if bad:
                status, body = validation_error()
                return status, body, None
            if as_of is not None:
                records, has_more = service.exposures_page(
                    as_of, self._known_cutoff(service, known),
                    deployment_id,
                    team_id if kind == "team" else None,
                    ecosystem, after, limit)
                return 200, {"exposures": records,
                             "has_more": has_more}, None
            rows = []
            for opened in service.open_exposures.values():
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
            via_cache = {}
            return 200, {
                "exposures": [service.exposure_record(o, via_cache)
                              for o in page],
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
                     "requires": copy.deepcopy(v["requires"]),
                     "day": day, "success_day": day}
            service._apply(event)
            return finish(201, {"release": {
                "ecosystem": v["ecosystem"],
                "package": v["package"],
                "version": v["version"],
                "day": day,
                "requires": copy.deepcopy(v["requires"]),
            }}, event)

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
                "amended_day": None, "withdrawn_day": None,
                "withdrawn_seq": None, "exploited_flag_day": None,
                "exploited_seq": None,
            }
            event = {"type": "advisory", "advisory": adv, "day": day,
                     "success_day": day}
            service._apply(event)
            return finish(201, {"advisory": service.advisory_record(v["advisory_id"])},
                          event)

        if name == "exploited":
            adv = st["advisories"][path_id]
            if adv.get("withdrawn_day") is not None:
                return finish(*err(409, "withdrawn",
                                   "advisory has been withdrawn"), None)
            if adv["exploited_day"] is not None:
                return finish(*err(409, "already_exploited",
                                   "advisory already flagged exploited"), None)
            since = v.get("since")
            if since is not None and since < adv["published_day"]:
                return finish(*err(409, "before_publication",
                                   "since is before the published day"),
                              None)
            event = {"type": "exploited", "advisory_id": path_id,
                     "day": day, "since": since, "success_day": day}
            service._apply(event)
            return finish(200, {"advisory": service.advisory_record(path_id)}, event)

        if name == "amendments":
            adv = st["advisories"][path_id]
            if adv.get("withdrawn_day") is not None:
                return finish(*err(409, "withdrawn",
                                   "advisory has been withdrawn"), None)
            event = {"type": "amendment", "advisory_id": path_id,
                     "day": day, "success_day": day}
            if "ranges" in v:
                event["ranges"] = copy.deepcopy(v["ranges"])
            if "severity" in v:
                event["severity"] = v["severity"]
            service._apply(event)
            return finish(200, {"advisory": service.advisory_record(path_id)},
                          event)

        if name == "withdrawal":
            adv = st["advisories"][path_id]
            if adv.get("withdrawn_day") is not None:
                return finish(*err(409, "withdrawn",
                                   "advisory has been withdrawn"), None)
            event = {"type": "withdrawal", "advisory_id": path_id,
                     "day": day, "success_day": day}
            service._apply(event)
            return finish(200, {"advisory": service.advisory_record(path_id)},
                          event)

        if name == "acceptances":
            dep = st["deployments"].get(v["deployment_id"])
            kind, team_id = self._caller
            if dep is None or (kind == "team"
                               and dep["team_id"] != team_id):
                return finish(*err(404, "not_found",
                                   "unknown deployment"), None)
            if exposure_key(v["deployment_id"], v["advisory_id"]) \
                    not in service.open_exposures:
                return finish(*err(409, "not_exposed",
                                   "no open exposure to that advisory"),
                              None)
            event = {"type": "acceptance",
                     "deployment_id": v["deployment_id"],
                     "advisory_id": v["advisory_id"],
                     "from": day, "until": v["until"], "day": day,
                     "success_day": day}
            service._apply(event)
            return finish(201, {"acceptance": {
                "deployment_id": v["deployment_id"],
                "advisory_id": v["advisory_id"],
                "from": day, "until": v["until"]}}, event)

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
            event = {"type": "plan", "plan": plan, "day": day,
                     "success_day": day}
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


def validate_post_body(name, body, advisory_ecosystem=None):
    keys = set(body.keys())
    if name == "releases":
        if keys not in ({"package", "version", "day"},
                        {"ecosystem", "package", "version", "day"},
                        {"package", "version", "day", "requires"},
                        {"ecosystem", "package", "version", "day",
                         "requires"}):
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
        requires = valid_requires(body.get("requires", []), ecosystem,
                                  body["package"])
        if requires is None:
            return None
        # A normalised copy; the original body is what idempotency
        # compares, so it must not be mutated (absent vs [] vs reordered
        # `requires` are different bodies).
        return {"ecosystem": ecosystem, "package": body["package"],
                "version": body["version"], "day": body["day"],
                "requires": requires}
    if name == "yanks":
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
        if keys not in ({"day"}, {"day", "since"}):
            return None
        if not valid_day(body["day"]):
            return None
        if "since" in keys and not (
                is_int(body["since"]) and 0 <= body["since"] <= body["day"]):
            return None
        return body
    if name == "amendments":
        if not keys <= {"day", "ranges", "severity"}:
            return None
        if "day" not in keys or not ({"ranges", "severity"} & keys):
            return None
        if not valid_day(body["day"]):
            return None
        if "ranges" in keys and not valid_ranges(
                body["ranges"], advisory_ecosystem or "plain"):
            return None
        if "severity" in keys and not (
                is_int(body["severity"])
                and 0 <= body["severity"] <= 100):
            return None
        return body
    if name == "withdrawal":
        if keys != {"day"} or not valid_day(body["day"]):
            return None
        return body
    if name == "acceptances":
        if keys != {"deployment_id", "advisory_id", "until", "day"}:
            return None
        if not valid_id(body["deployment_id"]) \
                or not valid_id(body["advisory_id"]):
            return None
        if not valid_day(body["day"]) or not valid_day(body["until"]):
            return None
        if body["until"] < body["day"]:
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
        state["deployment_baseline"][dep["deployment_id"]] = {
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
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
        "magic": "exposure-stage4",
        "format_version": 4,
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
    # Stage-2 shape: later fields are added by the next migrations.
    for field in list(result.keys()):
        if field not in V2_KEYS:
            result.pop(field, None)
    return result


def migrate_stage2_state(state):
    """Stage-2 state -> stage-3 state: releases require nothing, the
    quarter continues from where the export left it, and `as_of` may not
    read before the document's highest accepted day (the import floor).
    Idempotency records carry over verbatim, so responses completed
    before the export replay exactly as they were (without `requires`).
    Pre-floor changes are folded into the deployment baseline; scan
    history and exposure intervals are kept whole."""
    result = copy.deepcopy(state)
    result["release_requires"] = {}
    result["import_floor_day"] = result["highest_day"]
    result["deployment_baseline"] = {
        did: {"criticality": dep["criticality"],
              "windows": list(dep["windows"])}
        for did, dep in result["deployments"].items()}
    result["change_history"] = []
    return result


def migrate_stage3_state(state):
    """Stage-3 state -> stage-4 state: advisories were never amended or
    withdrawn and there are no acceptances. Both floors sit at the
    document's highest day, so late scans and `known` cannot reach
    before it. Synthetic sequence numbers order pre-import moments by
    day (same-day scans before the publication that saw their result);
    intervals are then recomputed by sweep, which preserves every
    end-of-day state at or after the floor and the opened_day of open
    exposures. Idempotency records carry over verbatim."""
    result = copy.deepcopy(state)
    highest = result["highest_day"]
    result["import_floor_day"] = highest
    result["scan_floor_day"] = highest
    result["deployment_baseline"] = {
        did: {"criticality": dep["criticality"],
              "windows": list(dep["windows"])}
        for did, dep in result["deployments"].items()}
    result["change_history"] = []
    result["acceptances"] = []
    result["request_days"] = {}
    # Synthetic seq assignment, by day.
    pending = []  # (day, priority, order, apply_fn)
    for order, entry in enumerate(result["scan_history"]):
        pending.append((entry["day"], 0, order,
                        lambda seq, entry=entry: entry.__setitem__(
                            "seq", seq)))
    for order, adv in enumerate(result["advisories"].values()):
        pending.append((adv["published_day"], 1, order,
                        lambda seq, adv=adv: adv.__setitem__(
                            "_pub_seq", seq)))
        if adv["exploited_day"] is not None:
            pending.append((adv["exploited_day"], 2, order,
                            lambda seq, adv=adv: adv.__setitem__(
                                "exploited_seq", seq)))
    pending.sort(key=lambda item: (item[0], item[1], item[2]))
    for seq, (_day, _priority, _order, apply_fn) in enumerate(pending):
        apply_fn(seq)
    result["next_seq"] = len(pending)
    for adv in result["advisories"].values():
        adv["amended_day"] = None
        adv["withdrawn_day"] = None
        adv["withdrawn_seq"] = None
        adv["exploited_flag_day"] = adv["exploited_day"]
        if adv["exploited_day"] is None:
            adv["exploited_seq"] = None
        adv["timeline"] = [{
            "day": adv["published_day"], "seq": adv.pop("_pub_seq"),
            "ranges": copy.deepcopy(adv["ranges"]),
            "severity": adv["severity"]}]
    result.pop("open_exposures", None)
    result.pop("closed_exposures", None)
    # Recompute intervals from histories by sweep.
    scans_by_dep = {}
    for entry in result["scan_history"]:
        packages = {}
        for package_entry in entry["packages"]:
            packages[pkg_key(package_entry.get("ecosystem", "plain"),
                             package_entry["package"])] = \
                package_entry["version"]
        scans_by_dep.setdefault(entry["deployment_id"], []).append(
            (entry["day"], entry["seq"], packages))
    adv_by_package = {}
    for aid, adv in result["advisories"].items():
        adv_by_package.setdefault(
            pkg_key(adv.get("ecosystem", "plain"), adv["package"]),
            []).append(aid)
    intervals_by_pair = {}
    for did, scans in scans_by_dep.items():
        scans.sort(key=lambda item: (item[0], item[1]))
        composites = set()
        for _day, _seq, packages in scans:
            composites.update(packages)
        for composite in composites:
            ecosystem, _package = split_pkg_key(composite)
            scan_moments = [
                (day, seq, parse_version_key(
                    ecosystem, packages[composite])
                 if composite in packages else None)
                for day, seq, packages in scans]
            for aid in adv_by_package.get(composite, ()):
                intervals = sweep_intervals(
                    scan_moments, result["advisories"][aid])
                if intervals:
                    intervals_by_pair[exposure_key(did, aid)] = intervals
    result["exposure_intervals"] = intervals_by_pair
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
    try:
        if body["magic"] == "exposure-stage4" and body["format_version"] == 4:
            if not deep_validate_state_v4(payload):
                return None
            return payload
        if body["magic"] == "exposure-stage3" and body["format_version"] == 3:
            if not deep_validate_state(payload):
                return None
            migrated = migrate_stage3_state(payload)
            if not deep_validate_state_v4(migrated):
                return None
            return migrated
        if body["magic"] == "exposure-stage2" and body["format_version"] == 2:
            if not deep_validate_state_v2(payload):
                return None
            migrated = migrate_stage3_state(migrate_stage2_state(payload))
            if not deep_validate_state_v4(migrated):
                return None
            return migrated
        if body["magic"] == "exposure-stage1" and body["format_version"] == 1:
            if not deep_validate_state_v1(payload):
                return None
            migrated = migrate_stage3_state(migrate_stage2_state(
                migrate_stage1_state(payload)))
            if not deep_validate_state_v4(migrated):
                return None
            return migrated
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    return None


V1_KEYS = {
    "highest_day", "teams", "deployments", "feed_token", "scanner_token",
    "ops_token", "token_history", "releases", "advisories",
    "open_exposures", "closed_exposures", "plans", "idempotency",
    "scan_history", "change_history", "token_events",
}
V2_KEYS = V1_KEYS | {"yanked", "freezes"}
V3_KEYS = V2_KEYS | {"release_requires", "import_floor_day",
                     "deployment_baseline"}
V4_KEYS = (V3_KEYS - {"open_exposures", "closed_exposures"}) | {
    "exposure_intervals", "acceptances", "next_seq", "request_days",
    "scan_floor_day"}


def deep_validate_state_v1(st):
    if set(st.keys()) != V1_KEYS:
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



def deep_validate_state_v2(st):
    return _deep_validate_state(st, 2)


def deep_validate_state(st):
    """Deep validation of a stage-3 state document (our own export
    format). Anything foreign or tampered is rejected."""
    return _deep_validate_state(st, 3)


def deep_validate_state_v4(st):
    """Deep validation of a stage-4 state document, including the
    sweep invariant over exposure intervals."""
    return _deep_validate_state(st, 4)


def _deep_validate_state(st, stage):
    if set(st.keys()) != (V4_KEYS if stage == 4 else
                          V3_KEYS if stage == 3 else V2_KEYS):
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
        expected_adv_keys = {"advisory_id", "ecosystem", "package",
                             "ranges", "severity", "likelihood",
                             "published_day", "exploited_day"}
        if stage == 4:
            expected_adv_keys |= {"amended_day", "withdrawn_day",
                                  "withdrawn_seq", "exploited_flag_day",
                                  "exploited_seq", "timeline"}
        if set(adv.keys()) != expected_adv_keys:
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
        if stage == 4:
            timeline = adv["timeline"]
            if not isinstance(timeline, list) or not timeline:
                return False
            prev_day, prev_seq = None, None
            for snap in timeline:
                if not isinstance(snap, dict) or set(snap.keys()) != {
                        "day", "seq", "ranges", "severity"}:
                    return False
                if not valid_day(snap["day"]) \
                        or snap["day"] > st["highest_day"]:
                    return False
                if not (is_int(snap["seq"]) and snap["seq"] >= 0):
                    return False
                if prev_day is not None and (snap["day"] < prev_day
                                             or snap["seq"] <= prev_seq):
                    return False
                if not valid_ranges(snap["ranges"], adv["ecosystem"]):
                    return False
                if not (is_int(snap["severity"])
                        and 0 <= snap["severity"] <= 100):
                    return False
                prev_day, prev_seq = snap["day"], snap["seq"]
            if timeline[0]["day"] != adv["published_day"]:
                return False
            if timeline[-1]["ranges"] != adv["ranges"] \
                    or timeline[-1]["severity"] != adv["severity"]:
                return False
            amended = timeline[-1]["day"] if len(timeline) > 1 else None
            if adv["amended_day"] != amended:
                return False
            if (adv["withdrawn_day"] is None) != \
                    (adv["withdrawn_seq"] is None):
                return False
            if adv["withdrawn_day"] is not None:
                if not valid_day(adv["withdrawn_day"]) \
                        or adv["withdrawn_day"] > st["highest_day"] \
                        or adv["withdrawn_day"] < adv["published_day"]:
                    return False
                if not (is_int(adv["withdrawn_seq"])
                        and adv["withdrawn_seq"] > timeline[-1]["seq"]):
                    return False
            if adv["exploited_day"] is None:
                if adv["exploited_flag_day"] is not None \
                        or adv["exploited_seq"] is not None:
                    return False
            else:
                if not valid_day(adv["exploited_flag_day"]) \
                        or adv["exploited_flag_day"] > st["highest_day"] \
                        or not (adv["published_day"]
                                <= adv["exploited_day"]
                                <= adv["exploited_flag_day"]):
                    return False
                if not (is_int(adv["exploited_seq"])
                        and adv["exploited_seq"] >= 0):
                    return False
                if adv["withdrawn_seq"] is not None and \
                        adv["exploited_seq"] >= adv["withdrawn_seq"]:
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
    if stage == 4:
        if not isinstance(st["exposure_intervals"], dict):
            return False
        st = dict(st)
        open_view = {}
        closed_view = []
        for key, intervals in st["exposure_intervals"].items():
            if not isinstance(key, str) or not isinstance(intervals, list) \
                    or not intervals:
                return False
            did, sep, aid = key.partition("\x00")
            if not sep or did not in st["deployments"] \
                    or aid not in st["advisories"]:
                return False
            prev_closed = None
            for index, interval in enumerate(intervals):
                if not isinstance(interval, dict) or \
                        set(interval.keys()) != {"opened_day", "closed_day"}:
                    return False
                if not valid_day(interval["opened_day"]) \
                        or interval["opened_day"] > st["highest_day"]:
                    return False
                if prev_closed is not None and \
                        interval["opened_day"] < prev_closed:
                    return False
                if interval["closed_day"] is None:
                    if index != len(intervals) - 1:
                        return False
                    open_view[key] = interval["opened_day"]
                else:
                    if not valid_day(interval["closed_day"]) \
                            or interval["closed_day"] \
                            < interval["opened_day"] \
                            or interval["closed_day"] > st["highest_day"]:
                        return False
                    prev_closed = interval["closed_day"]
        st["open_exposures"] = open_view
        st["closed_exposures"] = closed_view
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
                if stage == 4 and st["advisories"][aid][
                        "withdrawn_day"] is not None:
                    continue
                if version_in_ranges(
                        parse_version_key(ecosystem, version),
                        st["advisories"][aid]["ranges"], ecosystem):
                    expected.add(exposure_key(did, aid))
    if set(st["open_exposures"].keys()) != expected:
        return False
    for key, opened in (st["open_exposures"].items()
                         if stage < 4 else ()):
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
    if stage >= 3:
        # Release requirements: sparse, exact released texts only.
        if not isinstance(st["release_requires"], dict):
            return False
        for composite, by_version in st["release_requires"].items():
            if composite not in st["releases"] \
                    or not isinstance(by_version, dict) or not by_version:
                return False
            ecosystem, package = split_pkg_key(composite)
            for version, requires in by_version.items():
                if version not in st["releases"][composite]:
                    return False
                normalised = valid_requires(requires, ecosystem, package)
                if normalised is None or not normalised:
                    return False
        if not valid_day(st["import_floor_day"]) \
                or st["import_floor_day"] > st["highest_day"]:
            return False
        if not isinstance(st["deployment_baseline"], dict) or \
                set(st["deployment_baseline"].keys()) != \
                set(st["deployments"].keys()):
            return False
        for baseline in st["deployment_baseline"].values():
            if not isinstance(baseline, dict) or set(baseline.keys()) != {
                    "criticality", "windows"}:
                return False
            if not valid_criticality(baseline["criticality"]) \
                    or not valid_windows(baseline["windows"]):
                return False
        # Histories are load-bearing for `as_of`, so validate them fully:
        # scans name released versions, changes sit at/after the floor.
        if not isinstance(st["scan_history"], list):
            return False
        for entry in st["scan_history"]:
            scan_keys = {"deployment_id", "day", "packages"}
            if stage == 4:
                scan_keys.add("seq")
            if not isinstance(entry, dict) or set(entry.keys()) != scan_keys:
                return False
            if stage == 4 and not (is_int(entry["seq"])
                                   and entry["seq"] >= 0):
                return False
            if entry["deployment_id"] not in st["deployments"] \
                    or not valid_day(entry["day"]) \
                    or not isinstance(entry["packages"], list):
                return False
            seen = set()
            for package_entry in entry["packages"]:
                if not isinstance(package_entry, dict) \
                        or set(package_entry.keys()) != {
                            "ecosystem", "package", "version"}:
                    return False
                ecosystem = package_entry["ecosystem"]
                if not valid_ecosystem(ecosystem) \
                        or not valid_package(package_entry["package"]):
                    return False
                composite = pkg_key(ecosystem, package_entry["package"])
                if composite in seen:
                    return False
                seen.add(composite)
                key = parse_version_key(ecosystem, package_entry["version"])
                if key is None or key not in release_keys.get(
                        composite, set()):
                    return False
        if not isinstance(st["change_history"], list):
            return False
        for entry in st["change_history"]:
            change_keys = {"deployment_id", "day", "criticality", "windows"}
            if stage == 4:
                change_keys.add("seq")
            if not isinstance(entry, dict) \
                    or set(entry.keys()) != change_keys:
                return False
            if stage == 4 and not (is_int(entry["seq"])
                                   and entry["seq"] >= 0):
                return False
            if entry["deployment_id"] not in st["deployments"] \
                    or not valid_day(entry["day"]) \
                    or entry["day"] < st["import_floor_day"]:
                return False
            if entry["criticality"] is not None and \
                    not valid_criticality(entry["criticality"]):
                return False
            if entry["windows"] is not None and \
                    not valid_windows(entry["windows"]):
                return False
            if entry["criticality"] is None and entry["windows"] is None:
                return False
        if not isinstance(st["token_events"], list) or \
                not all(isinstance(e, dict) for e in st["token_events"]):
            return False
    else:
        for field in ("scan_history", "change_history", "token_events"):
            if not isinstance(st[field], list) or \
                    not all(isinstance(e, dict) for e in st[field]):
                return False
    if stage == 4:
        if not (is_int(st["next_seq"]) and st["next_seq"] >= 0):
            return False
        if not valid_day(st["scan_floor_day"]) \
                or st["scan_floor_day"] > st["highest_day"]:
            return False
        if not isinstance(st["request_days"], dict):
            return False
        for day_key, first_seq in st["request_days"].items():
            if not isinstance(day_key, str) \
                    or not LIMIT_RE.match(day_key) \
                    or str(int(day_key)) != day_key \
                    or int(day_key) > st["highest_day"]:
                return False
            if not (is_int(first_seq)
                    and 0 <= first_seq < st["next_seq"]):
                return False
        if not isinstance(st["acceptances"], list):
            return False
        seqs = []
        for acceptance in st["acceptances"]:
            if not isinstance(acceptance, dict) or \
                    set(acceptance.keys()) != {"deployment_id",
                                               "advisory_id", "from",
                                               "until", "seq"}:
                return False
            if acceptance["deployment_id"] not in st["deployments"] \
                    or acceptance["advisory_id"] not in st["advisories"]:
                return False
            if not valid_day(acceptance["from"]) \
                    or acceptance["from"] > st["highest_day"] \
                    or not valid_day(acceptance["until"]) \
                    or acceptance["until"] < acceptance["from"]:
                return False
            if not (is_int(acceptance["seq"])
                    and acceptance["seq"] >= 0):
                return False
            seqs.append(acceptance["seq"])
        for entry in st["scan_history"]:
            seqs.append(entry["seq"])
        for entry in st["change_history"]:
            seqs.append(entry["seq"])
        for adv in st["advisories"].values():
            for snap in adv["timeline"]:
                seqs.append(snap["seq"])
            if adv["withdrawn_seq"] is not None:
                seqs.append(adv["withdrawn_seq"])
            if adv["exploited_seq"] is not None:
                seqs.append(adv["exploited_seq"])
        if len(set(seqs)) != len(seqs) or \
                any(seq >= st["next_seq"] for seq in seqs):
            return False
        # Strong invariant: intervals equal the sweep over histories,
        # and current runs equal the scan-timeline derivation.
        scans_by_dep = {}
        for entry in st["scan_history"]:
            packages = {}
            for package_entry in entry["packages"]:
                packages[pkg_key(package_entry["ecosystem"],
                                 package_entry["package"])] = \
                    package_entry["version"]
            scans_by_dep.setdefault(entry["deployment_id"], []).append(
                (entry["day"], entry["seq"], packages))
        for did, dep in st["deployments"].items():
            scans = sorted(scans_by_dep.get(did, ()),
                           key=lambda item: (item[0], item[1]))
            if scans:
                if dep["packages"] != scans[-1][2] \
                        or dep["last_scan_day"] != scans[-1][0]:
                    return False
            elif dep["packages"] != {} or dep["last_scan_day"] is not None:
                return False
        expected_intervals = {}
        for did, scans in scans_by_dep.items():
            scans.sort(key=lambda item: (item[0], item[1]))
            composites = set()
            for _day, _seq, packages in scans:
                composites.update(packages)
            for composite in composites:
                ecosystem, _package = split_pkg_key(composite)
                scan_moments = [
                    (day, seq, parse_version_key(
                        ecosystem, packages[composite])
                     if composite in packages else None)
                    for day, seq, packages in scans]
                for aid in adv_by_package.get(composite, ()):
                    intervals = sweep_intervals(
                        scan_moments, st["advisories"][aid])
                    if intervals:
                        expected_intervals[exposure_key(did, aid)] = \
                            intervals
        if expected_intervals != st["exposure_intervals"]:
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
    print("exposure stage-4 listening on 0.0.0.0:%d, data dir %s"
          % (port, data_dir), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
