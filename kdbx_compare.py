#!/usr/bin/env python3
"""
kdbx-compare - Pairwise comparison of KeePass databases

Compares two or more .kdbx files that share the same master password and prints the
differences in the terminal. Designed for Nextcloud conflict copies where it is unclear
which copy contains which changes.

The tool is strictly read-only; it never writes to a .kdbx file.

Passwords and protected fields are masked by default. They are compared using a randomly
salted hash generated for each run, so the output does not reveal their plaintext. Use
--show-secrets to print plaintext values.
"""

import argparse
import difflib
import getpass
import hashlib
import hmac
import os
import secrets
import shutil
import sys
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError, HeaderChecksumError, PayloadChecksumError


# Exit codes (scriptable)
EXIT_IDENTICAL = 0
EXIT_DIFFERENCES = 1
EXIT_ERROR = 2

# Standard string fields in a KeePass entry. Everything else is a custom field.
STANDARD_FIELDS = ("Title", "UserName", "Password", "URL", "Notes")

# Random salt per run for fingerprints of protected values.
# This makes fingerprints comparable within a run (all a comparison needs), without
# revealing plaintext across runs. A truncated, unsalted SHA-256 could expose weak passwords.
_FINGERPRINT_SALT = secrets.token_bytes(32)

# Maximum number of lines printed for a multiline field diff without --full
MAX_DIFF_LINES = 10

# Maximum length of single-line values in the output (without --full)
MAX_VALUE_LEN = 100

# Output column width for field names
LABEL_WIDTH = 14


class CompareError(Exception):
    """An error affecting a single file that should be reported to the user."""


# ---------------------------------------------------------------------------
# Datenmodell
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EntryRecord:
    """
    Normalized snapshot of an entry, independent of pykeepass.

    This record deliberately never contains binary data: attachments are represented
    only by hashes of their contents. The test databases are 17-28 MB and consist almost
    entirely of attachments; retaining the bytes would require hundreds of MB per file.
    """

    uuid: str
    group_path: tuple
    title: str
    username: str
    url: str
    notes: str
    tags: tuple
    password_fp: str  # gesalzener Fingerprint, siehe _fingerprint()
    password_plain: Optional[str]  # populated only with --show-secrets
    custom: tuple  # ((name, wert), ...) - ungeschuetzte Custom Fields
    custom_protected: tuple  # ((name, fingerprint), ...) - geschuetzte Custom Fields
    custom_protected_plain: tuple  # ((name, plaintext), ...), only with --show-secrets
    attachments: tuple  # ((dateiname, inhalts-hash), ...)
    expires: bool
    expiry_time: Optional[datetime]
    mtime: Optional[datetime]
    ctime: Optional[datetime]
    in_recyclebin: bool

    @property
    def display_path(self) -> str:
        """Entry path for output, e.g. 'Network/Switch/SW-01'."""
        return "/".join(list(self.group_path) + [self.title or "(untitled)"])


@dataclass(frozen=True)
class GroupRecord:
    """Normalized snapshot of a group."""

    uuid: str
    path: tuple
    name: str
    notes: str

    @property
    def display_path(self) -> str:
        return "/".join(self.path) or "(root)"


@dataclass
class DbSnapshot:
    """All data needed from a KDBX file for comparison."""

    path: str
    entries: dict  # uuid -> EntryRecord
    groups: dict  # uuid -> GroupRecord

    @property
    def label(self) -> str:
        return os.path.basename(self.path)


@dataclass(frozen=True)
class FieldDiff:
    """A single differing field."""

    name: str
    value_a: Optional[str]
    value_b: Optional[str]
    is_secret: bool = False
    multiline: bool = False


@dataclass(frozen=True)
class AttachmentDiff:
    """A differing attachment. Status: 'only_a' | 'only_b' | 'changed'."""

    filename: str
    status: str


@dataclass
class EntryDiff:
    """An entry that exists on both sides but differs."""

    uuid: str
    a: EntryRecord
    b: EntryRecord
    fields: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    recreated: bool = False  # per Titel/Pfad gematcht statt per UUID

    @property
    def has_changes(self) -> bool:
        return bool(self.fields or self.attachments)

    @property
    def only_moved(self) -> bool:
        """True if only the group path changed."""
        return (
            not self.attachments
            and len(self.fields) == 1
            and self.fields[0].name == "Group"
        )

    @property
    def newer_side(self) -> Optional[str]:
        """'A', 'B', or None: which side has the newer modification time."""
        if self.a.mtime is None or self.b.mtime is None or self.a.mtime == self.b.mtime:
            return None
        return "A" if self.a.mtime > self.b.mtime else "B"


@dataclass
class DbDiff:
    """
    Complete comparison result for two databases.

    Each differing entry appears in exactly one category. Categories follow a fixed
    precedence so that nothing is reported twice:
      1. recyclebin - recycle bin status differs (deleted in one copy)
      2. moved      - only the group changed
      3. changed    - everything else
    """

    a: DbSnapshot
    b: DbSnapshot
    only_in_a: list = field(default_factory=list)
    only_in_b: list = field(default_factory=list)
    recyclebin: list = field(default_factory=list)
    moved: list = field(default_factory=list)
    changed: list = field(default_factory=list)
    groups_only_in_a: list = field(default_factory=list)
    groups_only_in_b: list = field(default_factory=list)
    groups_changed: list = field(default_factory=list)
    identical_count: int = 0

    @property
    def has_differences(self) -> bool:
        return bool(
            self.only_in_a
            or self.only_in_b
            or self.recyclebin
            or self.moved
            or self.changed
            or self.groups_only_in_a
            or self.groups_only_in_b
            or self.groups_changed
        )


# ---------------------------------------------------------------------------
# Extraktion
# ---------------------------------------------------------------------------


def _fingerprint(value: Optional[str]) -> str:
    """Salted fingerprint of a secret value.

    Unset values produce an empty string so "field missing" and "field is empty"
    remain distinguishable.
    """
    if value is None:
        return ""
    digest = hmac.new(_FINGERPRINT_SALT, value.encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()[:8]


def _as_path_tuple(value) -> tuple:
    """Normalize a pykeepass path to a tuple of group names.

    pykeepass >= 4.0 returns a list; older versions return a '/'-delimited string.
    """
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(p for p in value.split("/") if p)
    return tuple(str(p) for p in value)


def _split_string_fields(entry):
    """Read an entry's string fields, including their Protected flags.

    entry.custom_properties returns all custom fields but does not indicate which
    are protected, so read the XML element directly. If that fails (another
    pykeepass version), fall back to custom_properties and treat values as unprotected.
    """
    plain = {}
    protected = {}
    try:
        elements = entry._element.findall("String")
    except AttributeError:
        elements = None

    if elements is None:
        for key, value in (entry.custom_properties or {}).items():
            plain[key] = value
        return plain, protected

    for element in elements:
        key_node = element.find("Key")
        value_node = element.find("Value")
        if key_node is None or key_node.text is None:
            continue
        key = key_node.text
        if key in STANDARD_FIELDS:
            continue
        value = "" if value_node is None or value_node.text is None else value_node.text
        is_protected = (
            value_node is not None
            and str(value_node.attrib.get("Protected", "")).lower() == "true"
        )
        if is_protected:
            protected[key] = value
        else:
            plain[key] = value
    return plain, protected


def _binary_hashes(kp) -> dict:
    """Hash the database attachment pool once: index -> SHA-256.

    In KDBX 4.x, attachments are stored in the Inner Header and entries reference
    them by index. Hashing the pool once is much cheaper than looking up
    attachment.binary for each entry, and shared attachments are processed only once.
    """
    hashes = {}
    binaries = getattr(kp, "binaries", None)
    if not binaries:
        return hashes
    for index, blob in enumerate(binaries):
        if blob is None:
            continue
        if isinstance(blob, str):
            blob = blob.encode("utf-8")
        hashes[index] = hashlib.sha256(blob).hexdigest()
    return hashes


def _entry_attachments(entry, binary_hashes: dict) -> tuple:
    """Return an entry's attachments as ((filename, content hash), ...).

    KeePass allows duplicate filenames in an entry; suffix duplicates with '#2',
    '#3', and so on to keep them distinct.
    """
    result = {}
    try:
        attachments = entry.attachments or []
    except Exception:
        return ()

    for attachment in attachments:
        filename = getattr(attachment, "filename", None) or "(ohne Namen)"
        digest = binary_hashes.get(getattr(attachment, "id", None))
        if digest is None:
            # KDBX 3.x or dangling reference: retrieve the content directly
            try:
                blob = attachment.binary
                digest = hashlib.sha256(blob).hexdigest() if blob is not None else "?"
            except Exception:
                digest = "?"
        name = filename
        counter = 2
        while name in result:
            name = f"{filename}#{counter}"
            counter += 1
        result[name] = digest
    return tuple(sorted(result.items()))


def load_snapshot(
    path: str, password: Optional[str], keyfile: Optional[str], show_secrets: bool
) -> DbSnapshot:
    """Open a KDBX file and build a DbSnapshot from it.

    The PyKeePass instance is released after extraction so attachment bytes can
    be freed.

    Raises:
        CompareError: for an incorrect password or a corrupt or missing file.
    """
    if not os.path.isfile(path):
        raise CompareError(f"File not found: {path}")

    try:
        kp = PyKeePass(path, password=password, keyfile=keyfile)
    except CredentialsError:
        raise CompareError(f"Incorrect master password or keyfile: {os.path.basename(path)}")
    except (HeaderChecksumError, PayloadChecksumError) as exc:
        raise CompareError(f"Corrupt file ({exc.__class__.__name__}): {os.path.basename(path)}")
    except Exception as exc:
        raise CompareError(f"Could not open ({exc.__class__.__name__}: {exc}): {os.path.basename(path)}")

    binary_hashes = _binary_hashes(kp)

    recyclebin_path = ()
    recyclebin = getattr(kp, "recyclebin_group", None)
    if recyclebin is not None:
        recyclebin_path = _as_path_tuple(recyclebin.path)

    entries = {}
    for entry in kp.entries:
        group_path = _as_path_tuple(entry.group.path if entry.group is not None else None)
        plain_custom, protected_custom = _split_string_fields(entry)
        in_recyclebin = bool(recyclebin_path) and group_path[: len(recyclebin_path)] == recyclebin_path

        record = EntryRecord(
            uuid=entry.uuid.hex,
            group_path=group_path,
            title=entry.title or "",
            username=entry.username or "",
            url=entry.url or "",
            notes=entry.notes or "",
            tags=tuple(sorted(entry.tags or ())),
            password_fp=_fingerprint(entry.password),
            password_plain=entry.password if show_secrets else None,
            custom=tuple(sorted(plain_custom.items())),
            custom_protected=tuple(
                sorted((k, _fingerprint(v)) for k, v in protected_custom.items())
            ),
            custom_protected_plain=(
                tuple(sorted(protected_custom.items())) if show_secrets else ()
            ),
            attachments=_entry_attachments(entry, binary_hashes),
            expires=bool(entry.expires),
            expiry_time=entry.expiry_time if entry.expires else None,
            mtime=entry.mtime,
            ctime=entry.ctime,
            in_recyclebin=in_recyclebin,
        )
        entries[record.uuid] = record

    groups = {}
    for group in kp.groups:
        if getattr(group, "is_root_group", False):
            continue
        record = GroupRecord(
            uuid=group.uuid.hex,
            path=_as_path_tuple(group.path),
            name=group.name or "",
            notes=group.notes or "",
        )
        groups[record.uuid] = record

    del kp
    return DbSnapshot(path=path, entries=entries, groups=groups)


# ---------------------------------------------------------------------------
# Diff
# ---------------------------------------------------------------------------


@dataclass
class DiffOptions:
    """Options that affect comparison behavior."""

    compare_attachments: bool = True
    include_times: bool = False
    show_secrets: bool = False


def _compare_custom(a: EntryRecord, b: EntryRecord, opts: DiffOptions) -> list:
    """Compare unprotected and protected custom fields."""
    diffs = []

    map_a, map_b = dict(a.custom), dict(b.custom)
    for name in sorted(set(map_a) | set(map_b)):
        if map_a.get(name) != map_b.get(name):
            value_a, value_b = map_a.get(name), map_b.get(name)
            diffs.append(
                FieldDiff(
                    name=f"Field {name}",
                    value_a=value_a,
                    value_b=value_b,
                    multiline="\n" in (value_a or "") or "\n" in (value_b or ""),
                )
            )

    prot_a, prot_b = dict(a.custom_protected), dict(b.custom_protected)
    plain_a, plain_b = dict(a.custom_protected_plain), dict(b.custom_protected_plain)
    for name in sorted(set(prot_a) | set(prot_b)):
        if prot_a.get(name) != prot_b.get(name):
            if opts.show_secrets:
                value_a, value_b = plain_a.get(name), plain_b.get(name)
            else:
                value_a, value_b = prot_a.get(name), prot_b.get(name)
            diffs.append(
                FieldDiff(
                    name=f"Field {name}",
                    value_a=value_a,
                    value_b=value_b,
                    is_secret=not opts.show_secrets,
                )
            )
    return diffs


def _compare_attachments(a: EntryRecord, b: EntryRecord) -> list:
    """Compare two entries' attachments using their content hashes."""
    diffs = []
    map_a, map_b = dict(a.attachments), dict(b.attachments)
    for name in sorted(set(map_a) | set(map_b)):
        if name not in map_b:
            diffs.append(AttachmentDiff(name, "nur_a"))
        elif name not in map_a:
            diffs.append(AttachmentDiff(name, "nur_b"))
        elif map_a[name] != map_b[name]:
            diffs.append(AttachmentDiff(name, "geaendert"))
    return diffs


def compare_entries(a: EntryRecord, b: EntryRecord, opts: DiffOptions) -> EntryDiff:
    """Compare two entries field by field."""
    diff = EntryDiff(uuid=a.uuid, a=a, b=b)

    if a.group_path != b.group_path:
        diff.fields.append(
        FieldDiff("Group", "/".join(a.group_path) or "(root)", "/".join(b.group_path) or "(root)")
        )
    if a.title != b.title:
        diff.fields.append(FieldDiff("Title", a.title, b.title))
    if a.username != b.username:
        diff.fields.append(FieldDiff("Username", a.username, b.username))
    if a.password_fp != b.password_fp:
        if opts.show_secrets:
            diff.fields.append(FieldDiff("Password", a.password_plain, b.password_plain))
        else:
            diff.fields.append(FieldDiff("Password", a.password_fp, b.password_fp, is_secret=True))
    if a.url != b.url:
        diff.fields.append(FieldDiff("URL", a.url, b.url))
    if a.notes != b.notes:
        diff.fields.append(FieldDiff("Notes", a.notes, b.notes, multiline=True))
    if a.tags != b.tags:
        diff.fields.append(FieldDiff("Tags", ", ".join(a.tags), ", ".join(b.tags)))

    if a.expires != b.expires or (a.expires and b.expires and a.expiry_time != b.expiry_time):
        diff.fields.append(
            FieldDiff("Expiry", _format_expiry(a), _format_expiry(b))
        )

    if a.in_recyclebin != b.in_recyclebin:
        diff.fields.append(
            FieldDiff(
                "Recycle bin",
                "in recycle bin" if a.in_recyclebin else "active",
                "in recycle bin" if b.in_recyclebin else "active",
            )
        )

    diff.fields.extend(_compare_custom(a, b, opts))

    if opts.compare_attachments:
        diff.attachments = _compare_attachments(a, b)

    if opts.include_times:
        if a.mtime != b.mtime:
            diff.fields.append(FieldDiff("Modified at", _format_time(a.mtime), _format_time(b.mtime)))
        if a.ctime != b.ctime:
            diff.fields.append(FieldDiff("Created at", _format_time(a.ctime), _format_time(b.ctime)))

    return diff


def _recreation_key(record: EntryRecord) -> tuple:
    """Key used to recognize a recreated entry."""
    return (record.group_path, record.title, record.username)


def diff_snapshots(a: DbSnapshot, b: DbSnapshot, opts: DiffOptions) -> DbDiff:
    """
    Compare two snapshots. Pure function: no I/O and no pykeepass.

    Entries are primarily matched by UUID. UUIDs remain stable in Nextcloud conflict
    copies because all copies are forks of the same database, so renames and moves
    are correctly reported as changes instead of deletions plus additions.
    """
    result = DbDiff(a=a, b=b)

    common = set(a.entries) & set(b.entries)
    only_a_uuids = set(a.entries) - set(b.entries)
    only_b_uuids = set(b.entries) - set(a.entries)

    # Heuristic for "deleted and recreated": entries present on only one side by UUID
    # that reappear on the other side with the same path, title, and username.
    # Ambiguous matches are not paired and remain separate additions/deletions.
    candidates = {}
    for uuid in only_b_uuids:
        candidates.setdefault(_recreation_key(b.entries[uuid]), []).append(uuid)

    recreated_pairs = []
    for uuid in sorted(only_a_uuids):
        key = _recreation_key(a.entries[uuid])
        matches = candidates.get(key)
        if matches and len(matches) == 1:
            recreated_pairs.append((uuid, matches[0]))
            del candidates[key]

    for uuid_a, uuid_b in recreated_pairs:
        only_a_uuids.discard(uuid_a)
        only_b_uuids.discard(uuid_b)

    result.only_in_a = sorted(
        (a.entries[u] for u in only_a_uuids), key=lambda r: r.display_path.lower()
    )
    result.only_in_b = sorted(
        (b.entries[u] for u in only_b_uuids), key=lambda r: r.display_path.lower()
    )

    pairs = [(a.entries[u], b.entries[u], False) for u in common]
    pairs += [(a.entries[ua], b.entries[ub], True) for ua, ub in recreated_pairs]

    for record_a, record_b, recreated in pairs:
        entry_diff = compare_entries(record_a, record_b, opts)
        entry_diff.recreated = recreated
        if not entry_diff.has_changes and not recreated:
            result.identical_count += 1
            continue
        if record_a.in_recyclebin != record_b.in_recyclebin:
            result.recyclebin.append(entry_diff)
        elif entry_diff.only_moved:
            result.moved.append(entry_diff)
        else:
            result.changed.append(entry_diff)

    for bucket in (result.recyclebin, result.moved, result.changed):
        bucket.sort(key=lambda d: d.a.display_path.lower())

    # Groups
    result.groups_only_in_a = sorted(
        (a.groups[u] for u in set(a.groups) - set(b.groups)), key=lambda g: g.display_path.lower()
    )
    result.groups_only_in_b = sorted(
        (b.groups[u] for u in set(b.groups) - set(a.groups)), key=lambda g: g.display_path.lower()
    )
    for uuid in set(a.groups) & set(b.groups):
        group_a, group_b = a.groups[uuid], b.groups[uuid]
        if group_a.path != group_b.path or group_a.notes != group_b.notes:
            result.groups_changed.append((group_a, group_b))
    result.groups_changed.sort(key=lambda pair: pair[0].display_path.lower())

    return result


# ---------------------------------------------------------------------------
# Ausgabe
# ---------------------------------------------------------------------------


class Style:
    """ANSI-Formatierung. Ohne Farbe geben alle Methoden den Text unveraendert zurueck."""

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _wrap(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text):
        return self._wrap(text, "1")

    def dim(self, text):
        return self._wrap(text, "2")

    def red(self, text):
        return self._wrap(text, "31")

    def green(self, text):
        return self._wrap(text, "32")

    def yellow(self, text):
        return self._wrap(text, "33")

    def cyan(self, text):
        return self._wrap(text, "36")


def _format_time(value: Optional[datetime]) -> str:
    """Formatiert einen KeePass-Zeitstempel (UTC) in lokaler Zeit."""
    if value is None:
        return "-"
    try:
        return value.astimezone().strftime("%Y-%m-%d %H:%M")
    except (ValueError, OSError):
        return value.strftime("%Y-%m-%d %H:%M")


def _format_expiry(record: EntryRecord) -> str:
    if not record.expires:
        return "never expires"
    return f"expires {_format_time(record.expiry_time)}"


def _truncate(value: str, limit: int) -> str:
    if limit <= 0 or len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


def _section(style: Style, title: str, count: int, width: int) -> str:
    head = f"── {title} ({count}) "
    return style.bold(head + "─" * max(0, width - len(head)))


def _label(style: Style, name: str, indent: str):
    """Prepare the label column for a field.

    Values appear in a separate column after the field name. Names wider than the
    column (for example, long custom fields) get their own line; otherwise the value
    would run directly into the name.

    Returns:
        (head, preface, pad): line prefix for the first value, any preceding lines
        containing the name, and the indentation for continuation lines.
    """
    pad = indent + " " * LABEL_WIDTH
    if len(name) <= LABEL_WIDTH:
        return indent + style.cyan(f"{name:<{LABEL_WIDTH}}"), [], pad
    return pad, [indent + style.cyan(name)], pad


def _render_field(style: Style, fd: FieldDiff, full: bool, indent: str) -> list:
    """Render a field diff as a list of output lines."""
    value_a = fd.value_a if fd.value_a is not None else ""
    value_b = fd.value_b if fd.value_b is not None else ""

    head, preface, pad = _label(style, fd.name, indent)

    if fd.is_secret:
        a_text = value_a or style.dim("(empty)")
        b_text = value_b or style.dim("(empty)")
        return preface + [f"{head}{a_text} ≠ {b_text}  {style.dim('(masked)')}"]

    if fd.multiline and ("\n" in value_a or "\n" in value_b):
        # For multiline fields, put the name on its own line above the diff.
        lines = [indent + style.cyan(fd.name)]
        delta = list(
            difflib.unified_diff(
                value_a.splitlines(), value_b.splitlines(), lineterm="", n=1
            )
        )
        # The unified_diff headers (---, +++, @@) add no useful information here.
        delta = [line for line in delta if not line.startswith(("---", "+++", "@@"))]
        shown = delta if full else delta[:MAX_DIFF_LINES]
        for line in shown:
            if line.startswith("+"):
                lines.append(pad + style.green(line))
            elif line.startswith("-"):
                lines.append(pad + style.red(line))
            else:
                lines.append(pad + style.dim(line))
        if len(delta) > len(shown):
            lines.append(pad + style.dim(f"… {len(delta) - len(shown)} more lines (--full)"))
        return lines

    limit = 0 if full else MAX_VALUE_LEN
    a_text = _truncate(value_a, limit) if value_a else style.dim("(empty)")
    b_text = _truncate(value_b, limit) if value_b else style.dim("(empty)")
    return preface + [
        f"{head}{style.red('A: ')}{a_text}",
        f"{pad}{style.green('B: ')}{b_text}",
    ]


def _record_fields(record: EntryRecord) -> list:
    """
    All populated fields of an entry as (name, value, is_secret, multiline).

    Whether secrets appear in plaintext is inferred from the record, not passed as
    a parameter: plaintext is present only when the snapshot was loaded with
    --show-secrets. This prevents requesting plaintext that the record does not contain.

    Empty fields are omitted; printing ten "(empty)" lines per entry in a full
    listing would add noise.
    """
    fields = []
    if record.username:
        fields.append(("Username", record.username, False, False))
    if record.password_fp:
        if record.password_plain is not None:
            fields.append(("Password", record.password_plain, False, False))
        else:
            fields.append(("Password", record.password_fp, True, False))
    if record.url:
        fields.append(("URL", record.url, False, False))
    if record.notes:
        fields.append(("Notes", record.notes, False, True))
    if record.tags:
        fields.append(("Tags", ", ".join(record.tags), False, False))
    if record.expires:
        fields.append(("Expiry", _format_expiry(record), False, False))

    for name, value in record.custom:
        fields.append((f"Field {name}", value, False, "\n" in value))

    plain = dict(record.custom_protected_plain)
    for name, fingerprint in record.custom_protected:
        if name in plain:
            fields.append((f"Field {name}", plain[name], False, False))
        else:
            fields.append((f"Field {name}", fingerprint, True, False))

    for filename, _digest in record.attachments:
        fields.append(("Attachment", filename, False, False))

    fields.append(("Modified at", _format_time(record.mtime), False, False))
    return fields


def _render_value(
    style: Style, name: str, value: str, full: bool, is_secret: bool, multiline: bool, indent: str
) -> list:
    """Render a single field value (not a diff) as output lines."""
    head, preface, pad = _label(style, name, indent)

    if is_secret:
        return preface + [f"{head}{value}  {style.dim('(masked)')}"]

    if multiline and "\n" in value:
        lines = [indent + style.cyan(name)]
        rows = value.splitlines()
        shown = rows if full else rows[:MAX_DIFF_LINES]
        lines.extend(pad + row for row in shown)
        if len(rows) > len(shown):
            lines.append(pad + style.dim(f"… {len(rows) - len(shown)} more lines (--full)"))
        return lines

    limit = 0 if full else MAX_VALUE_LEN
    return preface + [f"{head}{_truncate(value, limit)}"]


def _render_record(style: Style, record: EntryRecord, marker: str, full: bool) -> list:
    """Render an entry with all populated fields (for --detail)."""
    lines = [f"  {marker}  {style.bold(record.display_path)}"]
    for name, value, is_secret, multiline in _record_fields(record):
        lines.extend(_render_value(style, name, value, full, is_secret, multiline, "       "))
    return lines


def _render_entry_diff(style: Style, diff: EntryDiff, full: bool) -> list:
    """Render a complete entry diff."""
    marks = []
    if diff.recreated:
        marks.append(style.yellow("recreated (different UUID)"))
    newer = diff.newer_side
    if newer:
        marks.append(
            style.dim(
                f"{newer} newer ({_format_time(diff.a.mtime)} / {_format_time(diff.b.mtime)})"
            )
        )
    suffix = "   " + " · ".join(marks) if marks else ""

    lines = [f"  {style.yellow('~')}  {style.bold(diff.a.display_path)}{suffix}"]
    for fd in diff.fields:
        lines.extend(_render_field(style, fd, full, indent="       "))
    for att in diff.attachments:
        text = {
            "nur_a": style.red("only in A"),
            "nur_b": style.green("only in B"),
            "geaendert": style.yellow("content differs"),
        }[att.status]
        lines.append(f"       {style.cyan('Attachment    ')}{att.filename}   {text}")
    return lines


def print_diff(
    diff: DbDiff,
    style: Style,
    full: bool,
    quiet: bool,
    out=None,
    detail: str = "none",
) -> None:
    """
    Print a comparison result in the terminal.

    detail controls whether the "Only in A" / "Only in B" sections print entries
    with all fields ('a', 'b', 'both') instead of one-line summaries ('none').

    Resolve out here instead of binding it as a default argument so a later
    redirection of sys.stdout is respected.
    """
    out = out if out is not None else sys.stdout
    width = min(shutil.get_terminal_size((100, 24)).columns, 100)
    detail_a = detail in ("a", "both")
    detail_b = detail in ("b", "both")

    def emit(text=""):
        print(text, file=out)

    emit()
    emit(style.bold("KDBX comparison"))
    emit(f"  {style.red('A')}  {diff.a.label}")
    emit(f"     {style.dim(f'{len(diff.a.entries)} entries, {len(diff.a.groups)} groups')}")
    emit(f"  {style.green('B')}  {diff.b.label}")
    emit(f"     {style.dim(f'{len(diff.b.entries)} entries, {len(diff.b.groups)} groups')}")

    if not diff.has_differences:
        emit()
        emit(style.green("  No differences - both databases are identical."))
        emit()
        return

    if not quiet:
        if diff.only_in_a:
            emit()
            emit(_section(style, "Only in A", len(diff.only_in_a), width))
            for record in diff.only_in_a:
                if detail_a:
                    emit()
                    for line in _render_record(style, record, style.red("-"), full):
                        emit(line)
                else:
                    emit(
                        f"  {style.red('-')}  {record.display_path}"
                        f"   {style.dim(record.username)}"
                        f"   {style.dim(_format_time(record.mtime))}"
                    )

        if diff.only_in_b:
            emit()
            emit(_section(style, "Only in B", len(diff.only_in_b), width))
            for record in diff.only_in_b:
                if detail_b:
                    emit()
                    for line in _render_record(style, record, style.green("+"), full):
                        emit(line)
                else:
                    emit(
                        f"  {style.green('+')}  {record.display_path}"
                        f"   {style.dim(record.username)}"
                        f"   {style.dim(_format_time(record.mtime))}"
                    )

        if diff.recyclebin:
            emit()
            emit(_section(style, "Recycle bin differences", len(diff.recyclebin), width))
            for entry_diff in diff.recyclebin:
                emit()
                for line in _render_entry_diff(style, entry_diff, full):
                    emit(line)

        if diff.moved:
            emit()
            emit(_section(style, "Moved", len(diff.moved), width))
            for entry_diff in diff.moved:
                fd = entry_diff.fields[0]
                emit(
                    f"  {style.yellow('~')}  {style.bold(entry_diff.a.title or '(ohne Titel)')}"
                    f"   {style.red(fd.value_a)} → {style.green(fd.value_b)}"
                )

        if diff.changed:
            emit()
            emit(_section(style, "Changed", len(diff.changed), width))
            for entry_diff in diff.changed:
                emit()
                for line in _render_entry_diff(style, entry_diff, full):
                    emit(line)

        group_changes = (
            len(diff.groups_only_in_a) + len(diff.groups_only_in_b) + len(diff.groups_changed)
        )
        if group_changes:
            emit()
            emit(_section(style, "Groups", group_changes, width))
            for group in diff.groups_only_in_a:
                emit(f"  {style.red('-')}  {group.display_path}   {style.dim('only in A')}")
            for group in diff.groups_only_in_b:
                emit(f"  {style.green('+')}  {group.display_path}   {style.dim('only in B')}")
            for group_a, group_b in diff.groups_changed:
                if group_a.path != group_b.path:
                    emit(
                        f"  {style.yellow('~')}  {style.red(group_a.display_path)}"
                        f" → {style.green(group_b.display_path)}"
                    )
                else:
                    emit(f"  {style.yellow('~')}  {group_a.display_path}   {style.dim('notes changed')}")

    emit()
    emit(
        style.bold("Summary  ")
        + " · ".join(
            [
                f"{len(diff.only_in_a)} only A",
                f"{len(diff.only_in_b)} only B",
                f"{len(diff.changed)} changed",
                f"{len(diff.moved)} moved",
                f"{len(diff.recyclebin)} recycle bin",
                f"{diff.identical_count} identical",
            ]
        )
    )
    emit()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def resolve_password(args) -> Optional[str]:
    """
    Get the master password.

    There is deliberately no --password VALUE option: the value would end up in
    shell history and be visible to other users in `ps`.
    """
    if args.password_env:
        value = os.environ.get(args.password_env)
        if value is None:
            raise CompareError(f"Environment variable is not set: {args.password_env}")
        return value
    if args.password_file:
        try:
            with open(args.password_file, "r", encoding="utf-8") as handle:
                return handle.readline().rstrip("\n")
        except OSError as exc:
            raise CompareError(f"Password file is not readable: {exc}")
    if args.no_password:
        return None
    return getpass.getpass("Master password: ")


def should_colorize(mode: str, stream) -> bool:
    if mode == "always":
        return True
    if mode == "never":
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kdbx_compare.py",
        description="Compare KeePass databases that share a master password and print "
        "their differences. The .kdbx files are never modified.",
        epilog="With more than two files, each additional file is compared with the first. "
        "Exit codes: 0 = identical, 1 = differences found, 2 = error.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help=".kdbx files to compare (at least two)")
    parser.add_argument("--password-env", metavar="VAR", help="read the master password from this environment variable")
    parser.add_argument("--password-file", metavar="PATH", help="read the master password from the first line of this file")
    parser.add_argument("--no-password", action="store_true", help="open without a master password (keyfile only)")
    parser.add_argument("--keyfile", metavar="PATH", help="keyfile to use in addition to the password")
    parser.add_argument("--show-secrets", action="store_true", help="print passwords and protected fields in plaintext")
    parser.add_argument("--no-attachments", action="store_true", help="skip attachment comparison")
    parser.add_argument("--include-times", action="store_true", help="treat modification/creation time as a real change")
    parser.add_argument(
        "--detail",
        choices=("none", "a", "b", "both"),
        default="none",
        help="print entries that exist only in A or B with all fields instead of "
        "as one-line summaries (default: none)",
    )
    parser.add_argument("--full", action="store_true", help="do not truncate long values or note diffs")
    parser.add_argument("--quiet", action="store_true", help="print only the summary")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="color output (default: auto)")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    style = Style(should_colorize(args.color, sys.stdout))

    if len(args.files) < 2:
        print("Error: at least two files are required.", file=sys.stderr)
        return EXIT_ERROR

    try:
        password = resolve_password(args)
    except CompareError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        return EXIT_ERROR

    if args.show_secrets:
        print(
            style.yellow(
                "Warning: --show-secrets prints passwords in plaintext "
                "(terminal scrollback, logs, redirects)."
            ),
            file=sys.stderr,
        )

    opts = DiffOptions(
        compare_attachments=not args.no_attachments,
        include_times=args.include_times,
        show_secrets=args.show_secrets,
    )

    try:
        reference = load_snapshot(args.files[0], password, args.keyfile, args.show_secrets)
    except CompareError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    exit_code = EXIT_IDENTICAL
    failures = 0

    for path in args.files[1:]:
        try:
            other = load_snapshot(path, password, args.keyfile, args.show_secrets)
        except CompareError as exc:
            # A corrupt or unrelated file must not stop the remaining comparisons.
            print(f"Error: {exc}", file=sys.stderr)
            failures += 1
            continue

        result = diff_snapshots(reference, other, opts)
        print_diff(
            result,
            style,
            full=args.full,
            quiet=args.quiet,
            detail=args.detail,
        )
        if result.has_differences:
            exit_code = EXIT_DIFFERENCES

    if failures:
        return EXIT_ERROR
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(EXIT_ERROR)
