#!/usr/bin/env python3
"""
kdbx-compare - Paarweiser Vergleich von KeePass-Datenbanken

Vergleicht zwei (oder mehr) .kdbx-Dateien, die dasselbe Master-Passwort teilen, und
gibt die Unterschiede auf dem Terminal aus. Gedacht fuer Nextcloud-Konfliktkopien
("conflicted copy"), bei denen unklar ist, welche Kopie welche Aenderungen enthaelt.

Das Tool arbeitet strikt lesend - es wird niemals eine .kdbx-Datei geschrieben.

Passwoerter und geschuetzte Felder werden per Default maskiert; verglichen wird ueber
einen pro Programmlauf zufaellig gesalzenen Hash, sodass die Ausgabe keine Rueckschluesse
auf den Klartext zulaesst. Mit --show-secrets werden die Klartextwerte ausgegeben.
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


# Exit-Codes (skriptbar)
EXIT_IDENTICAL = 0
EXIT_DIFFERENCES = 1
EXIT_ERROR = 2

# Standard-Stringfelder eines KeePass-Eintrags. Alles andere ist ein Custom Field.
STANDARD_FIELDS = ("Title", "UserName", "Password", "URL", "Notes")

# Pro Programmlauf zufaelliger Salt fuer die Fingerprints geschuetzter Werte.
# Dadurch sind Fingerprints innerhalb eines Laufs vergleichbar (mehr braucht ein
# Vergleich nicht), verraten aber ueber den Lauf hinaus nichts ueber den Klartext -
# ein abgeschnittener ungesalzener SHA-256 waere fuer schwache Passwoerter angreifbar.
_FINGERPRINT_SALT = secrets.token_bytes(32)

# Maximale Anzahl Zeilen, die ein mehrzeiliger Feld-Diff ohne --full ausgibt
MAX_DIFF_LINES = 10

# Maximale Laenge einzeiliger Werte in der Ausgabe (ohne --full)
MAX_VALUE_LEN = 100

# Spaltenbreite der Feldnamen in der Ausgabe
LABEL_WIDTH = 14


class CompareError(Exception):
    """Fehler, der eine einzelne Datei betrifft und dem Nutzer gemeldet wird."""


# ---------------------------------------------------------------------------
# Datenmodell
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EntryRecord:
    """
    Normalisierter Schnappschuss eines Eintrags - unabhaengig von pykeepass.

    Bewusst enthaelt dieser Record niemals Binaerdaten: Anhaenge sind nur als Hash
    ihres Inhalts vermerkt. Die Testdatenbanken sind 17-28 MB gross und bestehen
    fast vollstaendig aus Anhaengen; wuerde man die Bytes behalten, laege der
    Speicherbedarf bei hunderten MB pro Datei.
    """

    uuid: str
    group_path: tuple
    title: str
    username: str
    url: str
    notes: str
    tags: tuple
    password_fp: str  # gesalzener Fingerprint, siehe _fingerprint()
    password_plain: Optional[str]  # nur bei --show-secrets gefuellt
    custom: tuple  # ((name, wert), ...) - ungeschuetzte Custom Fields
    custom_protected: tuple  # ((name, fingerprint), ...) - geschuetzte Custom Fields
    custom_protected_plain: tuple  # ((name, klartext), ...), nur bei --show-secrets
    attachments: tuple  # ((dateiname, inhalts-hash), ...)
    expires: bool
    expiry_time: Optional[datetime]
    mtime: Optional[datetime]
    ctime: Optional[datetime]
    in_recyclebin: bool

    @property
    def display_path(self) -> str:
        """Pfad des Eintrags fuer die Ausgabe, z.B. 'Netz/Switch/SW-01'."""
        return "/".join(list(self.group_path) + [self.title or "(ohne Titel)"])


@dataclass(frozen=True)
class GroupRecord:
    """Normalisierter Schnappschuss einer Gruppe."""

    uuid: str
    path: tuple
    name: str
    notes: str

    @property
    def display_path(self) -> str:
        return "/".join(self.path) or "(Wurzel)"


@dataclass
class DbSnapshot:
    """Alles, was aus einer KDBX-Datei fuer den Vergleich gebraucht wird."""

    path: str
    entries: dict  # uuid -> EntryRecord
    groups: dict  # uuid -> GroupRecord

    @property
    def label(self) -> str:
        return os.path.basename(self.path)


@dataclass(frozen=True)
class FieldDiff:
    """Ein einzelnes abweichendes Feld."""

    name: str
    value_a: Optional[str]
    value_b: Optional[str]
    is_secret: bool = False
    multiline: bool = False


@dataclass(frozen=True)
class AttachmentDiff:
    """Ein abweichender Anhang. status: 'nur_a' | 'nur_b' | 'geaendert'."""

    filename: str
    status: str


@dataclass
class EntryDiff:
    """Ein Eintrag, der auf beiden Seiten existiert, sich aber unterscheidet."""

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
        """True, wenn sich ausschliesslich der Gruppenpfad geaendert hat."""
        return (
            not self.attachments
            and len(self.fields) == 1
            and self.fields[0].name == "Gruppe"
        )

    @property
    def newer_side(self) -> Optional[str]:
        """'A', 'B' oder None - welche Seite die juengere Aenderungszeit hat."""
        if self.a.mtime is None or self.b.mtime is None or self.a.mtime == self.b.mtime:
            return None
        return "A" if self.a.mtime > self.b.mtime else "B"


@dataclass
class DbDiff:
    """
    Vollstaendiges Vergleichsergebnis zweier Datenbanken.

    Jeder abweichende Eintrag landet in genau einer Kategorie. Die Zuordnung folgt
    einer festen Rangfolge, damit nichts doppelt gemeldet wird:
      1. recyclebin - Papierkorb-Status unterscheidet sich (in einer Kopie geloescht)
      2. moved      - ausschliesslich die Gruppe hat sich geaendert
      3. changed    - alles Uebrige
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
    """
    Gesalzener Fingerprint eines geheimen Wertes.

    Nicht gesetzte Werte ergeben einen leeren String, damit "Feld fehlt" und
    "Feld ist leer" unterscheidbar bleiben.
    """
    if value is None:
        return ""
    digest = hmac.new(_FINGERPRINT_SALT, value.encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()[:8]


def _as_path_tuple(value) -> tuple:
    """
    Normalisiert einen pykeepass-Pfad zu einem Tupel von Gruppennamen.

    pykeepass >= 4.0 liefert eine Liste, aeltere Versionen einen '/'-String.
    """
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(p for p in value.split("/") if p)
    return tuple(str(p) for p in value)


def _split_string_fields(entry):
    """
    Liest die String-Felder eines Eintrags inklusive ihres Protected-Flags.

    entry.custom_properties liefert zwar alle Custom Fields, verraet aber nicht,
    welche davon geschuetzt sind - deshalb wird direkt das XML-Element gelesen.
    Faellt das fehl (andere pykeepass-Version), wird auf custom_properties
    zurueckgefallen und im Zweifel alles als ungeschuetzt behandelt.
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
    """
    Hasht den Anhangs-Pool der Datenbank einmalig: Index -> SHA-256.

    In KDBX 4.x liegen alle Anhaenge im Inner Header und werden von den Eintraegen
    nur ueber einen Index referenziert. Einmal ueber den Pool zu gehen ist deutlich
    guenstiger, als pro Eintrag ueber attachment.binary nachzuschlagen - und mehrere
    Eintraege, die denselben Anhang teilen, kosten so nur einmal.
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
    """
    Anhaenge eines Eintrags als ((dateiname, inhalts-hash), ...).

    KeePass erlaubt denselben Dateinamen mehrfach pro Eintrag; Duplikate werden
    mit '#2', '#3', ... eindeutig gemacht, damit sie nicht stillschweigend
    ueberschrieben werden.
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
            # KDBX 3.x oder haengende Referenz: Inhalt direkt holen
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
    """
    Oeffnet eine KDBX-Datei und baut daraus einen DbSnapshot.

    Die PyKeePass-Instanz wird nach dem Extrahieren nicht mehr gehalten, sodass die
    Anhangs-Bytes freigegeben werden koennen.

    Raises:
        CompareError: bei falschem Passwort, defekter oder fehlender Datei.
    """
    if not os.path.isfile(path):
        raise CompareError(f"Datei nicht gefunden: {path}")

    try:
        kp = PyKeePass(path, password=password, keyfile=keyfile)
    except CredentialsError:
        raise CompareError(f"Falsches Master-Passwort oder Keyfile: {os.path.basename(path)}")
    except (HeaderChecksumError, PayloadChecksumError) as exc:
        raise CompareError(f"Datei beschaedigt ({exc.__class__.__name__}): {os.path.basename(path)}")
    except Exception as exc:
        raise CompareError(f"Konnte nicht geoeffnet werden ({exc.__class__.__name__}: {exc}): {os.path.basename(path)}")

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
    """Schalter, die das Vergleichsverhalten beeinflussen."""

    compare_attachments: bool = True
    include_times: bool = False
    show_secrets: bool = False


def _compare_custom(a: EntryRecord, b: EntryRecord, opts: DiffOptions) -> list:
    """Vergleicht ungeschuetzte und geschuetzte Custom Fields."""
    diffs = []

    map_a, map_b = dict(a.custom), dict(b.custom)
    for name in sorted(set(map_a) | set(map_b)):
        if map_a.get(name) != map_b.get(name):
            value_a, value_b = map_a.get(name), map_b.get(name)
            diffs.append(
                FieldDiff(
                    name=f"Feld {name}",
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
                    name=f"Feld {name}",
                    value_a=value_a,
                    value_b=value_b,
                    is_secret=not opts.show_secrets,
                )
            )
    return diffs


def _compare_attachments(a: EntryRecord, b: EntryRecord) -> list:
    """Vergleicht die Anhaenge zweier Eintraege ueber ihre Inhalts-Hashes."""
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
    """Vergleicht zwei Eintraege Feld fuer Feld."""
    diff = EntryDiff(uuid=a.uuid, a=a, b=b)

    if a.group_path != b.group_path:
        diff.fields.append(
            FieldDiff("Gruppe", "/".join(a.group_path) or "(Wurzel)", "/".join(b.group_path) or "(Wurzel)")
        )
    if a.title != b.title:
        diff.fields.append(FieldDiff("Titel", a.title, b.title))
    if a.username != b.username:
        diff.fields.append(FieldDiff("Benutzer", a.username, b.username))
    if a.password_fp != b.password_fp:
        if opts.show_secrets:
            diff.fields.append(FieldDiff("Passwort", a.password_plain, b.password_plain))
        else:
            diff.fields.append(FieldDiff("Passwort", a.password_fp, b.password_fp, is_secret=True))
    if a.url != b.url:
        diff.fields.append(FieldDiff("URL", a.url, b.url))
    if a.notes != b.notes:
        diff.fields.append(FieldDiff("Notizen", a.notes, b.notes, multiline=True))
    if a.tags != b.tags:
        diff.fields.append(FieldDiff("Tags", ", ".join(a.tags), ", ".join(b.tags)))

    if a.expires != b.expires or (a.expires and b.expires and a.expiry_time != b.expiry_time):
        diff.fields.append(
            FieldDiff("Ablauf", _format_expiry(a), _format_expiry(b))
        )

    if a.in_recyclebin != b.in_recyclebin:
        diff.fields.append(
            FieldDiff(
                "Papierkorb",
                "im Papierkorb" if a.in_recyclebin else "aktiv",
                "im Papierkorb" if b.in_recyclebin else "aktiv",
            )
        )

    diff.fields.extend(_compare_custom(a, b, opts))

    if opts.compare_attachments:
        diff.attachments = _compare_attachments(a, b)

    if opts.include_times:
        if a.mtime != b.mtime:
            diff.fields.append(FieldDiff("Geaendert am", _format_time(a.mtime), _format_time(b.mtime)))
        if a.ctime != b.ctime:
            diff.fields.append(FieldDiff("Erstellt am", _format_time(a.ctime), _format_time(b.ctime)))

    return diff


def _recreation_key(record: EntryRecord) -> tuple:
    """Schluessel, ueber den ein neu angelegter Eintrag wiedererkannt wird."""
    return (record.group_path, record.title, record.username)


def diff_snapshots(a: DbSnapshot, b: DbSnapshot, opts: DiffOptions) -> DbDiff:
    """
    Vergleicht zwei Schnappschuesse. Reine Funktion - kein I/O, kein pykeepass.

    Eintraege werden primaer ueber ihre UUID gematcht. Die ist bei
    Nextcloud-Konfliktkopien stabil, weil alle Kopien Forks derselben Datenbank sind
    - dadurch werden Umbenennungen und Verschiebungen korrekt als Aenderung erkannt
    und nicht als Loeschen-plus-Anlegen.
    """
    result = DbDiff(a=a, b=b)

    common = set(a.entries) & set(b.entries)
    only_a_uuids = set(a.entries) - set(b.entries)
    only_b_uuids = set(b.entries) - set(a.entries)

    # Heuristik fuer "geloescht und neu angelegt": Eintraege, die nur auf einer Seite
    # per UUID existieren, aber auf der anderen Seite unter gleichem Pfad, Titel und
    # Benutzernamen wieder auftauchen. Mehrdeutige Treffer werden bewusst nicht
    # gepaart und bleiben als separates Anlegen/Loeschen stehen.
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

    # Gruppen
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
        return "laeuft nicht ab"
    return f"laeuft ab {_format_time(record.expiry_time)}"


def _truncate(value: str, limit: int) -> str:
    if limit <= 0 or len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


def _section(style: Style, title: str, count: int, width: int) -> str:
    head = f"── {title} ({count}) "
    return style.bold(head + "─" * max(0, width - len(head)))


def _label(style: Style, name: str, indent: str):
    """
    Bereitet die Namensspalte eines Feldes auf.

    Werte stehen in einer eigenen Spalte hinter dem Feldnamen. Namen, die breiter sind
    als die Spalte (z.B. lange Custom Fields), bekommen eine eigene Zeile - sonst
    klebte der Wert direkt am Namen.

    Returns:
        (head, preface, pad) - Zeilenanfang fuer den ersten Wert, ggf. vorangestellte
        Zeilen mit dem Namen, und die Einrueckung fuer Folgezeilen.
    """
    pad = indent + " " * LABEL_WIDTH
    if len(name) <= LABEL_WIDTH:
        return indent + style.cyan(f"{name:<{LABEL_WIDTH}}"), [], pad
    return pad, [indent + style.cyan(name)], pad


def _render_field(style: Style, fd: FieldDiff, full: bool, indent: str) -> list:
    """Rendert einen Feld-Diff als Liste von Ausgabezeilen."""
    value_a = fd.value_a if fd.value_a is not None else ""
    value_b = fd.value_b if fd.value_b is not None else ""

    head, preface, pad = _label(style, fd.name, indent)

    if fd.is_secret:
        a_text = value_a or style.dim("(leer)")
        b_text = value_b or style.dim("(leer)")
        return preface + [f"{head}{a_text} ≠ {b_text}  {style.dim('(maskiert)')}"]

    if fd.multiline and ("\n" in value_a or "\n" in value_b):
        # Bei mehrzeiligen Feldern steht der Name immer allein, der Diff darunter
        lines = [indent + style.cyan(fd.name)]
        delta = list(
            difflib.unified_diff(
                value_a.splitlines(), value_b.splitlines(), lineterm="", n=1
            )
        )
        # Die Kopfzeilen von unified_diff (---, +++, @@) tragen hier nichts bei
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
            lines.append(pad + style.dim(f"… {len(delta) - len(shown)} weitere Zeilen (--full)"))
        return lines

    limit = 0 if full else MAX_VALUE_LEN
    a_text = _truncate(value_a, limit) if value_a else style.dim("(leer)")
    b_text = _truncate(value_b, limit) if value_b else style.dim("(leer)")
    return preface + [
        f"{head}{style.red('A: ')}{a_text}",
        f"{pad}{style.green('B: ')}{b_text}",
    ]


def _record_fields(record: EntryRecord) -> list:
    """
    Alle gefuellten Felder eines Eintrags als (name, wert, is_secret, multiline).

    Ob Geheimnisse im Klartext erscheinen, wird am Record selbst abgelesen und nicht
    als Parameter durchgereicht: Klartext liegt nur dann vor, wenn der Snapshot mit
    --show-secrets geladen wurde. So kann keine Kombination entstehen, in der die
    Ausgabe Klartext verlangt, den der Record gar nicht enthaelt.

    Leere Felder werden weggelassen - bei einer Volldarstellung waeren zehn Zeilen
    "(leer)" pro Eintrag nur Rauschen.
    """
    fields = []
    if record.username:
        fields.append(("Benutzer", record.username, False, False))
    if record.password_fp:
        if record.password_plain is not None:
            fields.append(("Passwort", record.password_plain, False, False))
        else:
            fields.append(("Passwort", record.password_fp, True, False))
    if record.url:
        fields.append(("URL", record.url, False, False))
    if record.notes:
        fields.append(("Notizen", record.notes, False, True))
    if record.tags:
        fields.append(("Tags", ", ".join(record.tags), False, False))
    if record.expires:
        fields.append(("Ablauf", _format_expiry(record), False, False))

    for name, value in record.custom:
        fields.append((f"Feld {name}", value, False, "\n" in value))

    plain = dict(record.custom_protected_plain)
    for name, fingerprint in record.custom_protected:
        if name in plain:
            fields.append((f"Feld {name}", plain[name], False, False))
        else:
            fields.append((f"Feld {name}", fingerprint, True, False))

    for filename, _digest in record.attachments:
        fields.append(("Anhang", filename, False, False))

    fields.append(("Geaendert am", _format_time(record.mtime), False, False))
    return fields


def _render_value(
    style: Style, name: str, value: str, full: bool, is_secret: bool, multiline: bool, indent: str
) -> list:
    """Rendert einen einzelnen Feldwert (kein Diff) als Ausgabezeilen."""
    head, preface, pad = _label(style, name, indent)

    if is_secret:
        return preface + [f"{head}{value}  {style.dim('(maskiert)')}"]

    if multiline and "\n" in value:
        lines = [indent + style.cyan(name)]
        rows = value.splitlines()
        shown = rows if full else rows[:MAX_DIFF_LINES]
        lines.extend(pad + row for row in shown)
        if len(rows) > len(shown):
            lines.append(pad + style.dim(f"… {len(rows) - len(shown)} weitere Zeilen (--full)"))
        return lines

    limit = 0 if full else MAX_VALUE_LEN
    return preface + [f"{head}{_truncate(value, limit)}"]


def _render_record(style: Style, record: EntryRecord, marker: str, full: bool) -> list:
    """Rendert einen Eintrag mit allen gefuellten Feldern (fuer --detail)."""
    lines = [f"  {marker}  {style.bold(record.display_path)}"]
    for name, value, is_secret, multiline in _record_fields(record):
        lines.extend(_render_value(style, name, value, full, is_secret, multiline, "       "))
    return lines


def _render_entry_diff(style: Style, diff: EntryDiff, full: bool) -> list:
    """Rendert einen kompletten Eintrags-Diff."""
    marks = []
    if diff.recreated:
        marks.append(style.yellow("neu angelegt (andere UUID)"))
    newer = diff.newer_side
    if newer:
        marks.append(
            style.dim(
                f"{newer} neuer ({_format_time(diff.a.mtime)} / {_format_time(diff.b.mtime)})"
            )
        )
    suffix = "   " + " · ".join(marks) if marks else ""

    lines = [f"  {style.yellow('~')}  {style.bold(diff.a.display_path)}{suffix}"]
    for fd in diff.fields:
        lines.extend(_render_field(style, fd, full, indent="       "))
    for att in diff.attachments:
        text = {
            "nur_a": style.red("nur in A"),
            "nur_b": style.green("nur in B"),
            "geaendert": style.yellow("Inhalt unterschiedlich"),
        }[att.status]
        lines.append(f"       {style.cyan('Anhang        ')}{att.filename}   {text}")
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
    Gibt ein Vergleichsergebnis auf dem Terminal aus.

    detail steuert, ob die Abschnitte "Nur in A" / "Nur in B" die Eintraege mit allen
    Feldern ausgeben ('a', 'b', 'both') statt als Einzeiler ('none').

    out wird bewusst erst hier aufgeloest und nicht als Default-Argument gebunden,
    damit eine spaeter umgeleitete sys.stdout beruecksichtigt wird.
    """
    out = out if out is not None else sys.stdout
    width = min(shutil.get_terminal_size((100, 24)).columns, 100)
    detail_a = detail in ("a", "both")
    detail_b = detail in ("b", "both")

    def emit(text=""):
        print(text, file=out)

    emit()
    emit(style.bold("KDBX-Vergleich"))
    emit(f"  {style.red('A')}  {diff.a.label}")
    emit(f"     {style.dim(f'{len(diff.a.entries)} Eintraege, {len(diff.a.groups)} Gruppen')}")
    emit(f"  {style.green('B')}  {diff.b.label}")
    emit(f"     {style.dim(f'{len(diff.b.entries)} Eintraege, {len(diff.b.groups)} Gruppen')}")

    if not diff.has_differences:
        emit()
        emit(style.green("  Keine Unterschiede - beide Datenbanken sind inhaltlich identisch."))
        emit()
        return

    if not quiet:
        if diff.only_in_a:
            emit()
            emit(_section(style, "Nur in A", len(diff.only_in_a), width))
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
            emit(_section(style, "Nur in B", len(diff.only_in_b), width))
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
            emit(_section(style, "Papierkorb-Unterschiede", len(diff.recyclebin), width))
            for entry_diff in diff.recyclebin:
                emit()
                for line in _render_entry_diff(style, entry_diff, full):
                    emit(line)

        if diff.moved:
            emit()
            emit(_section(style, "Verschoben", len(diff.moved), width))
            for entry_diff in diff.moved:
                fd = entry_diff.fields[0]
                emit(
                    f"  {style.yellow('~')}  {style.bold(entry_diff.a.title or '(ohne Titel)')}"
                    f"   {style.red(fd.value_a)} → {style.green(fd.value_b)}"
                )

        if diff.changed:
            emit()
            emit(_section(style, "Geaendert", len(diff.changed), width))
            for entry_diff in diff.changed:
                emit()
                for line in _render_entry_diff(style, entry_diff, full):
                    emit(line)

        group_changes = (
            len(diff.groups_only_in_a) + len(diff.groups_only_in_b) + len(diff.groups_changed)
        )
        if group_changes:
            emit()
            emit(_section(style, "Gruppen", group_changes, width))
            for group in diff.groups_only_in_a:
                emit(f"  {style.red('-')}  {group.display_path}   {style.dim('nur in A')}")
            for group in diff.groups_only_in_b:
                emit(f"  {style.green('+')}  {group.display_path}   {style.dim('nur in B')}")
            for group_a, group_b in diff.groups_changed:
                if group_a.path != group_b.path:
                    emit(
                        f"  {style.yellow('~')}  {style.red(group_a.display_path)}"
                        f" → {style.green(group_b.display_path)}"
                    )
                else:
                    emit(f"  {style.yellow('~')}  {group_a.display_path}   {style.dim('Notizen geaendert')}")

    emit()
    emit(
        style.bold("Zusammenfassung  ")
        + " · ".join(
            [
                f"{len(diff.only_in_a)} nur A",
                f"{len(diff.only_in_b)} nur B",
                f"{len(diff.changed)} geaendert",
                f"{len(diff.moved)} verschoben",
                f"{len(diff.recyclebin)} Papierkorb",
                f"{diff.identical_count} identisch",
            ]
        )
    )
    emit()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def resolve_password(args) -> Optional[str]:
    """
    Ermittelt das Master-Passwort.

    Es gibt bewusst kein --password WERT: der Wert landete sonst in der
    Shell-History und waere fuer andere Nutzer in `ps` sichtbar.
    """
    if args.password_env:
        value = os.environ.get(args.password_env)
        if value is None:
            raise CompareError(f"Umgebungsvariable ist nicht gesetzt: {args.password_env}")
        return value
    if args.password_file:
        try:
            with open(args.password_file, "r", encoding="utf-8") as handle:
                return handle.readline().rstrip("\n")
        except OSError as exc:
            raise CompareError(f"Passwortdatei nicht lesbar: {exc}")
    if args.no_password:
        return None
    return getpass.getpass("Master-Passwort: ")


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
        description="Vergleicht KeePass-Datenbanken mit gemeinsamem Master-Passwort "
        "und gibt die Unterschiede aus. Schreibt niemals in die .kdbx-Dateien.",
        epilog="Bei mehr als zwei Dateien wird jede weitere gegen die erste verglichen. "
        "Exit-Codes: 0 = identisch, 1 = Unterschiede gefunden, 2 = Fehler.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("files", nargs="+", metavar="DATEI", help="zu vergleichende .kdbx-Dateien (mindestens zwei)")
    parser.add_argument("--password-env", metavar="VAR", help="Master-Passwort aus dieser Umgebungsvariable lesen")
    parser.add_argument("--password-file", metavar="PFAD", help="Master-Passwort aus der ersten Zeile dieser Datei lesen")
    parser.add_argument("--no-password", action="store_true", help="ohne Master-Passwort oeffnen (nur Keyfile)")
    parser.add_argument("--keyfile", metavar="PFAD", help="Keyfile zusaetzlich zum Passwort")
    parser.add_argument("--show-secrets", action="store_true", help="Passwoerter und geschuetzte Felder im Klartext ausgeben")
    parser.add_argument("--no-attachments", action="store_true", help="Anhaenge nicht vergleichen")
    parser.add_argument("--include-times", action="store_true", help="Aenderungs-/Erstellzeit als echte Aenderung werten")
    parser.add_argument(
        "--detail",
        choices=("none", "a", "b", "both"),
        default="none",
        help="Eintraege, die nur in A bzw. nur in B existieren, mit allen Feldern "
        "ausgeben statt als Einzeiler (Default: none)",
    )
    parser.add_argument("--full", action="store_true", help="lange Werte und Notiz-Diffs nicht kuerzen")
    parser.add_argument("--quiet", action="store_true", help="nur die Zusammenfassung ausgeben")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="Farbausgabe (Default: auto)")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    style = Style(should_colorize(args.color, sys.stdout))

    if len(args.files) < 2:
        print("Fehler: mindestens zwei Dateien noetig.", file=sys.stderr)
        return EXIT_ERROR

    try:
        password = resolve_password(args)
    except CompareError as exc:
        print(f"Fehler: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (KeyboardInterrupt, EOFError):
        print("\nAbgebrochen.", file=sys.stderr)
        return EXIT_ERROR

    if args.show_secrets:
        print(
            style.yellow(
                "Warnung: --show-secrets gibt Passwoerter im Klartext aus "
                "(Terminal-Scrollback, Logs, Umleitungen)."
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
        print(f"Fehler: {exc}", file=sys.stderr)
        return EXIT_ERROR

    exit_code = EXIT_IDENTICAL
    failures = 0

    for path in args.files[1:]:
        try:
            other = load_snapshot(path, password, args.keyfile, args.show_secrets)
        except CompareError as exc:
            # Ein defektes oder fremdes Artefakt darf den restlichen Lauf nicht stoppen
            print(f"Fehler: {exc}", file=sys.stderr)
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
