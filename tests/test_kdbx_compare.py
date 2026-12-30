"""
Tests for kdbx_compare.

All test databases are created at runtime in tmp_path; no real password database or
real password is ever used.
"""

import io
import os
import sys
from datetime import timedelta

import pytest
from pykeepass import PyKeePass, create_database

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import kdbx_compare as kc  # noqa: E402


PASSWORD = "testpass"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_db(path):
    """Create a base database with two groups and two entries."""
    kp = create_database(str(path), password=PASSWORD)
    netz = kp.add_group(kp.root_group, "Netz")
    switch = kp.add_group(netz, "Switch")
    kp.add_entry(switch, "SW-01", "admin", "geheim", url="http://sw01", notes="Zeile 1\nZeile 2")
    kp.add_entry(netz, "FW-01", "root", "firewall")
    kp.save()
    return kp


def open_db(path):
    return PyKeePass(str(path), password=PASSWORD)


def snapshot(path, show_secrets=False):
    return kc.load_snapshot(str(path), PASSWORD, None, show_secrets)


def diff(path_a, path_b, **kwargs):
    opts = kc.DiffOptions(**kwargs)
    show = kwargs.get("show_secrets", False)
    return kc.diff_snapshots(snapshot(path_a, show), snapshot(path_b, show), opts)


@pytest.fixture
def pair(tmp_path):
    """Two initially identical databases (A is copied as the reference)."""
    a = tmp_path / "a.kdbx"
    b = tmp_path / "b.kdbx"
    make_db(a)
    b.write_bytes(a.read_bytes())
    return a, b


def render(result, **kwargs):
    """Render a diff without color into a string."""
    buffer = io.StringIO()
    kc.print_diff(
        result,
        kc.Style(False),
        full=kwargs.get("full", False),
        quiet=kwargs.get("quiet", False),
        out=buffer,
        detail=kwargs.get("detail", "none"),
    )
    return buffer.getvalue()


def add_rich_entry(path, group, title):
    """Create an entry with as many populated fields as possible."""
    kp = open_db(path)
    entry = kp.add_entry(
        kp.find_groups(name=group, first=True),
        title,
        "svcuser",
        "svcpass",
        url="https://10.0.0.9",
        notes="Notiz A\nNotiz B",
        tags=["prod", "wichtig"],
    )
    entry.set_custom_property("Standort", "Rack 7")
    entry.set_custom_property("API-Key", "tok3n", protect=True)
    entry.add_attachment(kp.add_binary(b"daten"), "anhang.bin")
    kp.save()


# ---------------------------------------------------------------------------
# Grundfaelle
# ---------------------------------------------------------------------------


def test_identische_datenbanken_haben_keinen_diff(pair):
    a, b = pair
    result = diff(a, b)
    assert not result.has_differences
    assert result.identical_count == 2
    assert "identical" in render(result)


def test_datei_mit_sich_selbst_verglichen(pair):
    a, _ = pair
    assert not diff(a, a).has_differences


def test_eintrag_nur_in_a(pair):
    a, b = pair
    kp = open_db(b)
    kp.delete_entry(kp.find_entries(title="FW-01", first=True))
    kp.save()

    result = diff(a, b)
    assert [r.title for r in result.only_in_a] == ["FW-01"]
    assert result.only_in_b == []
    assert result.identical_count == 1


def test_eintrag_nur_in_b(pair):
    a, b = pair
    kp = open_db(b)
    kp.add_entry(kp.find_groups(name="Netz", first=True), "RTR-01", "admin", "neu")
    kp.save()

    result = diff(a, b)
    assert [r.title for r in result.only_in_b] == ["RTR-01"]
    assert result.only_in_a == []


# ---------------------------------------------------------------------------
# --detail: Full listing of entries present on only one side
# ---------------------------------------------------------------------------


def test_detail_none_bleibt_einzeiler(pair):
    a, b = pair
    add_rich_entry(b, "Netz", "Neu-01")

    output = render(diff(a, b))
    assert "Neu-01" in output
    assert "svcuser" in output  # The one-line summary shows the username.
    assert "Rack 7" not in output  # But it does not show detail fields.
    assert "anhang.bin" not in output


def test_detail_b_zeigt_alle_felder(pair):
    a, b = pair
    add_rich_entry(b, "Netz", "Neu-01")

    output = render(diff(a, b), detail="b")
    for expected in ("svcuser", "https://10.0.0.9", "Notiz A", "Notiz B",
                     "prod, wichtig", "Rack 7", "anhang.bin", "Modified at"):
        assert expected in output, expected


def test_detail_b_maskiert_secrets(pair):
    a, b = pair
    add_rich_entry(b, "Netz", "Neu-01")

    output = render(diff(a, b), detail="b")
    assert "svcpass" not in output
    assert "tok3n" not in output
    assert output.count("(masked)") == 2  # Password and protected custom field


def test_detail_b_mit_show_secrets_zeigt_klartext(pair):
    """show_secrets takes effect during loading, so the record contains plaintext."""
    a, b = pair
    add_rich_entry(b, "Netz", "Neu-01")

    output = render(diff(a, b, show_secrets=True), detail="b")
    assert "svcpass" in output
    assert "tok3n" in output
    assert "(masked)" not in output


def test_detail_ohne_klartext_faellt_auf_maskierung_zurueck(pair):
    """
    A snapshot loaded without --show-secrets must never show empty secret fields.

    Previously, output could request plaintext that the record did not contain,
    resulting in silently empty values.
    """
    a, b = pair
    add_rich_entry(b, "Netz", "Neu-01")

    record = next(r for r in diff(a, b).only_in_b if r.title == "Neu-01")
    fields = {name: (value, is_secret) for name, value, is_secret, _ in kc._record_fields(record)}

    assert fields["Password"] == (record.password_fp, True)
    assert fields["Password"][0] != ""


def test_detail_a_betrifft_nur_seite_a(pair):
    """--detail a darf die B-Seite unangetastet als Einzeiler lassen."""
    a, b = pair
    add_rich_entry(a, "Netz", "Nur-A")
    add_rich_entry(b, "Netz", "Nur-B")

    output = render(diff(a, b), detail="a")
    a_block, b_block = output.split("Nur in B")
    assert "Rack 7" in a_block
    assert "Rack 7" not in b_block


def test_detail_both_zeigt_beide_seiten(pair):
    a, b = pair
    add_rich_entry(a, "Netz", "Nur-A")
    add_rich_entry(b, "Netz", "Nur-B")

    output = render(diff(a, b), detail="both")
    a_block, b_block = output.split("Nur in B")
    assert "Rack 7" in a_block
    assert "Rack 7" in b_block


def test_detail_laesst_leere_felder_weg(pair):
    a, b = pair
    kp = open_db(b)
    kp.add_entry(kp.find_groups(name="Netz", first=True), "Karg", "", "")
    kp.save()

    output = render(diff(a, b), detail="b")
    assert "Karg" in output
    assert "URL" not in output
    assert "Notes" not in output


def test_detail_kuerzt_lange_notizen_ohne_full(pair):
    a, b = pair
    kp = open_db(b)
    kp.add_entry(
        kp.find_groups(name="Netz", first=True), "Lang", "u", "p",
        notes="\n".join(f"Zeile {i}" for i in range(40)),
    )
    kp.save()

    assert "more lines (--full)" in render(diff(a, b), detail="b")
    assert "more lines (--full)" not in render(diff(a, b), detail="b", full=True)


def test_cli_detail_schalter(pair, monkeypatch, capsys):
    a, b = pair
    add_rich_entry(b, "Netz", "Neu-01")

    monkeypatch.setenv("KDBX_PW", PASSWORD)
    code = kc.main(
        [str(a), str(b), "--password-env", "KDBX_PW", "--color", "never", "--detail", "b"]
    )
    output = capsys.readouterr().out

    assert code == kc.EXIT_DIFFERENCES
    assert "Rack 7" in output
    assert "svcpass" not in output


def test_cli_detail_default_ist_none(pair, monkeypatch, capsys):
    a, b = pair
    add_rich_entry(b, "Netz", "Neu-01")

    monkeypatch.setenv("KDBX_PW", PASSWORD)
    kc.main([str(a), str(b), "--password-env", "KDBX_PW", "--color", "never"])
    assert "Rack 7" not in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Feldaenderungen
# ---------------------------------------------------------------------------


def test_passwortaenderung_wird_erkannt_und_maskiert(pair):
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).password = "anders"
    kp.save()

    result = diff(a, b)
    assert len(result.changed) == 1
    fields = {f.name: f for f in result.changed[0].fields}
    assert "Password" in fields
    assert fields["Password"].is_secret

    output = render(result)
    assert "geheim" not in output
    assert "anders" not in output
    assert "masked" in output


def test_show_secrets_zeigt_klartext(pair):
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).password = "anders"
    kp.save()

    result = diff(a, b, show_secrets=True)
    fields = {f.name: f for f in result.changed[0].fields}
    assert not fields["Password"].is_secret

    output = render(result)
    assert "geheim" in output
    assert "anders" in output


def test_passwort_fingerprints_verraten_klartext_nicht(pair):
    """The fingerprint must differ from and must not contain the plaintext."""
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).password = "anders"
    kp.save()

    fields = {f.name: f for f in diff(a, b).changed[0].fields}
    assert fields["Password"].value_a != "geheim"
    assert fields["Password"].value_b != "anders"
    assert len(fields["Password"].value_a) == 8


def test_gleiches_passwort_ergibt_gleichen_fingerprint(pair):
    """Identical passwords must hash identically within a run."""
    a, b = pair
    assert snapshot(a).entries.keys() == snapshot(b).entries.keys()
    entries_a = snapshot(a).entries
    entries_b = snapshot(b).entries
    for uuid, record in entries_a.items():
        assert record.password_fp == entries_b[uuid].password_fp


def test_notizaenderung_als_zeilendiff(pair):
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).notes = "Zeile 1\nZeile 2 geaendert"
    kp.save()

    result = diff(a, b)
    fields = {f.name: f for f in result.changed[0].fields}
    assert fields["Notes"].multiline

    output = render(result)
    assert "-Zeile 2" in output
    assert "+Zeile 2 geaendert" in output


def test_notizdiff_wird_ohne_full_gekuerzt(pair):
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).notes = "\n".join(f"neu {i}" for i in range(40))
    kp.save()

    result = diff(a, b)
    assert "more lines (--full)" in render(result)
    assert "more lines (--full)" not in render(result, full=True)


def test_titel_und_benutzeraenderung(pair):
    a, b = pair
    kp = open_db(b)
    entry = kp.find_entries(title="FW-01", first=True)
    entry.title = "FW-01-neu"
    entry.username = "operator"
    kp.save()

    fields = {f.name for f in diff(a, b).changed[0].fields}
    assert fields == {"Title", "Username"}


def test_custom_field_ungeschuetzt(pair):
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).set_custom_property("Standort", "Rack 3")
    kp.save()

    result = diff(a, b)
    fields = {f.name: f for f in result.changed[0].fields}
    assert "Field Standort" in fields
    assert not fields["Field Standort"].is_secret
    assert "Rack 3" in render(result)


def test_langer_feldname_klebt_nicht_am_wert(pair):
    """Field names wider than the label column must get their own line."""
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).set_custom_property("Seriennummer", "FOC123")
    kp.save()

    output = render(diff(a, b))
    assert "Field SeriennummerA:" not in output
    assert "Field Seriennummer\n" in output
    assert "FOC123" in output


def test_notizdiff_ohne_hunk_header(pair):
    """The @@ header from unified_diff is noise here."""
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).notes = "Zeile 1\nZeile 2 anders"
    kp.save()

    output = render(diff(a, b))
    assert "@@" not in output
    assert "---" not in output


def test_custom_field_geschuetzt_wird_maskiert(pair):
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).set_custom_property("API-Key", "s3cr3t", protect=True)
    kp.save()

    result = diff(a, b)
    fields = {f.name: f for f in result.changed[0].fields}
    assert fields["Field API-Key"].is_secret
    assert "s3cr3t" not in render(result)


# ---------------------------------------------------------------------------
# Attachments
# ---------------------------------------------------------------------------


def test_anhang_hinzugefuegt(pair):
    a, b = pair
    kp = open_db(b)
    entry = kp.find_entries(title="SW-01", first=True)
    entry.add_attachment(kp.add_binary(b"config data"), "config.rsc")
    kp.save()

    result = diff(a, b)
    assert [(x.filename, x.status) for x in result.changed[0].attachments] == [
        ("config.rsc", "nur_b")
    ]
    assert "config.rsc" in render(result)


def test_anhang_inhalt_geaendert(tmp_path):
    a, b = tmp_path / "a.kdbx", tmp_path / "b.kdbx"
    make_db(a)
    kp = open_db(a)
    kp.find_entries(title="SW-01", first=True).add_attachment(kp.add_binary(b"v1"), "cfg.txt")
    kp.save()
    b.write_bytes(a.read_bytes())

    kp = open_db(b)
    entry = kp.find_entries(title="SW-01", first=True)
    entry.delete_attachment(entry.attachments[0])
    entry.add_attachment(kp.add_binary(b"v2"), "cfg.txt")
    kp.save()

    result = diff(a, b)
    assert [(x.filename, x.status) for x in result.changed[0].attachments] == [
        ("cfg.txt", "geaendert")
    ]


def test_no_attachments_ueberspringt_anhaenge(pair):
    a, b = pair
    kp = open_db(b)
    entry = kp.find_entries(title="SW-01", first=True)
    entry.add_attachment(kp.add_binary(b"config data"), "config.rsc")
    kp.save()

    result = diff(a, b, compare_attachments=False)
    assert not result.has_differences


def test_snapshot_haelt_keine_binaerdaten(pair):
    """Attachments must be stored in the record as hashes, never as bytes."""
    a, _ = pair
    kp = open_db(a)
    kp.find_entries(title="SW-01", first=True).add_attachment(kp.add_binary(b"geheim"), "x.bin")
    kp.save()

    record = next(r for r in snapshot(a).entries.values() if r.title == "SW-01")
    assert len(record.attachments) == 1
    name, digest = record.attachments[0]
    assert name == "x.bin"
    assert isinstance(digest, str) and len(digest) == 64


# ---------------------------------------------------------------------------
# Moving, recreation, and recycle bin
# ---------------------------------------------------------------------------


def test_verschobener_eintrag_landet_in_moved(pair):
    a, b = pair
    kp = open_db(b)
    entry = kp.find_entries(title="SW-01", first=True)
    kp.move_entry(entry, kp.find_groups(name="Netz", first=True))
    kp.save()

    result = diff(a, b)
    assert result.only_in_a == [] and result.only_in_b == []
    assert len(result.moved) == 1
    assert len(result.changed) == 0
    assert result.moved[0].fields[0].name == "Group"


def test_verschoben_plus_feldaenderung_landet_in_changed(pair):
    a, b = pair
    kp = open_db(b)
    entry = kp.find_entries(title="SW-01", first=True)
    kp.move_entry(entry, kp.find_groups(name="Netz", first=True))
    entry.password = "anders"
    kp.save()

    result = diff(a, b)
    assert result.moved == []
    assert len(result.changed) == 1
    assert {f.name for f in result.changed[0].fields} == {"Group", "Password"}


def test_geloescht_und_neu_angelegt_wird_gepaart(pair):
    a, b = pair
    kp = open_db(b)
    group = kp.find_groups(name="Switch", first=True)
    kp.delete_entry(kp.find_entries(title="SW-01", first=True))
    kp.add_entry(group, "SW-01", "admin", "neues-passwort")
    kp.save()

    result = diff(a, b)
    assert result.only_in_a == [], "a recreated entry must not be treated as deleted"
    assert result.only_in_b == []
    assert len(result.changed) == 1
    assert result.changed[0].recreated
    assert "neu angelegt" in render(result)


def test_papierkorb_unterschied_wird_eigen_ausgewiesen(pair):
    a, b = pair
    kp = open_db(b)
    kp.trash_entry(kp.find_entries(title="FW-01", first=True))
    kp.save()

    result = diff(a, b)
    assert len(result.recyclebin) == 1
    assert result.recyclebin[0].a.title == "FW-01"
    assert result.changed == []
    assert result.moved == []
    assert "Recycle bin" in render(result)


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------


def bump_mtime(path, title, hours=1):
    """
    Explicitly move an entry's modification time forward.

    entry.touch() would be time-dependent: KeePass stores timestamps to the second,
    so nothing changes if the database was created in the same second.
    """
    kp = open_db(path)
    entry = kp.find_entries(title=title, first=True)
    entry.mtime = entry.mtime + timedelta(hours=hours)
    kp.save()


def test_mtime_allein_ist_keine_aenderung(pair):
    a, b = pair
    bump_mtime(b, "SW-01")

    result = diff(a, b)
    assert not result.has_differences


def test_include_times_macht_mtime_zur_aenderung(pair):
    a, b = pair
    bump_mtime(b, "SW-01")

    result = diff(a, b, include_times=True)
    assert len(result.changed) == 1
    assert "Modified at" in {f.name for f in result.changed[0].fields}


def test_newer_side_zeigt_juengere_seite(pair):
    a, b = pair
    kp = open_db(b)
    entry = kp.find_entries(title="SW-01", first=True)
    entry.password = "anders"
    entry.mtime = entry.mtime + timedelta(hours=1)
    kp.save()

    assert diff(a, b).changed[0].newer_side == "B"


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------


def test_neue_gruppe_wird_gemeldet(pair):
    a, b = pair
    kp = open_db(b)
    kp.add_group(kp.root_group, "Server")
    kp.save()

    result = diff(a, b)
    assert [g.name for g in result.groups_only_in_b] == ["Server"]


def test_umbenannte_gruppe_wird_als_aenderung_gemeldet(pair):
    a, b = pair
    kp = open_db(b)
    kp.find_groups(name="Switch", first=True).name = "Switches"
    kp.save()

    result = diff(a, b)
    assert result.groups_only_in_a == [] and result.groups_only_in_b == []
    assert len(result.groups_changed) == 1
    assert result.groups_changed[0][1].name == "Switches"


# ---------------------------------------------------------------------------
# Error handling and CLI
# ---------------------------------------------------------------------------


def test_falsches_passwort_meldet_klaren_fehler(pair):
    a, _ = pair
    with pytest.raises(kc.CompareError, match="Incorrect master password"):
        kc.load_snapshot(str(a), "wrong", None, False)


def test_fehlende_datei(tmp_path):
    with pytest.raises(kc.CompareError, match="not found"):
        kc.load_snapshot(str(tmp_path / "weg.kdbx"), PASSWORD, None, False)


def test_ungueltiger_header(tmp_path):
    broken = tmp_path / "broken.kdbx"
    broken.write_bytes(b"kein kdbx" * 10)
    with pytest.raises(kc.CompareError):
        kc.load_snapshot(str(broken), PASSWORD, None, False)


def test_cli_exit_code_bei_gleichheit(pair, monkeypatch, capsys):
    a, b = pair
    monkeypatch.setenv("KDBX_PW", PASSWORD)
    assert kc.main([str(a), str(b), "--password-env", "KDBX_PW", "--color", "never"]) == kc.EXIT_IDENTICAL
    assert "No differences" in capsys.readouterr().out


def test_cli_exit_code_bei_unterschied(pair, monkeypatch):
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).password = "anders"
    kp.save()

    monkeypatch.setenv("KDBX_PW", PASSWORD)
    assert kc.main([str(a), str(b), "--password-env", "KDBX_PW", "--color", "never"]) == kc.EXIT_DIFFERENCES


def test_cli_verlangt_zwei_dateien(pair):
    a, _ = pair
    assert kc.main([str(a), "--no-password"]) == kc.EXIT_ERROR


def test_cli_fehlende_umgebungsvariable(pair, monkeypatch):
    a, b = pair
    monkeypatch.delenv("KDBX_PW_FEHLT", raising=False)
    assert kc.main([str(a), str(b), "--password-env", "KDBX_PW_FEHLT"]) == kc.EXIT_ERROR


def test_cli_setzt_lauf_nach_defekter_datei_fort(pair, tmp_path, monkeypatch, capsys):
    """An unreadable file must not prevent the remaining comparisons."""
    a, b = pair
    broken = tmp_path / "broken.kdbx"
    broken.write_bytes(b"muell" * 100)

    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).password = "anders"
    kp.save()

    monkeypatch.setenv("KDBX_PW", PASSWORD)
    code = kc.main(
        [str(a), str(broken), str(b), "--password-env", "KDBX_PW", "--color", "never"]
    )
    captured = capsys.readouterr()

    assert code == kc.EXIT_ERROR  # Because one file is corrupt.
    assert "Changed" in captured.out  # b was still compared
    assert "broken.kdbx" in captured.err


def test_cli_mehrere_dateien_gegen_referenz(pair, tmp_path, monkeypatch, capsys):
    a, b = pair
    c = tmp_path / "c.kdbx"
    c.write_bytes(a.read_bytes())

    kp = open_db(c)
    kp.add_entry(kp.find_groups(name="Netz", first=True), "RTR-01", "admin", "x")
    kp.save()

    monkeypatch.setenv("KDBX_PW", PASSWORD)
    code = kc.main([str(a), str(b), str(c), "--password-env", "KDBX_PW", "--color", "never"])
    output = capsys.readouterr().out

    assert code == kc.EXIT_DIFFERENCES
    assert output.count("KDBX comparison") == 2
    assert "RTR-01" in output


def test_quiet_gibt_nur_zusammenfassung(pair):
    a, b = pair
    kp = open_db(b)
    kp.find_entries(title="SW-01", first=True).password = "anders"
    kp.save()

    output = render(diff(a, b), quiet=True)
    assert "Summary" in output
    assert "Changed (" not in output


def test_passwortdatei_wird_gelesen(pair, tmp_path):
    a, b = pair
    pw_file = tmp_path / "pw.txt"
    pw_file.write_text(PASSWORD + "\n")
    assert kc.main([str(a), str(b), "--password-file", str(pw_file), "--color", "never"]) == kc.EXIT_IDENTICAL


def test_no_color_umgebungsvariable(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert kc.should_colorize("auto", sys.stdout) is False
    assert kc.should_colorize("always", sys.stdout) is True
