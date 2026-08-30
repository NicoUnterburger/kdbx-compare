# kdbx-compare

A read-only CLI tool that compares KeePass databases (`.kdbx`) sharing the same master
password and prints the differences to the terminal.

Built for the Nextcloud sync-conflict case: a folder full of
`Database (conflicted copy 2025-03-13 090254).kdbx` files where it is unclear which copy
holds which changes. Compare them, see what diverged, then merge deliberately in KeePassXC.

**The tool never writes to a `.kdbx` file.**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)

---

## Features

- **Matches entries by UUID**, not by title or path. Conflict copies are forks of the same
  database, so UUIDs stay stable — renames and group moves are reported as *changes*
  rather than as a deletion plus an unrelated new entry.
- **Compares everything that matters** — title, username, password, URL, notes, tags,
  expiry, group path, custom fields (protected and unprotected), attachments, and recycle
  bin status.
- **Secrets are masked by default.** Passwords are compared through a per-run randomly
  salted HMAC-SHA-256. The output shows an 8-character fingerprint, which is enough to see
  *that* two copies differ (and which copies agree) without revealing anything about the
  plaintext — not even across two runs of the tool.
- **Attachments compared by content hash.** Contents are hashed and discarded immediately,
  never held in memory.
- **Recreated entries detected.** An entry deleted and re-added under the same path, title
  and username is paired up instead of being reported twice.
- **Full listing of what is missing.** `--detail a|b|both` prints entries that exist on
  only one side with every field they have — username, URL, notes, tags, custom fields,
  attachments — so you can recreate them without opening the other database.
- **Modification times are not noise.** `mtime` alone never counts as a change; it is shown
  as *"A newer / B newer"* — the hint you actually need when merging.
- **One dependency** beyond the standard library: `pykeepass`.

---

## Requirements

- Python 3.9+
- KDBX 3.x or 4.x databases sharing one master password

---

## Installation

```bash
cd kdbx-compare

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

---

## Usage

```bash
# Compare two files; prompts once for the master password
python kdbx_compare.py Database.kdbx "Database (conflicted copy 2025-03-13 090254).kdbx"

# Compare every conflict copy against the main file, one block per pair
python kdbx_compare.py Database.kdbx "Database (conflicted copy"*.kdbx

# Show everything the conflict copy has that the main file lacks
python kdbx_compare.py Database.kdbx "…(conflicted copy…).kdbx" --detail b

# Get an overview of many files first, then dig into one pair
python kdbx_compare.py Database.kdbx *.kdbx --quiet

# Non-interactive
export KDBX_PW='…'
python kdbx_compare.py --password-env KDBX_PW a.kdbx b.kdbx
```

The password is asked for **once** and reused for all files. There is deliberately no
`--password <value>` option — the value would end up in the shell history and be visible
to other users in `ps`. Use `--password-env` or `--password-file` instead.

With more than two files, every further file is compared against the first one and gets
its own A-vs-B block.

### Options

| Option | Effect |
| --- | --- |
| `--password-env VAR` | read the master password from an environment variable |
| `--password-file PATH` | read it from the first line of a file |
| `--no-password` | open with a keyfile only |
| `--keyfile PATH` | keyfile in addition to the password |
| `--detail a\|b\|both` | print entries that exist on only one side with *all* their fields instead of a one-line summary (default `none`) |
| `--show-secrets` | print passwords and protected fields in cleartext |
| `--no-attachments` | skip attachment comparison |
| `--include-times` | treat modification/creation time as a real change |
| `--full` | do not truncate long values and note diffs |
| `--quiet` | print only the summary line |
| `--color auto\|always\|never` | colour output (default `auto`, honours `NO_COLOR`) |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | no differences |
| `1` | differences found |
| `2` | error (file missing, wrong password, corrupt database) |

A file that cannot be opened is reported and skipped; the remaining comparisons still run.
The exit code is then `2`.

---

## Output

```text
KDBX-Vergleich
  A  Database.kdbx
     4 Eintraege, 2 Gruppen
  B  Database (conflicted copy 2025-03-13 090254).kdbx
     5 Eintraege, 4 Gruppen

── Nur in B (1) ────────────────────────────────────────────────────────
  +  Netz/RTR-Neu   admin   2025-03-13 10:20

── Papierkorb-Unterschiede (1) ─────────────────────────────────────────

  ~  Netz/Alt-Server
       Gruppe        A: Netz
                     B: Recycle Bin
       Papierkorb    A: aktiv
                     B: im Papierkorb

── Verschoben (1) ──────────────────────────────────────────────────────
  ~  FW-01   Netz → Netz/Switch

── Geaendert (2) ───────────────────────────────────────────────────────

  ~  Netz/Switch/SW-Core-01
       Passwort      aa04160e ≠ 22686b8e  (maskiert)
       Notizen
                     -Port 24 uplink
                     +Port 24 Uplink zu FW
                      Standort Rack 3
       Feld Seriennummer
                     A: (leer)
                     B: FOC1234X5YZ

  ~  Netz/Switch/SW-Edge-02
       Anhang        backup.rsc   nur in B
       Anhang        config.rsc   Inhalt unterschiedlich

Zusammenfassung  0 nur A · 1 nur B · 2 geaendert · 1 verschoben · 1 Papierkorb · 0 identisch
```

### Detailed listing of one-sided entries

By default the *Nur in A* / *Nur in B* sections are one line per entry — enough to see
what is missing, not enough to recreate it. `--detail` expands one or both sides to the
full entry:

```bash
python kdbx_compare.py a.kdbx b.kdbx --detail b
```

```text
── Nur in B (1) ────────────────────────────────────────────────────────

  +  Netz/RTR-Neu
       Benutzer      admin
       Passwort      e24c80d8  (maskiert)
       URL           https://10.0.0.254
       Notizen
                     Uplink zum ISP
                     VLAN 100
       Tags          kritisch, prod
       Feld Standort Rack 7 / HE 12
       Feld API-Key  0f271171  (maskiert)
       Anhang        rtr.rsc
       Geaendert am  2025-03-13 11:28
```

Empty fields are omitted. Combine with `--show-secrets` to get the passwords in cleartext,
and with `--full` to stop truncating long notes.

Every differing entry appears in exactly **one** section. The precedence is:

1. **Papierkorb** — recycle bin status differs (deleted in one copy)
2. **Verschoben** — the group path is the *only* difference
3. **Geaendert** — everything else

---

## Security notes

- `--show-secrets` prints passwords in cleartext. They then live in your terminal
  scrollback, and in any log or redirection. The tool prints a warning to stderr when the
  flag is used.
- Without that flag, no secret ever reaches the output — the salted fingerprints are not
  reversible and are not comparable across runs.
- `.gitignore` excludes `*.kdbx`, `*.key` and `*.keyx`. Keep it that way: `initRepo.sh`
  in the parent directory runs `git add *`.
- The tool opens databases read-only and has no code path that writes a `.kdbx` file.

---

## Performance

Measured on an M-series Mac with two 17 MB databases (1500 entries, 300 attachments):

| Files compared | Wall time | Peak RSS |
| --- | --- | --- |
| 2 | 1.1 s | 236 MB |
| 5 | 2.3 s | 288 MB |
| 17 | 7.8 s | 285 MB |

Runtime grows linearly (~0.45 s per additional file, dominated by the Argon2 KDF and
attachment hashing). Memory plateaus around 285 MB because only one comparison database is
held at a time next to the reference — it does not grow with the number of files.

---

## Tests

```bash
python -m pytest tests/ -q
```

All fixture databases are generated at runtime in `tmp_path`; no real database or password
is ever touched.

---

## Limitations

- No N-way matrix report — comparison is strictly pairwise against the first file.
- No merge. Use KeePassXC's built-in database merge once you know what differs.
- Entry history (previous versions of an entry) is not compared, only the current state.
