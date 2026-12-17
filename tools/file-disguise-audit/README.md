# file-disguise-audit

A read-only POSIX `sh` script that scans files or a folder (default
`~/Downloads`) for files that pretend to be something harmless: an
executable named `.pdf`, `invoice.pdf.exe`, a name with a right-to-left
override, a Word document that is really an old OLE file.

It reads only the first 64 bytes of each file, plus 4 bytes at the PE header
offset for files starting with `MZ` (`dd` + `od`, no `file`
command needed) and compares them with the extension. Nothing is opened,
executed, moved or deleted. File names are printed as plain ASCII, so a
hostile name cannot drive your terminal.

This is a quick local check, not an antivirus: a file that passes can still
be malicious. For a suspicious file, use a proper triage workflow or sandbox.

## Checks

| ID | Level | Finding |
|----|-------|---------|
| FDA001 | HIGH | executable content (PE with a verified header, i.e. `MZ` and `e_lfanew` pointing to `PE\0\0`; ELF, Mach-O/Java class, `#!` script, `.lnk`) under a document, image, archive or text name; PE/ELF/Mach-O under a script name like `.js` |
| FDA002 | HIGH | double extension: a document-like extension followed by an executable one (`invoice.pdf.exe`, `report.doc.js`) |
| FDA003 | HIGH | right-to-left override (U+202E) in the file name |
| FDA004 | MEDIUM | risky type: `.exe .scr .js .vbs .hta .lnk .iso .img .bat .ps1 .cmd .msi .jar .com .pif .wsf .vbe .jse .cpl .reg .url .chm .dll .dmg` |
| FDA005 | MEDIUM | macro-enabled Office file (`.docm .xlsm .pptm`) |
| FDA006 | MEDIUM | content type differs from extension (PNG named `.pdf`, OLE inside `.zip`) |
| FDA007 | LOW (`--strict`) | legacy OLE Office file (`.doc .xls .ppt`) that can hold macros |
| FDA008 | INFO | file or folder not readable, content not checked (also reports `find` errors) |
| FDA009 | LOW | starts with `MZ` but has no PE header (text file, old DOS file); under a document or script name |
| FDA010 | LOW | OLE container in `.docx/.xlsx/.pptx/.docm/.xlsm/.pptm`: possibly password-protected, or a renamed legacy file |
| FDA011 | MEDIUM | file name contains a newline; not checked (would be split by line-based tools) |

Known types: PE, ELF, Mach-O, shebang, PDF, ZIP, OLE, JPEG, PNG, GIF, RTF,
LNK. A `.doc` may be OLE, RTF or ZIP (a renamed `.docx` opens fine).

## Install

Requires any POSIX `sh` plus `dd`, `od`, `find`, `tr`, `sed`.

```sh
cp file-disguise-audit.sh ~/bin/file-disguise-audit && chmod +x ~/bin/file-disguise-audit
```

Or run in place: `sh path/to/file-disguise-audit.sh`.

## Usage

```sh
file-disguise-audit                       # files directly in ~/Downloads
file-disguise-audit -r ~/Downloads        # also sub-folders
file-disguise-audit report.pdf a.docx     # specific files or folders
file-disguise-audit --strict --fail-on low ~/Downloads
file-disguise-audit --no-origin -q ~/Downloads   # no names or paths
```

Options: `PATH...`, `-r/--recursive`, `--strict`,
`--fail-on high|medium|low|info|never` (default `medium`), `--no-origin`,
`-q/--quiet`, `-V/--version`, `-h/--help`.
Environment: `FILE_DISGUISE_AUDIT_FAIL_ON`, `FILE_DISGUISE_AUDIT_STRICT=1`.

Exit codes: `0` nothing at or above the level (or no Downloads folder),
`1` findings, `2` usage error or unreadable path.

## Tests

```sh
sh tests/run.sh
TEST_SHELL=dash dash tests/run.sh
```

Fixtures are harmless files made by the test (a few header bytes such as
`MZ` in a file called `x.pdf`). No real executables or malware are used.

## Limitations

- Only the first bytes are checked. A real PDF or image with an exploit or
  appended payload is not detected, and neither is a malicious macro.
- Matching is by extension: unknown extensions are not judged by content.
- Only the last two extensions are compared; other Unicode tricks (homoglyphs,
  other bidi characters) are not detected.
- A password-protected Office file is an OLE container (MS-OFFCRYPTO EncryptedPackage), so it shows as FDA010 (LOW), not as an attack.
- A file name with a newline is reported (FDA011) but not content-checked; such paths are rejected as arguments.
- A relative folder starting with `-` is scanned as `./-name`.
- Symlinks are skipped. Archives are not opened.

## License

Apache-2.0, see [LICENSE](LICENSE).
