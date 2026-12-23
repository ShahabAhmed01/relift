# Carved Format Reference

Relift searches for registered signatures and emits a candidate only when the
corresponding validator accepts the structure. A candidate passing validation
is evidence about its container structure; it is not proof that the file is
complete, uncorrupted, or openable in every application.

The implementation is in
[`crates/relift-core/src/carve.rs`](https://github.com/ShahabAhmed01/relift/blob/main/crates/relift-core/src/carve.rs).
The 480 identifiers below are registered for carving; marker-only entries
without a working validator are not emitted. Signatures are matched in a single
pass over each chunk; when several formats share one start offset (ZIP/OOXML,
RIFF subtypes, `ftyp` brands, OLE), every matching validator runs and the
candidate with the strongest evidence wins.

## Registered formats

| Group | Formats |
|---|---|
| Images | JPEG, PNG, GIF, BMP, TIFF, WebP, HEIC, AVIF, JXL, HEIF, AVIFS, BPG, PSB, SVG, FITS, JXR, FLIF, IFF, SGI, TGA, PCX, PBM, PGM, PPM, ICO, ICNS, CUR, EMF, WMF, PSD, XCF, CDR, AI, EPS, PS, EXR, HDR, ORF, RW2, X3F, CRW, CR3, RAF, MRW, DDS, NIfTI (NII) |
| Documents | PDF, DOCX, XLSX, PPTX, DOC, XLS, PPT, PUB, WPD, WPS, XLR, ODP, ODS, ODT, DOCM, XLSM, PPTM, RTF, EPUB, TEX, LYX, FB2, PAGES, NUMBERS, KEY, XPS, OXPS, MOBI, AZW, AZW3, CHM, DWG, DXF |
| Archives and containers | ZIP, ZIP64, 7z, RAR4, RAR5, gzip, bzip2, xz, zstd, TAR, ISO 9660, CAB, ACE, ARJ, LZH, LZO, LZMA, LZIP, PAR2, RPM, XAR, DEB, BKF, ARC, ZOO, WIM, APK, IPA, XPI, JAR, APPX, MSIX, VSIX, MSI, CRX, ZPAQ |
| Columnar / data | Parquet |
| Disk images / containers | QCOW2, VHDX, VMDK, VDI |
| Video | MP4/ISO-BMFF, MKV, WEBM, MKA, MPEG-TS, M2TS, MTS, FLV, SWF, MXF, DPX, VOB, ASF, WMV, DIVX, MPG, MPEG, M2V, RM, RMVB, 3G2, OGV |
| Audio | MP3, WAV/RIFF, Ogg, FLAC, AMR, AAC, M4A, WMA, AIFF, AU, MID, IT, XM, S3M, MOD, APE, VOC, SPX, WV, TTA, OGA, OPUS |
| Databases | SQLite, MDB, ACCDB, IBD, NIfTI (NII) |
| Medical | DICOM (DCM) |
| Key stores | KeePass (KDBX, KDB) |
| System files | PST/OST, LNK, EVTX, DBX, MSG, MBX, EML, NSF, EDB/SRUM, PREFETCH (PF), THUMBS.DB |
| Executables | PE (EXE/DLL/SYS), ELF, Mach-O, Java Class, DEX, COM, WebAssembly (WASM) |
| Fonts | TTF, OTF, WOFF, WOFF2, PFB |
| Apple | Plist (binary and XML), AppleSingle |
| Game / ROM | NES, N64, GBA, SFC |
| Metadata / web | VCF, ICS, GPX, KML, URL shortcut, REG |
| Not carved (marker-only) | FLAC, FLAC OGG, JS, JSON, CSS, HTML, XML, CSV, TXT, LOG, MD, PDF text-extract only |

The MP4/ISO-BMFF validator does not separately classify MOV, M4V, or 3GP — they
share the MP4 validator via `ftyp` brands. WebM/MKA share the MKV/Matroska
validator. OGG/OGA/OPUS share the Ogg validator. RIFF subtypes are validated
separately: WAVE needs `fmt `+`data`, WebP needs a VP8/VP8L/VP8X chunk, and AVI
needs a `LIST hdrl` with `avih` plus `movi`/`idx1`. DOCX/XLSX/PPTX and their
macro variants (DOCM/XLSM/PPTM) are checked as ZIP containers with expected
package entries (brand probed within the first 16 MiB). EPUB, ODF, APK, IPA,
XPI, JAR, APPX, MSIX, VSIX are all ZIP containers with a specific brand entry.
Relift does not extract archive members.

**Scoring and alias limits.** zip scores 94 and zip64 scores 95; package
validators must score at least 96 to win a same-start competition. EPUB and ODF
mimetype packages score 96 via exact entry-content comparison, not substring
searches. OOXML document/template/macro variants score 96 via exact
[Content_Types].xml main content-type validation (including deflated entries).
Pages/Numbers/Affinity are lowercase ZIP aliases at base ZIP score 94 unless
app-specific evidence proves app identity (Keynote Index/*Slide*.iwa,
index.apxl). APPX/MSIX and APPXBUNDLE/MSIXBUNDLE share manifest evidence; the
earlier marker wins the tie. CBZ/CBR/CBT require image-entry majority; CB7/CBA
remain base aliases below canonical 7z/ACE. JAR excludes archives carrying
other-package identity entries so WAR/EAR/OXT/APK/IPA/VSIX/XPI are not masked.
XPS/OXPS are distinguished via extracted [Content_Types].xml fixed-document
evidence and exact _rels/.rels relationship URIs; each rejects the opposite
family. ASF/WMA/WMV use parsed Stream Properties Object GUIDs (size ≥72) and
remain partial because the full Data Object extent is unknown.

## Not emitted

- Formats that have a marker but no working validator in this build are not
  emitted despite being registered (e.g. SHN short audio, ROM/N64/GBA/SFC/BIN
  ROMs, VFD floppy images).
- Marker-only entries that cannot emit candidates are not counted as supported
  formats. Use `relift formats` for the machine-readable registry.
- Formats without a registered validator are likewise not emitted.

See [`support-matrix.md`](support-matrix.md) and
[`GAP_REPORT.md`](GAP_REPORT.md) for the current support boundary.

## Validation limits

Validators enforce format-specific length, structure, checksum, and/or end
marker rules where implemented. Validation depth differs by format and is not
a substitute for a format library or application-level verification. Embedded
compressed or encrypted content is recovered as bytes; Relift does not decrypt
or extract it.

The confidence labels are evidence categories, not probabilities. A validated
fragment may still be incomplete because the source file was fragmented,
overwritten, or truncated. Recovery SHA-256 verification checks that the bytes
written to the destination match the bytes read back; it does not prove they
match an original copy.

## Adding a format

Follow the contribution guide and add valid, truncated, and malformed test
fixtures before registering a new marker. Do not emit a format based only on a
magic-byte match. The `registered_format_count_is_stable` unit test fails when
the marker set changes, which is the prompt to update this page and the support
matrix.



