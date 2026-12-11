<p align="center">
  <img src="assets/logo-512.png" width="120" alt="HexSeal-Logo">
</p>

<h1 align="center">HexSeal</h1>

<p align="center">
  <b>Post-Quanten-Verschlüsselung für Dateien, Ordner und Bilder.</b><br>
  Argon2id · XChaCha20-Poly1305 · ML-KEM-1024 (FIPS 203) + X25519
</p>

<p align="center">
  🌐 <a href="https://rootshelldev.org/hexseal/">rootshelldev.org/hexseal</a> · <a href="README.md">🇬🇧 English</a> · 🇩🇪 Deutsch
</p>

![HexSeal – Verschlüsseln](docs/screenshots/encrypt.png)

## Funktionen

- **Dateien, Ordner, Bilder** – per Drag & Drop oder Rechtsklick → *Mit HexSeal verschlüsseln*. Ordner werden als ein Datenstrom verschlüsselt, Dateinamen und Struktur bleiben verborgen.
- **Post-Quanten-Teilen** – jeder Nutzer kann ein hybrides Schlüsselpaar (ML-KEM-1024 + X25519) erstellen. Dateien lassen sich für öffentliche Schlüssel anderer verschlüsseln, ohne jemals ein Passwort auszutauschen.
- **Manipulationssicher** – jeder 1-MiB-Block ist authentifiziert. Ein einziges verändertes Bit, ein fehlender Block oder eine abgeschnittene Datei wird erkannt, und nichts landet auf der Festplatte, bevor es geprüft ist.
- **Passwort + Schlüsseldateien** – Argon2id (bis 2 GiB RAM) plus beliebig viele Schlüsseldateien als zweiter Faktor.
- **Kaskaden-Modus** – optional AES-256-GCM *und* XChaCha20-Poly1305, damit die Daten geschützt bleiben, selbst wenn ein Verfahren eines Tages gebrochen wird.
- **Versteckte Dateinamen** – speichert den echten Namen auf Wunsch nur verschlüsselt.
- **Geprüftes Schreiben** – jede Datei wird nach dem Verschlüsseln erneut gelesen und verifiziert.
- **Tresore als Laufwerk** – verschlüsselte Container erscheinen im Explorer mit eigenem Laufwerksbuchstaben (NTFS oder exFAT), ohne zusätzlichen Treiber.
- **Versteckte Volumes** – ein zweiter Tresor im Tresor mit eigenem Passwort, nicht nachweisbar; Schutzmodus verhindert versehentliches Überschreiben.
- **BitLocker-Übersicht** – Status aller Laufwerke inklusive Warnung bei fehlendem Wiederherstellungsschlüssel.
- **Automatische Updates** – prüft beim Start auf ein neues Release, lädt es herunter und installiert es. Jedes Update wird vorher mit der Signatur von RootShellDev geprüft; abschaltbar in den *Einstellungen*.
- **Schredder** – Originale überschreiben und löschen (1, 3 oder 7 Durchläufe).
- **10 Sprachen** – Deutsch, English, Français, Español, Italiano, Nederlands, Polski, Português (BR), Türkçe, Русский.
- **Dunkles & helles Design**, Explorer-Kontextmenü, `.hxs`- und `.hxv`-Dateizuordnung, Installer für 32 und 64 Bit.

## HexSeal im Vergleich zu VeraCrypt

VeraCrypt ist ein hervorragendes, unabhängig auditiertes Werkzeug für Festplatten- und Container-Verschlüsselung. HexSeal löst eine andere Aufgabe – einzelne Dateien und Ordner schützen und teilen – und bietet Funktionen, die VeraCrypt nicht hat:

| | HexSeal | VeraCrypt |
|---|---|---|
| Integritätsschutz (erkennt Manipulation) | ✅ AEAD pro Block | ❌ XTS-Modus, keine Authentifizierung |
| Post-Quanten-Schlüsselaustausch zum Teilen | ✅ ML-KEM-1024 + X25519 | ❌ nur Passwort |
| Speicherharte Passwort-Ableitung | ✅ Argon2id | ✅ Argon2id (Nicht-System-Volumes) |
| Einzelne Dateien/Ordner ohne Container | ✅ | ❌ |
| Verschlüsselungs-Kaskaden | ✅ | ✅ |
| Verschlüsselte Laufwerke mit Laufwerksbuchstaben | ✅ | ✅ |
| Versteckte Volumes mit Schutzmodus | ✅ | ✅ |
| Signierte automatische Updates | ✅ | ❌ |
| Systemlaufwerk C: | über BitLocker | ✅ eigener Bootloader |
| Unabhängiges Sicherheits-Audit | ⏳ noch nicht | ✅ |

## Screenshots

| Schlüssel | Entschlüsseln (hell) | Einstellungen |
|---|---|---|
| ![](docs/screenshots/keys.png) | ![](docs/screenshots/decrypt-light.png) | ![](docs/screenshots/settings.png) |

## Installation

1. `HexSeal_x.y.z_x64-setup.exe` (64 Bit) oder `HexSeal_x.y.z_x86-setup.exe` (32 Bit) unter [Releases](https://github.com/RootShellDev/hexseal/releases) herunterladen.
2. Installer starten und Sprache wählen.
3. Rechtsklick auf eine Datei oder einen Ordner → **Mit HexSeal verschlüsseln**, oder Doppelklick auf eine `.hxs`-Datei zum Entschlüsseln.

## Bedienung

**Verschlüsseln:** Dateien oder Ordner hinzufügen → Passwort eingeben (oder *Generieren*) → optional Schlüsseldateien oder PQ-Empfänger wählen → **Verschlüsseln**. Das Ergebnis `name.hxs` liegt neben dem Original.

**Tresor:** *Tresore* → *Neuer Tresor* → Speicherort, Größe und Passwort wählen. Danach *Einbinden* – der Tresor erscheint als Laufwerk. Beim ersten Einbinden pro Sitzung fragt Windows nach Administratorrechten.

**Entschlüsseln:** `.hxs`-Datei öffnen → Passwort eingeben oder *Mein Schlüssel* wählen → **Entschlüsseln**.

**Teilen ohne Passwort:** *Schlüssel* → *Neuer Schlüssel* → öffentlichen Schlüssel (`.hxpub`) an den Kontakt schicken. Dieser importiert ihn unter *Kontakte* und wählt dich beim Verschlüsseln als Empfänger.

> ⚠️ Es gibt keine Hintertür und keine Passwort-Wiederherstellung. Passwort, Schlüsseldateien und eine Sicherung deines Schlüssels (`.hxid`) gut aufbewahren.

## Aus dem Quellcode bauen

Voraussetzungen: [Rust](https://rustup.rs) ≥ 1.85, [Node.js](https://nodejs.org) ≥ 20, Visual Studio Build Tools (C++), WebView2.

```powershell
git clone https://github.com/RootShellDev/hexseal.git
cd hexseal
npm install
cargo test -p hexseal-core --release   # Krypto-Testsuite
npm run tauri dev                      # Entwicklung
.\build.ps1                            # Installer für x64 und x86
```

Die Installer liegen danach unter `target\<target>\release\bundle\nsis\`.

## Sicherheit

- Kryptografie ausschließlich aus geprüften, weit verbreiteten RustCrypto-Bibliotheken – keine selbst gebauten Primitive.
- Schlüssel werden nach Gebrauch aus dem Speicher gelöscht (`zeroize`). Kein Netzwerkzugriff, keine Telemetrie.
- Dateiformat-Spezifikation: [docs/FORMAT.md](docs/FORMAT.md) · Schwachstellen melden: [SECURITY.md](SECURITY.md)
- Sicheres Löschen ist auf SSDs und USB-Sticks nur eingeschränkt möglich – der Controller kann alte Kopien behalten.

## Lizenz

MIT © 2026 RootShellDev · [rootshelldev.org](https://rootshelldev.org)
