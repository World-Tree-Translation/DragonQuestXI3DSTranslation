# DQXI 3DS English translation — CIA patcher

Applies the English fan translation of *Dragon Quest XI: Sugi Sarishi Toki o Motomete* (3DS, Japan,
title ID `0004000000199200`) to **your own** game, and writes a new CIA.

You need two files: `dqxi_cia_patcher.py` (the program, in this folder) and `dqxi-en-<version>.dqxipatch`
(the patch, attached to each [release](https://github.com/World-Tree-Translation/DragonQuestXI3DSTranslation/releases)).
The patch contains only differences and hashes: **no game data**. You provide the game.

## Requirements

- A **decrypted** CIA of the Japanese base game, dumped from **your own** cartridge or eShop
  purchase with GodMode9. If your CIA is encrypted, open it in GodMode9 and use *Decrypt* first.
  An encrypted CIA is refused.
- Python 3.10 or newer (Windows, macOS or Linux). Nothing else to install.
- About 3 GB of free disk space next to the output file.
- To install the result: a 3DS with custom firmware that accepts unsigned CIAs (recent Luma3DS).
  The produced CIA is **not** signed by Nintendo.

## Getting a decrypted CIA of your game

The patcher contains no console keys and does not decrypt anything: GodMode9 does it on your own
console, with its own keys. You need custom firmware to install the result anyway, so you can run
GodMode9 (hold START while powering on, with Luma3DS installed).

1. **Build a CIA of your game:**
   - *Game card*: insert it, open GodMode9, go to `[C:] GAMECART`, press A on the `.3ds` file >
     *NCSD image options...* > *Build CIA from file*.
   - *eShop / installed game*: press HOME in GodMode9 > *Title manager* > `[A:] SD CARD` >
     Dragon Quest XI > *Build CIA (standard)*.
2. **Decrypt it:** press A on the new `.cia` in `sd:/gm9/out/` > *CIA image options...* >
   *Decrypt file (SD output)*. If GodMode9 says the file is already decrypted, keep it as is.
3. Copy the decrypted `.cia` from `sd:/gm9/out/` to your computer.

Use the **base game**, not the update (title `0004000E00199200`). If you give the patcher an
encrypted CIA, a `.3ds` file or the update, it stops and shows these steps.

## Usage

**In a web page** (no install): <https://world-tree-translation.github.io/DragonQuestXI3DSTranslation/patcher/>.
Same patch file, same result byte for byte. **Or with Python**:

```
python dqxi_cia_patcher.py "Dragon Quest XI (Japan).cia" dqxi-en-<version>.dqxipatch
```

The output is written next to the input as `Dragon Quest XI (Japan) (EN <version>).cia`. Options:

- `--out FILE.cia` — choose the output file;
- `--force` — replace the output file if it already exists;
- `--jobs N` — number of processes used to rebuild the archives (default: up to 8).

Keep `dqxi-en-<version>.dqxipatch.sha256` next to the patch file: the patcher then checks that your
download is intact.

The patcher checks everything before writing: that the game is the expected one (hashes of every
file it changes), the patch itself, and the result. It writes to a `.partial` file, re-reads it to
verify it, and only then renames it. Your input file is never modified. On any error, nothing is
written.

It takes a few minutes: the game (2.7 GB) is read three times and written once.

## What changes

- The game text and images in English (RomFS files and the game code).
- The HOME Menu banner.
- A short notice (up to four pages) is shown when the game starts and no save exists yet, after the
  title screen and before the main menu, in the game's own message window. Press A to read on. Once
  you have saved, the game goes straight to the main menu. (Not in development patch files.)

The icon and the electronic manual are not changed. The copyright screens are kept.

## Which build is this file?

`tools/dqxi_build_info.py` reads the build tag engraved in the game code: language, build number,
variant (`layerfs` for the LayerPatches package, `cia` for this patcher) and whether it is a test build.
`tools/` holds this tool; it needs `dqxi_cia_patcher.py` one folder up.

```
python tools/dqxi_build_info.py "Dragon Quest XI (English).cia"
python tools/dqxi_build_info.py dqxi-en-<version>.zip --original code.bin      # packages hold only a diff
```

Exit code 0: tag found; 1: no tag (original game, or a build older than the tag); 2: unreadable.

## Limits

- Base game only, without update. A CIA of another version or region is refused.
- Emulators do not validate the game code changes: only real hardware does.
- Do not keep the LayeredFS version of the translation (`luma/titles/0004000000199200`) next to
  the installed CIA: Luma would load its files over the CIA's. Remove that folder.

## Legal

This patch is free. Use it only with a game you own. **Do not share the CIA you produce**: it
contains the game. If you paid for this translation, you have been scammed.
