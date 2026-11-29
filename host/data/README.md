# Bundled data

`build.ps1` embeds these files in `PlugPass.exe` (phase 7 task 4, passphrase rules and "Suggest").

| File | What | Source | Licence |
|---|---|---|---|
| `common-passwords.txt` | The most common passwords (10,001 entries, the file as published); a passphrase on this list (ignoring case, spaces and a few added characters) is refused | [SecLists](https://github.com/danielmiessler/SecLists), `Passwords/Common-Credentials/10k-most-common.txt` | MIT, Copyright (c) 2018 Daniel Miessler |
| `eff-short-words.txt` | 1,295 short words; "Suggest" picks four at random | [EFF Short Wordlist 1](https://www.eff.org/dice) (`eff_short_wordlist_1.txt`), dice numbers removed and `yo-yo` dropped (it has the separator, and `yoyo` is already there) | CC BY 3.0 US, Electronic Frontier Foundation |

Both were downloaded on 2026-11-29. Keep one entry per line, lower case for the word list, LF line
endings (`.gitattributes`).
