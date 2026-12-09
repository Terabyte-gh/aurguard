# aurguard

A lightweight, zero-dependency, 100% offline Rust CLI that statically audits Arch Linux `PKGBUILD` and `.install` scripts **before** you run `makepkg` or install an AUR package.

## Features

- **Zero external dependencies**: Built purely with the Rust standard library — compiles offline with no external crates.
- **Source & checksum auditing**: Flags unencrypted `http://` sources, raw public IP URLs, URL shorteners/paste hosts, missing checksum arrays, weak MD5/SHA1 hashes, and suspicious `'SKIP'` entries on non-VCS downloads.
- **Build-phase inspection**: Detects unverified `curl`/`wget` calls inside `prepare()`/`build()`/`package()`, `sudo` invocations, SUID tampering, `$HOME` access inside `package()`, reverse shells, and obfuscated base64 execution.
- **Root `.install` hook auditing**: Automatically scans referenced or colocated `*.install` scripts (which execute as `root` during `pacman -U`) for network activity, `sudoers`/`wheel` escalation, SSH tampering, and crontab persistence.
- **Trojan Source detection**: Flags hidden bidirectional Unicode overrides and zero-width characters.

## Build & Install

### Prerequisites

- Rust & Cargo (Rust 2024 edition)

### Build from source

```sh
cd ~/aurguard
cargo build --release --offline
install -Dm755 target/release/aurguard ~/.local/bin/aurguard
```

Make sure `~/.local/bin` is in your `PATH`.

## Usage

Audit the `PKGBUILD` (and any `*.install` scripts) in the current directory:

```sh
aurguard
```

Audit a specific `PKGBUILD` or AUR directory:

```sh
aurguard ~/.cache/yay/some-aur-package
aurguard /path/to/PKGBUILD
```

### Examples

```sh
# Strict mode: return exit code 2 even on LOW/MEDIUM warnings
aurguard --strict ./some-aur-pkg

# Machine-readable JSON output
aurguard --json ./some-aur-pkg
```

### CLI Options

| Flag | Description |
| --- | --- |
| `-s`, `--strict` | Return exit code `2` on any finding, including `LOW` and `MEDIUM` |
| `--json` | Output the audit report as JSON |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR`) |
| `-h`, `--help` | Print help information |
| `-V`, `--version` | Print version information |

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean — no findings |
| `1` | Warnings only (`LOW` / `MEDIUM`) |
| `2` | Dangerous findings (`HIGH` / `CRITICAL`, or any finding with `--strict`) |
| `3` | Invalid arguments or `PKGBUILD` not found |

## Fish Shell Integration

### Safe `makepkg` wrapper

Create `~/.config/fish/functions/safemakepkg.fish`:

```fish
function safemakepkg --description "Audit PKGBUILD with aurguard before running makepkg"
    aurguard
    set -l rc $status

    if test $rc -eq 0
        makepkg $argv
    else if test $rc -eq 1
        read -l -P "aurguard reported warnings. Proceed with makepkg? [y/N] " confirm
        if string match -qi 'y' "$confirm"
            makepkg $argv
        end
    else
        echo "aurguard blocked makepkg (exit $rc). Review PKGBUILD manually before building."
        return $rc
    end
end
```

### Audit cached `yay` packages before installing

```fish
# Fetch PKGBUILD only, audit it, then build
yay -G <package-name>
and aurguard <package-name>
and begin
    cd <package-name>
    makepkg -si
end
```
