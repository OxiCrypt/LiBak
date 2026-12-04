<p align="center">
  <img src="assets/logo-dark-background.svg" alt="LiBak logo" width="200">
</p>

<h1 align="center">LiBak</h1>

<p align="center">
  <a href="https://github.com/rvsfirecreeper/LiBak/actions/workflows/ci.yml"><img src="https://github.com/rvsfirecreeper/LiBak/actions/workflows/ci.yml/badge.svg" alt="Rust CI"></a>
</p>

LiBak is a simple supporting encrypted backup tool.

Simple goals:
* Fast, avoid re-encrypting EVERYTHING on every single change
* Secure, using well-known primitives and zeroize + isolating cryptographically sensitive code
* Simple, with a UI anyone can understand
* Deduplicated

How it works:
* Claude is used FOR THE UI AND BUGFIXING(as little as possible only when I was super stumped) I WRITE THE CODE
* XChaCha20Poly1305 encryption, Argon2 KDF for security
* FastCDC, killing two birds with one stone as chunks create easy deduplication and prevent whole files being re-encrypted
* zstd compression
* Slint(the Claude UI in question)
* The logo is made by a human: designed and drawn by hand in a vector editor, no AI image generation

## Installation

Linux: use Nix.
simply [install Nix](nixos.org/download) and run nix run github:rvsfirecreeper/libak
MacOS and windows: download the binary from releases page
that's it.

## Configuration

As of currently, .config/libak/theme.conf, %APPDATA%/libak/theme.conf, and Library/Application Support/libak/theme.conf

## Usage

The only thing worth mentioning here is that the restore folder has to be empty, but present.
