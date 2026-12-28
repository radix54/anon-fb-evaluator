[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb-evaluator

Evaluator web app: creates the round's ML-KEM-1024 key and key file, verifies, links and decrypts results in Go WebAssembly.

Part of the anonymous feedback system (anon-fb).

Served from its own origin, `evaluator.localhost`, so it shares no storage with
the Participant app. sk_E exists only in memory and in the downloaded key file.

## How it works

1. Sign-in: the OIDC authorization code flow with PKCE (S256) against
   Keycloak, client `apocm-evaluator`. The tokens stay in the page's memory.
   An expired access token is renewed with the refresh token. The page lists the Evaluator's rounds with `GET /api/rounds/v1/rounds`.
2. New round: the module makes the ML-KEM-1024 key pair. The page offers the
   64-byte key file, warns that it has no passphrase, and sends
   `POST /api/rounds/v1/rounds` only after the Evaluator confirms the file is
   saved. It then shows the round id and the fingerprint to share with the
   team. A round lasts from 24 hours to 90 days and cannot be cancelled. Its
   ring is whoever is enrolled when it opens.
3. Result: `GET /api/rounds/v1/rounds/{rid}/result`. A round that is not
   published, was discarded (a ring too small, or fewer than t authors) or is past retention
   shows its state and nothing else. For a published round the Evaluator
   chooses the key file; the module checks it against the round's H(pk_E),
   then verifies, links and decrypts every item, trusting none of the
   server's checks:
   - an item whose envelope, header or signature fails is shown as invalid
     and counts for no author;
   - valid items are grouped by link tag as Author 1 to k, numbered by first
     position in the shuffled batch;
   - if k < t, nothing is shown;
   - each item is decrypted with strict unpadding, and its text is checked
     again.
4. The plaintext stays in the page. The CSV export is made in the browser; a
   part of a message that a spreadsheet could run as a formula gets a leading
   `'`, also after a comma or a semicolon, where a spreadsheet may split it.

## WebAssembly API

The module sets `globalThis.anonfb`. A failure returns `{error}`.

| Function | Returns |
| --- | --- |
| `generateRoundKey()` | `{keyFile, publicKey, fingerprint}`: the key file as a `Uint8Array`, pk_E in base64 |
| `fingerprint(hash)` | `{fingerprint}` for a round's `pk_e_hash`, as 8 groups of 4 hex digits |
| `openKeyFile(file, hash)` | `{fingerprint}`. Keeps the key file in the module if it matches the round |
| `verifyAndDecrypt(resultJSON)` | `{state, threshold, authors, hidden, invalid, items, csv}` |

Each item is `{position, author, message, receipt, problem}`; `author` is 0
for an invalid item. The module keeps no copy of a new key file. An opened key
file lives in the module's memory until its round is decrypted, then is
erased; a failed decryption keeps it.

## Layout

| Path | Contents |
| --- | --- |
| `internal/evaluator` | The round key, the key file check, the reading of a round, the CSV export |
| `cmd/wasm` | The `globalThis.anonfb` bindings, tested in Node.js |
| `web/` | The page: `index.html`, `app.js`, `oidc.js` (sign-in), `style.css` |
| `test/` | Tests of `oidc.js` in Node.js, run by `page_test.go` |
| `internal/evaluator/testdata/golden-v1.json` | anon-fb-protocol's golden vector, which must decrypt to its message |

The Dockerfile builds `app.wasm`, adds Go's `wasm_exec.js` and serves both with
`web/` from Caddy. The edge Caddy in the anon-fb repository adds TLS and the
security headers.

## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
make wasm       # build, vet and lint the WebAssembly module; test it in Node.js
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
