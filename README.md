[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb-evaluator

Evaluator web app: creates the round's ML-KEM-768 key and key file, verifies, links and decrypts results in Go WebAssembly.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D20) refer to it.


    Served from its own origin, `evaluator.localhost`, so it shares no storage with
    the Participant app (D13). sk_E exists only in memory and in the downloaded key
    file (D7).


## Development

```sh
make hooks      # once per clone: enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

For local work across repositories, clone them side by side and use the
`go.work` file in the parent folder.

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
