# Contributing to VPQN

1. Read `DESIGN.md` for how the pieces fit, and open an issue before large changes.
2. Sign the Contributor License Agreement (`CLA.md`) in your first pull request. It is what lets VPQN stay
   AGPL-licensed while the maintainer also offers a commercial license (`LICENSING.md`).
3. Keep changes small, with tests: `cd go && go vet ./... && go test ./...`. Network behaviour is proven in the
   lab (`lab/`), which needs no root.
4. Nothing private in commits: no keys, tokens, real hostnames or addresses. Use the documentation address ranges
   (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and `example.com` in tests and docs.
5. Security problems are reported privately, never in a public issue (`SECURITY.md`).
6. Follow the code of conduct (`CODE_OF_CONDUCT.md`).
