## What this changes

## Verification

- [ ] `cd go && go vet ./... && go test ./... -count=1`
- [ ] `scripts/preship.sh` passes cleanly (`PRESHIP: PASS`)

## Checklist

- [ ] Zero secrets, private hostnames, private IPs, or build-host paths
- [ ] New dependencies (if any) are compatible with AGPL-3.0 and documented in `THIRD_PARTY_NOTICES.md`
- [ ] Security-sensitive changes note their threat-model impact per `DESIGN.md`
- [ ] Signed off under `CONTRIBUTING.md` / `CLA.md`
