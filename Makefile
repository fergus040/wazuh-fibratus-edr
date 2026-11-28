.PHONY: lab-up lab-down lab-stop lab-status lab-logs build test regressions package

lab-up:
	./scripts/lab.sh up

lab-down:
	./scripts/lab.sh down

lab-stop:
	./scripts/lab.sh stop

lab-status:
	./scripts/lab.sh status

lab-logs:
	./scripts/lab.sh logs

build:
	cd fibratus-rs && cargo build --workspace --exclude fibratus-ebpf

test:
	cd fibratus-rs && cargo test --workspace --exclude fibratus-ebpf

regressions:
	./scripts/run-regressions.sh

package:
	./scripts/package-release.sh
