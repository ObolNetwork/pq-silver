PQ_COMMIT := b0ed6f5e2ab2394043b97d2c45f70fc1d4f79dc5
PQ_SPEC_REPO ?= https://github.com/ethereum/consensus-specs.git
PQ_SPEC := $(CURDIR)/target/consensus-specs-$(PQ_COMMIT)
PQ_TESTS := $(abspath $(OUTPUT_DIR))/tests
PQ_UV := $(PQ_SPEC)/.tools/bin/uv

.PHONY: pq pq-test
pq: $(PQ_TESTS)/general/pq/.xmss-0.25.0 $(foreach preset,$(PRESETS),$(PQ_TESTS)/$(preset)/pq/.spec-$(PQ_COMMIT))

$(PQ_UV):
	if command -v uv >/dev/null; then \
		uv venv --allow-existing "$(PQ_SPEC)/.tools" && \
		uv pip install --python "$(PQ_SPEC)/.tools/bin/python" uv==0.13.10; \
	else \
		python3 -m venv "$(PQ_SPEC)/.tools" && \
		"$(PQ_SPEC)/.tools/bin/python" -m pip install uv==0.13.10; \
	fi

$(PQ_SPEC)/.built: $(PQ_UV)
	git init -q "$(PQ_SPEC)"
	git -C "$(PQ_SPEC)" fetch --no-tags --depth=1 "$(PQ_SPEC_REPO)" $(PQ_COMMIT)
	git -C "$(PQ_SPEC)" checkout -q --detach $(PQ_COMMIT)
	cd "$(PQ_SPEC)" && "$(PQ_UV)" sync --frozen --extra test --python 3.13
	cd "$(PQ_SPEC)" && .venv/bin/python -m pysetup.generate_specs --all-forks
	touch "$@"

$(PQ_TESTS)/general/pq/.xmss-0.25.0: $(PQ_UV) scripts/xmss.py
	"$(PQ_UV)" run --no-project --python 3.13 --with py-lean-pq==0.25.0 scripts/xmss.py "$(@D)"
	touch "$@"

$(PQ_TESTS)/%/pq/.spec-$(PQ_COMMIT): $(PQ_SPEC)/.built scripts/orbit_genesis.py
	"$(PQ_SPEC)/.venv/bin/python" scripts/orbit_genesis.py "$*" "$(PQ_TESTS)"
	touch "$@"

pq-test: all
	for preset in $(PRESETS); do \
		features=ef_tests; \
		if [ "$$preset" = minimal ]; then features=ef_tests,silver_preset/minimal; fi; \
		cargo test --locked --features "$$features" --profile release-with-debug --no-fail-fast \
			--test 'ef_*' --lib -- izar_ pq_xmss_verify orbit_signed_block \
			tile::tests::gloas_production::orbit || exit 1; \
	done
