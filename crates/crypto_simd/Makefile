CRYPTOGRAPHY_SPECS_COMMIT ?= d1331f02e308fe6d0aedda8601e4d5b0fc360318
# leanVM bundles the independent Python reference vectors for 160-bit XMSS.
XMSS_SPECS_COMMIT ?= 9e2be15fa108cebd2b374f20e7e5955af6cacdbf
OUTPUT_DIR := ./cryptography-specs-tests
STAMP := $(OUTPUT_DIR)/.commit-$(CRYPTOGRAPHY_SPECS_COMMIT)
XMSS_STAMP := $(OUTPUT_DIR)/.xmss-$(XMSS_SPECS_COMMIT)

.PHONY: all clean

all: $(STAMP) $(XMSS_STAMP)

clean:
	rm -rf *.tar.gz $(OUTPUT_DIR)

# KZG vectors from ethereum/EthLib, pinned to the Lean proof's revision.
# Changing the pin invalidates the stamp.
# Match any archive root; prevent `*` from matching `/` to exclude
# `bindings/python/tests/kzg`.
$(STAMP):
	rm -rf $(OUTPUT_DIR)
	mkdir -p $(OUTPUT_DIR)
	curl --progress-bar --location --show-error --retry 3 --retry-all-errors --fail \
		--output specs.tar.gz \
		"https://github.com/ethereum/EthLib/archive/$(CRYPTOGRAPHY_SPECS_COMMIT).tar.gz"
	tar -xzf specs.tar.gz -C $(OUTPUT_DIR) --strip-components=2 \
		--wildcards --no-wildcards-match-slash '*/tests/kzg'
	rm -f specs.tar.gz
	touch $(STAMP)

# After $(STAMP), which recreates $(OUTPUT_DIR).
$(XMSS_STAMP): $(STAMP)
	mkdir -p $(OUTPUT_DIR)/xmss
	curl --progress-bar --location --show-error --retry 3 --retry-all-errors --fail \
		--output $(OUTPUT_DIR)/xmss/reference.hex \
		"https://raw.githubusercontent.com/leanEthereum/leanVM/$(XMSS_SPECS_COMMIT)/crates/lean_xmss/tests/lean_xmss/reference.hex"
	rm -f $(OUTPUT_DIR)/.xmss-*
	touch $(XMSS_STAMP)
