# No upstream PQ artifact for this commit. Build its executable spec locally
# and generate just the vectors consumed by the focused Orbit tests.
PQ_COMMIT := 9954c20cef5b2e7978788f819f6b6e1db1d53a33
PQ_SPEC_REPO ?= https://github.com/ethereum/consensus-specs.git
PQ_SPEC := $(CURDIR)/target/consensus-specs-$(PQ_COMMIT)
PQ_TESTS := $(abspath $(OUTPUT_DIR))/tests
PQ_LEAN_PQ := 0.25.0
PQ_READY := $(PQ_SPEC)/.lean-pq-$(PQ_LEAN_PQ)
PQ_SRC := tests/core/pyspec/eth_consensus_specs/test
PQ_WORKERS ?= 2
PQ_BOOST_minimal := $(PQ_SRC)/gloas/fork_choice/test_should_apply_proposer_boost.py
PQ_FORK_CHOICE := $(addprefix $(PQ_SRC)/gloas/fork_choice/test_, \
	get_head.py get_parent_payload_status.py on_attestation.py on_block.py \
	on_execution_payload_envelope.py::test_on_execution_payload_envelope_valid \
	on_payload_attestation_message.py payload_data_availability.py payload_timeliness.py)
# Exercise the handlers inherited from earlier forks under PQ, too.
PQ_INHERITED := \
	$(PQ_SRC)/altair/epoch_processing/test_process_inactivity_updates.py::test_genesis \
	$(PQ_SRC)/electra/epoch_processing/test_process_registry_updates.py::test_activation_queue_eligibility__less_than_min_activation_balance \
	$(PQ_SRC)/phase0/epoch_processing/test_process_slashings.py::test_max_penalties \
	$(PQ_SRC)/phase0/epoch_processing/test_process_slashings_reset.py::test_flush_slashings \
	$(PQ_SRC)/phase0/epoch_processing/test_process_randao_mixes_reset.py::test_updated_randao_mixes \
	$(PQ_SRC)/capella/epoch_processing/test_process_historical_summaries_update.py::test_historical_summaries_accumulator \
	$(PQ_SRC)/altair/epoch_processing/test_process_participation_flag_updates.py::test_all_zeroed \
	$(PQ_SRC)/electra/epoch_processing/test_process_effective_balance_updates.py::test_effective_balance_hysteresis_with_compounding_credentials \
	$(PQ_SRC)/electra/epoch_processing/test_process_pending_consolidations.py::test_basic_pending_consolidation \
	$(PQ_SRC)/gloas/epoch_processing/test_process_pending_deposits_churn.py::test_activation_churn__less_than_cap \
	$(PQ_SRC)/gloas/epoch_processing/test_process_builder_pending_payments.py::test_process_builder_pending_payments_empty_queue \
	$(PQ_SRC)/gloas/epoch_processing/test_process_ptc_window.py::test_process_ptc_window__shifts_all_epochs \
	$(PQ_SRC)/phase0/block_processing/test_process_block_header.py::test_basic_block_header \
	$(PQ_SRC)/gloas/block_processing/test_process_builder_exit_request.py::test_process_builder_exit_request__success \
	$(PQ_SRC)/gloas/block_processing/test_process_execution_payload_bid.py::test_process_execution_payload_bid_valid_self_build \
	$(PQ_SRC)/gloas/block_processing/test_process_withdrawals.py::test_single_builder_withdrawal
PQ_EPOCHS := $(addprefix $(PQ_SRC)/pq/epoch_processing/test_process_, \
	attesting_set_update.py proposer_lookahead.py pending_deposits.py preregistration_expiry.py)
PQ_REQUESTS := $(addprefix $(PQ_SRC)/pq/block_processing/test_process_, \
	builder_deposit_request.py builder_preregistration_request.py consolidation_request.py \
	deposit_request.py parent_execution_payload.py validator_preregistration_request.py \
	voluntary_exit_request.py withdrawal_request.py)
PQ_VOTES := $(PQ_SRC)/pq/block_processing/test_process_attestation.py
PQ_SLASHINGS := $(PQ_SRC)/phase0/block_processing/test_process_attester_slashing.py
# The other five cases require two committees per slot in a small EF state.
PQ_VOTES_minimal := $(PQ_VOTES)
PQ_VOTES_mainnet := $(addprefix $(PQ_VOTES)::test_, \
	signatures_in_index_order_within_committee \
	invalid_signatures_one_short_within_committee \
	invalid_signatures_one_extra_within_committee \
	proposer_reward_scales_orbit_attester \
	proposer_reward_scales_previous_epoch_orbit_attester \
	proposer_reward_is_eighth_of_attesters_base_reward)

.PHONY: pq pq-test
pq: $(PQ_TESTS)/general/pq/.xmss-$(PQ_COMMIT) $(foreach preset,$(PRESETS),$(PQ_TESTS)/$(preset)/pq/.spec-$(PQ_COMMIT) $(PQ_TESTS)/$(preset)/pq/.cases-$(PQ_COMMIT))

$(PQ_SPEC)/.built:
	git init -q "$(PQ_SPEC)"
	git -C "$(PQ_SPEC)" fetch --no-tags --depth=1 "$(PQ_SPEC_REPO)" $(PQ_COMMIT)
	git -C "$(PQ_SPEC)" checkout -q --detach $(PQ_COMMIT)
	cd "$(PQ_SPEC)" && ( \
		if ! command -v uv >/dev/null; then \
			python3 -m venv .tools && .tools/bin/python -m pip install uv==0.13.10 || exit 1; \
			export PATH="$$PWD/.tools/bin:$$PATH"; \
		fi; \
		uv sync --frozen --extra test --python 3.13 \
	)
	cd "$(PQ_SPEC)" && .venv/bin/python -m pysetup.generate_specs --all-forks
	touch "$@"

# The pinned pyspec still uses 0.24. Match the devnet bindings and their
# big-endian leaf index in both the reader and the malformed-signature case.
$(PQ_READY): $(PQ_SPEC)/.built pq_variant.mk
	cd "$(PQ_SPEC)" && PATH="$$PWD/.tools/bin:$$PATH" uv pip install --python .venv/bin/python "py-lean-pq==$(PQ_LEAN_PQ)"
	cd "$(PQ_SPEC)" && sed -i 's/little-endian/big-endian/g; s/"little"/"big"/g' \
		$(PQ_SRC)/../utils/xmss.py $(PQ_SRC)/pq/xmss/test_verify.py
	# The checked-in test keys still serialize the root before the public parameter.
	cd "$(PQ_SPEC)" && .venv/bin/python scripts/gen_xmss_pubkeys.py
	touch "$@"

$(PQ_TESTS)/general/pq/.xmss-$(PQ_COMMIT): $(PQ_READY) pq_variant.mk
	cd "$(PQ_SPEC)" && .venv/bin/python -m pytest -q -p no:cacheprovider --fork=pq --preset=general \
		--reftests --reftests-output="$(PQ_TESTS)" $(PQ_SRC)/pq/xmss/test_verify.py
	touch "$@"

$(PQ_TESTS)/%/pq/.cases-$(PQ_COMMIT): $(PQ_READY) pq_variant.mk
	# Discard old upstream cases only. The independent signed fixture lives in orb_devnet_0.
	rm -rf "$(PQ_TESTS)/$*/pq"/*/*/pyspec_tests
	cd "$(PQ_SPEC)" && .venv/bin/python -m pytest -q -p no:cacheprovider --fork=pq --preset=$* \
		--reftests --reftests-output="$(PQ_TESTS)" -n $(PQ_WORKERS) \
		$(PQ_INHERITED) $(PQ_EPOCHS) $(PQ_REQUESTS) \
		$(PQ_SRC)/pq/networking/test_gossip_beacon_attestation.py \
		$(PQ_SRC)/pq/fork_choice/test_payload_boost.py \
		$(PQ_SRC)/phase0/fork_choice/test_ex_ante.py::test_ex_ante_vanilla \
		$(PQ_FORK_CHOICE) $(PQ_BOOST_$*) \
		$(PQ_SRC)/pq/sanity $(PQ_SRC)/pq/fork $(PQ_SRC)/pq/transition \
		$(PQ_SRC)/phase0/rewards $(PQ_SRC)/altair/rewards \
		$(PQ_SRC)/phase0/sanity/test_slots.py::test_empty_epoch \
		$(PQ_SRC)/phase0/sanity/test_blocks.py::test_attester_slashing \
		$(PQ_SRC)/phase0/finality/test_finality.py::test_finality_rule_4 \
		$(PQ_SRC)/pq/epoch_processing/test_process_justification_and_finalization.py \
		$(PQ_SRC)/pq/epoch_processing/test_process_rewards_and_penalties.py \
		$(PQ_SRC)/pq/block_processing/test_process_randao.py \
		$(PQ_SRC)/pq/block_processing/test_process_proposer_slashing.py \
		$(addprefix $(PQ_SLASHINGS)::test_,basic_double basic_surround invalid_incorrect_sig_1 invalid_incorrect_sig_2) \
		$(PQ_VOTES_$*)
	touch "$@"

$(PQ_TESTS)/%/pq/.spec-$(PQ_COMMIT): $(PQ_READY) scripts/orbit_genesis.py
	"$(PQ_SPEC)/.venv/bin/python" scripts/orbit_genesis.py "$*" "$(PQ_TESTS)"
	touch "$@"

pq-test: pq
	for preset in $(PRESETS); do \
		features=ef_tests; \
		if [ "$$preset" = minimal ]; then features=ef_tests,silver_preset/minimal; fi; \
		cargo test --locked --features "$$features" --no-fail-fast \
			--test ef_sanity_blocks --test ef_sanity_slots --test ef_epoch_processing \
			--test ef_fork --test ef_transition --test ef_finality --test ef_operations --test ef_rewards --test ef_fork_choice \
			--lib --test ef_gossip_validation --test ef_xmss -- --exact pq_xmss_verify izar_fork izar_transition \
			pq_fork_choice_ex_ante pq_fork_choice_get_head pq_fork_choice_get_parent_payload_status \
			pq_fork_choice_on_attestation pq_fork_choice_on_block pq_fork_choice_on_execution_payload_envelope \
			pq_fork_choice_payload_boost pq_fork_choice_on_payload_attestation_message \
			pq_fork_choice_payload_data_availability pq_fork_choice_payload_timeliness \
			pq_inactivity_updates pq_registry_updates pq_slashings pq_slashings_reset \
			pq_randao_mixes_reset pq_historical_summaries_update pq_participation_flag_updates \
			pq_effective_balance_updates pq_pending_consolidations pq_pending_deposits_churn \
			pq_builder_pending_payments pq_ptc_window pq_block_header pq_builder_exit_request \
			pq_execution_payload_bid pq_withdrawals pq_gossip_validation \
			pq_attesting_set_update pq_proposer_lookahead pq_pending_deposits pq_preregistration_expiry \
			pq_builder_deposit_request pq_builder_preregistration_request pq_consolidation_request \
			pq_deposit_request pq_parent_execution_payload pq_validator_preregistration_request \
			pq_voluntary_exit_request pq_withdrawal_request \
			tile::tests::gloas_production::orbit::local_payload_wins_and_commits_to_the_envelope \
			tile::tests::gloas_production::orbit::packs_mixed_votes_and_reproduces_the_signed_block \
			pq_genesis_round_trip pq_sanity_blocks pq_rejects_invalid_signatures pq_sanity_slots \
			pq_justification_and_finalization pq_rewards_and_penalties pq_rewards pq_finality \
			pq_randao pq_proposer_slashing pq_attester_slashing pq_attestation || exit 1; \
	done
