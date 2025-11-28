# VM-based Integration Testing Makefile
#
# Targets:
#   make build-base    - Build base VM image with Packer (slow, occasional)
#   make test          - Run VM-based integration tests
#   make shell         - Boot VM and SSH into it for debugging
#   make clean         - Remove ephemeral test artifacts
#   make clean-all     - Also remove base image (forces rebuild)
#
# Configuration:
#   Edit vm.conf for defaults, or create vm.conf.local for local overrides

SHELL := /bin/bash
.PHONY: build-base test shell clean clean-all check-deps check-config

# Directories
VM_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
PACKER_DIR := $(VM_DIR)packer

# Load config from vm.conf (and vm.conf.local if it exists)
LOAD_CONFIG := source $(VM_DIR)vm.conf && [ -f $(VM_DIR)vm.conf.local ] && source $(VM_DIR)vm.conf.local || true

VM_IMAGE_DIR := $(shell $(LOAD_CONFIG); echo $$VM_IMAGE_DIR)
VM_RUN_DIR := $(shell $(LOAD_CONFIG); echo $$VM_RUN_DIR)
VM_BASE_IMAGE_NAME := $(shell $(LOAD_CONFIG); echo $$VM_BASE_IMAGE_NAME)

# Version info from version script
VERSION_SCRIPT := $(VM_DIR)scripts/version.sh
VM_VERSION := $(shell $(VERSION_SCRIPT) --next)
VM_LATEST_VERSION := $(shell $(VERSION_SCRIPT) --latest)
VM_BASE_IMAGE := $(shell $(VERSION_SCRIPT) --latest-image)
VM_NEXT_IMAGE := $(shell $(VERSION_SCRIPT) --next-image)

# Validate required config
check-config:
	@[ -n "$(VM_IMAGE_DIR)" ] || (echo "Error: VM_IMAGE_DIR not set in vm.conf"; exit 1)
	@[ -n "$(VM_RUN_DIR)" ] || (echo "Error: VM_RUN_DIR not set in vm.conf"; exit 1)
	@[ -n "$(VM_BASE_IMAGE_NAME)" ] || (echo "Error: VM_BASE_IMAGE_NAME not set in vm.conf"; exit 1)

# Source files that trigger a rebuild
PACKER_SOURCES := $(wildcard $(PACKER_DIR)/*.hcl) \
                  $(wildcard $(PACKER_DIR)/scripts/*.sh) \
                  $(wildcard $(PACKER_DIR)/cidata/*)

# ============================================================================
# Prerequisites check
# ============================================================================

check-deps: check-config
	@command -v qemu-system-x86_64 >/dev/null || (echo "Error: qemu-system-x86_64 not found"; exit 1)
	@command -v qemu-img >/dev/null || (echo "Error: qemu-img not found"; exit 1)
	@command -v packer >/dev/null || (echo "Error: packer not found"; exit 1)
	@command -v cloud-localds >/dev/null || (echo "Error: cloud-localds not found (apt install cloud-image-utils)"; exit 1)
	@test -e /dev/kvm || (echo "Error: /dev/kvm not found - KVM not available"; exit 1)
	@echo "All dependencies available"

# ============================================================================
# Base image building (with auto-rebuild on source changes)
# ============================================================================

# Packer build directory (cleaned before each build)
PACKER_BUILD_DIR := $(VM_RUN_DIR)/packer-build

# Build base image - always builds a new patch version
# Use VM_NEXT_IMAGE (new version) for output, VM_BASE_IMAGE (latest) for running
build-base: $(PACKER_SOURCES) | check-deps
	@echo "==> Building base VM image version $(VM_VERSION)..."
	@echo "    Output: $(VM_NEXT_IMAGE)"
	rm -rf $(PACKER_BUILD_DIR)
	cd $(PACKER_DIR) && packer init .
	cd $(PACKER_DIR) && packer build \
		-var "output_directory=$(PACKER_BUILD_DIR)" \
		-var "image_name=$(VM_BASE_IMAGE_NAME)" \
		.
	mv $(PACKER_BUILD_DIR)/$(VM_BASE_IMAGE_NAME).qcow2 $(VM_NEXT_IMAGE)
	rm -rf $(PACKER_BUILD_DIR)
	@echo "==> Base image built: $(VM_NEXT_IMAGE)"

# Check if we have any usable base image
check-base-image:
	@if [ ! -f "$(VM_BASE_IMAGE)" ]; then \
		echo "Error: No base image found. Run 'make build-base' first."; \
		echo "       Expected: $(VM_BASE_IMAGE)"; \
		exit 1; \
	fi
	@echo "Using base image: $(VM_BASE_IMAGE)"

# ============================================================================
# Test execution
# ============================================================================

test: check-base-image
	@echo "==> Running VM-based integration tests..."
	USE_VM_TESTS=1 pytest $(VM_DIR)/../ -m "zfs or btrfs" -v

# ============================================================================
# Development / debugging
# ============================================================================

# Boot a VM and SSH into it for manual testing
shell: check-base-image
	@echo "==> Booting VM for interactive shell..."
	@$(VM_DIR)qemu/launch-vm.sh --interactive

# Show version info
version:
	@echo "Base image name: $(VM_BASE_IMAGE_NAME)"
	@echo "Latest version:  $(VM_LATEST_VERSION)"
	@echo "Next version:    $(VM_VERSION)"
	@echo "Latest image:    $(VM_BASE_IMAGE)"
	@echo "Next image:      $(VM_NEXT_IMAGE)"

# ============================================================================
# Cleanup
# ============================================================================

clean: check-config
	@echo "==> Removing ephemeral test artifacts..."
	rm -f $(VM_RUN_DIR)/overlay-*.qcow2
	rm -f $(VM_RUN_DIR)/zfs-disk-*.qcow2
	rm -f $(VM_RUN_DIR)/btrfs-disk-*.qcow2
	rm -f $(VM_RUN_DIR)/cloud-init-*.iso
	rm -rf $(VM_RUN_DIR)/ssh_keys

clean-all: clean
	@echo "==> Removing base image (will rebuild on next test)..."
	rm -f $(VM_BASE_IMAGE)
