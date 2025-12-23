# Test Coverage Improvement Plan

**Branch:** `test/improve-coverage-2025-12-23`
**Instructions:** Delete completed items as you go.

---

## Phase 5: Improve Existing Tests

- [ ] Add `match=` patterns to `pytest.raises()` in unit tests:
  - `deployer/tests/unit/test_ssh.py` (~15 locations)
  - `deployer/tests/unit/test_zfs.py` (~8 locations)
  - `deployer/tests/unit/test_btrfs.py` (~8 locations)
  - `deployer/tests/unit/test_deployment.py` (~10 locations)

- [ ] Parameterize repetitive tests where beneficial

---

## Out of Scope
- Git rollback integration testing
- Disk full / quota exceeded scenarios
- Gitea state tracking integration tests
