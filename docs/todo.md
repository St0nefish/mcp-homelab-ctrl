# Future / Nice-to-Have

- [x] Dependency-based execution ordering — run projects in topological order based on shared networks/volumes ownership
- [ ] Registry digest check — compare local vs remote image digests in `dcc check` to detect available updates without pulling
- [ ] Desktop notification on completion — notify when long-running operations finish
- [ ] `bollard` crate — could be useful for cleaner info retrieval in specific places, but not replacing `docker compose` wholesale (shelling out is easier and forward-compatible)
- [ ] Homebrew formula / `cargo install` publishing — needs real-world usage first
