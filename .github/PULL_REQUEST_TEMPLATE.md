## Summary

<!-- Briefly describe what this Pull Request changes and why. -->

## Related Issue / Discussion

<!-- Closes #123 -->

## Checklist

- [ ] Root `Cargo.toml` keeps `[dependencies]` strictly empty (zero external crates in core).
- [ ] Every modified/added `.rs` file in `src/` and `ui/hpw-ui/src-tauri/src/` is `<= 150` lines.
- [ ] `cargo test --lib` passes locally.
- [ ] `RUSTFLAGS="-D warnings" cargo check --all-targets` passes with zero warnings.
- [ ] Documentation / `CHANGELOG.md` updated if user-facing behavior changed.
