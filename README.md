# Halite ID

Single sign-on for the Halite suite: an OpenID Connect provider with users, groups,
two-factor authentication (authenticator codes, passkeys, recovery codes) and sessions.
Halite apps and Forgejo sign in through it.

Part of [Halite](https://github.com/ensui-dev/docs-halite) (MIT). The plan, design and
roadmap live in docs-halite under `id/`.

## Build and check

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check advisories bans licenses sources
```

Rust 1.100.1 (pinned in `rust-toolchain.toml`). The shared crates come from
[halite-common](https://github.com/ensui-dev/halite-common).

## Run locally

```sh
cat > /tmp/halite-id.toml <<'TOML'
data_dir = "/tmp/halite-id-data"
[web]
listen = "127.0.0.1:8081"
public_url = "http://localhost:8081"
TOML
cargo run -p halite-id -- serve --config /tmp/halite-id.toml
```

## AI usage

Halite is built with AI assistance, and every change is reviewed by a person before it is merged. See [AI_USAGE.md](AI_USAGE.md).
