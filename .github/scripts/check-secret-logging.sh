#!/bin/sh
#
# A log field must not carry key material — not whole, not a prefix.
#
# Until 2026-09-24 the X3DH and ratchet code logged the first bytes of the root key, of every
# DH output and of the *private* identity and signed prekeys, at `info`. Every one of those
# lines was written as a tracing field formatted straight from `hex::encode(...)`, so that is
# the shape this rejects. No line needs a key: say which one by its id, role or length.
#
# Run by CI (job `test`) and by .githooks/pre-push.

set -eu
cd "$(git rev-parse --show-toplevel)"

fail=0

# 1. A tracing field formatted directly from raw bytes: `name = %hex::encode(...)`.
if grep -rnE '[%?]hex::encode\(' src --include='*.rs'; then
    echo "::error::tracing field built from hex::encode — name the key by its id, role or length"
    fail=1
fi

# 2. A tracing field whose very name says it is secret: `ik_priv_prefix = %...`, `secret = ?...`.
if grep -rnE '^\s*[a-z0-9_]*(priv|secret)[a-z0-9_]*\s*=\s*[%?]' src --include='*.rs'; then
    echo "::error::tracing field named as a private key / secret"
    fail=1
fi

# 3. A session id written whole. It is an AD component and the one secret between a forged first
#    message and the initiator's empty receiving chain; `id_prefix` is enough to correlate lines.
if grep -rnE '^\s*session_id\s*=\s*[%?]' src --include='*.rs' | grep -v 'id_prefix(' | grep -v '/tests\.rs:'; then
    echo "::error::session_id logged whole — use double_ratchet::id_prefix"
    fail=1
fi

# 4. A line below `warn`. The app's log takes warnings and errors only (`src/core_log.rs`), so
#    anything lower is written for nobody. 69 such lines went on 2026-12-23; each side of a
#    handshake derived two public keys only to print them.
if grep -rnE '\b(info|debug|trace)!\(' src --include='*.rs' | grep -v '^src/core_log\.rs:'; then
    echo "::error::log line below warn: nothing reads it — make it a warning or remove it"
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "secret-logging check: ok"
