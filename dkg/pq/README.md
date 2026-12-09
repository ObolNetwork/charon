# dkg/pq: experimental post-quantum key ceremony

`charon alpha pq dkg` runs a dealerless threshold leanXMSS key ceremony for the operators, threshold and validators of
an existing cluster definition or cluster lock, over charon's own p2p stack.

The ceremony is implemented by **tlxmss**, a work-in-progress threshold leanXMSS library (Rust) that will be released
as open source. It is an experimental proof of concept without a security audit: do not use it with real funds.

## Build

The package links the tlxmss static library through cgo behind the `pq` build tag. Without the tag, charon builds and
tests as usual and the command returns "charon built without PQ support".

```sh
# In the tlxmss repository: target/release/libtlxmss.a
cargo build --release

# In charon: point the linker at the library and build with the tag.
export TLXMSS_LIB_DIR=/path/to/tlxmss/target/release
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go build -tags pq -o charon .
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go test -tags pq ./dkg/pq/
```

`tlxmss.h` is vendored from the tlxmss repository (`include/tlxmss.h`); keep it in step with the library version.

## Files

- `config.go`, `run.go`: the command, definition/lock loading, p2p setup and the ceremony loop (one ceremony per
  validator, sequentially).
- `transport.go`: the `/charon/pq/dkg/0.1.0` libp2p protocol carrying the opaque tlxmss frames.
- `lock.go`: the experimental v2.0.0 PQ cluster lock.
- `metrics.go`, `report.go`: Prometheus metrics and the JSON report.
- `tlxmss.go`, `signer.go` (tag `pq`): the cgo bindings; `stub.go` (no tag): the unsupported build.
