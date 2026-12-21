# Synthetic Tool Belt controller

This bundle contains the public feasibility controller and a fictional seed. It is for local evaluation. It has no authenticated administration, MCP data plane or production workset admission.

On Linux, unpack the archive and verify its SHA-256 using the accompanying checksum file. From the extracted directory:

```sh
work=$(mktemp -d)
./beltctl init -state "$work/state.json" -seed seed.json
./beltctl read -state "$work/state.json"
./beltctl allow -state "$work/state.json" -principal alice -tool demo.status
./beltctl select -state "$work/state.json" -principal alice -belt operator -expected 1
./beltctl read -state "$work/state.json"
```

The state directory must be owned by the current user with mode 0700. Remove the disposable directory when finished. The included manifest identifies the source commit and architecture. The archive is a public test artifact and has no independent signature.
