// TODO: Syncthing adapter (optional interop). Wraps syncthing if present.
//
// NOTE: adapter, not a reimplementation of sync protocol.
//
// Possible integration:
//   - Detect if syncthing is running locally (connect to its REST API)
//   - Use syncthing for file sync, Grid for trust/discovery
//   - Or: run syncthing as a library for the sync/ module
//
// NOTE: Syncthing REST API on localhost:8384 (configurable).