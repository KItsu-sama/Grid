// QR code encoding/decoding for out-of-band pairing exchange.
//
// TODO: Implement QR code pairing:
//   - Encode: DeviceId + public key + connection info -> QR code
//   - Decode: Scan QR -> extract peer info -> start pairing
//
// NOTE: Add qrcode crate to Cargo.toml.
// NOTE: QR payload format (compact):
//   grid://<device-id-hex>/<pubkey-hex>/<host:port>
//
// NOTE: Alternative to manual code entry (pairing/code.rs).
