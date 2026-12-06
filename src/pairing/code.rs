// Pairing codes (short human-readable codes) as fallback to QR.
//
// TODO: Implement short pairing codes:
//   - Generate: 6-8 char code (e.g. "A3B7X9") tied to a pending request
//   - Exchange: Out-of-band (verbal, SMS) -> other device enters code
//   - Verify: Code matches pending request -> approve
//
// NOTE: Codes should expire (e.g. 5 minutes) for security.
// NOTE: Use HMAC(secret, device_id) truncated for code generation.
