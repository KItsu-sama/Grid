# Device Pairing Flow
## Overview
Grid uses a role-based device identity system with explicit approval for new devices joining the network.
### Roles
- MAIN: Trusted main device with full permissions
- WORKER: Can synchronize folders, send-only capabilities
- CLIENT: Limited capabilities, receives updates only
### Pairing Flow
1. Seed node generates initial configuration with device identity keys
2. Joining device runs preflight to detect Grid environment
3. Approve peer with explicit device ID and name
4. syncconfig.json generated with approved device details
5. Device registered in trust store with public key verification
6. Role assigned based on device type (MAIN/WORKER/CLIENT)
