# FieldGate security manual (1.6.1)

## 1. Manufacturer and contact
Lagerwerk Automation GmbH, Beispielweg 1, 12345 Musterstadt, Germany.
Report vulnerabilities to security@lagerwerk.example (PSIRT key and
disclosure policy: https://lagerwerk.example/.well-known/security.txt).
Advisories: https://lagerwerk.example/.well-known/csaf/provider-metadata.json

## 2. Intended purpose and security environment
FieldGate connects one PLC (Modbus/TCP, cell network) with the plant network
(Modbus/TCP Security, OPC UA) and a central broker (MQTT over TLS). It is
installed in a locked control cabinet. The cell network between FieldGate and
the PLC must not be reachable from other networks.

Security functions: secure boot with verified root file system, signed A/B
updates with rollback protection, device certificate with a TPM-protected
key, authentication and roles for all write access, input validation,
security event log, no default passwords.

## 3. Residual risks
- **Physical access (T16):** the serial console offers no login (no account
  has a password), and secure boot refuses foreign software. But a person who
  removes the storage can read the data partition: security log, password
  hashes, certificates (not the device key, which only this device's TPM can
  unseal). Keep the cabinet locked and its keys managed.
- **Plain Modbus to the PLC:** the cell network carries unauthenticated
  Modbus/TCP, because the PLC supports nothing else. Anyone in the cell
  network can control the PLC directly. Keep it isolated.
- **Shared accounts:** OPC UA accounts with the engineer role can change
  setpoints. Create one account per person or contractor; remove accounts
  that are no longer needed.

## 4. Commissioning
1. Mount the device; connect the cell port to the PLC, the plant port to the
   plant network.
2. Create the device key and certificate request on the device
   (`fieldgate-csr`), have it signed by your CA or by the Lagerwerk device CA,
   install the certificate.
3. Install the certificate revocation list of your CA.
4. Set the web password (`fieldgate-passwd`, at least 12 characters) and
   create the OPC UA users (`fieldgate-opcua-user NAME operator|engineer`).
5. Forward the security event log (`SECURITY event=...` lines in the journal)
   to your monitoring system.

## 5. Updates
Lagerwerk publishes security updates free of charge until the end of the
support period (31 December 2036). Updates are signed RAUC bundles and are
installed with the web interface or `rauc install`. The device installs the
update in the inactive slot, starts it once, and keeps it only if the gateway
service runs. Updates are not installed automatically: production plants plan
their changes. Subscribe to the CSAF feed or to the advisory e-mail to learn
about updates.

## 6. Decommissioning
Before a device leaves your site:
1. Revoke its certificate at your CA.
2. As root on the device:
   ```
   systemctl stop fieldgated fieldgate-webui
   rm -rf /var/lib/fieldgate/tls /var/lib/fieldgate/opcua-users \
          /var/lib/fieldgate/crl /var/lib/fieldgate-web/passwd /var/lib/ssh
   journalctl --rotate && journalctl --vacuum-time=1s
   tpm2_clear -c l
   ```
   Clearing the TPM makes the sealed device key unusable for good. Deleted
   files may remain recoverable on the flash storage; if the device leaves for
   an untrusted party, remove and destroy the storage.
3. After the next start, the device must be commissioned again.

## 7. Software bill of materials
The SBOM (CycloneDX) and the VEX document of each release are available on
request from security@lagerwerk.example.
