# FieldGate lab

Companion code for **Securing Industrial Devices – A Hands-On Guide for OT and IIoT Products**
(Hands-On Product Security, Book 1) by Haithem Jebali.

> **Warning: FieldGate 1.0 is insecure on purpose.** It has a debug shell, default passwords, a
> hard-coded MQTT password, command injection and an unsigned update upload for you to find, exploit
> and fix. Run it only in the QEMU lab on your own machine. All passwords in this repository and in
> the book are lab passwords – never use them for a real device.

## What is in here

The repository holds the lab as it stands at the end of the book: FieldGate 1.6.1, with Secure Boot,
dm-verity, TPM-sealed device keys, protocol security, signed A/B updates, logging, SBOM, fuzzing,
PSIRT and the technical documentation. The versions you build on the way are kept next to it:

| Chapter | FieldGate | Files |
| --- | --- | --- |
| 2 Building the Lab | 1.0 | `image/build-1.0.sh`, `image/overlay-1.0/`, `image/repart.d-1.0/`, `run-1.0.sh`, `host/`, `attack/` |
| 3, 4 Threat model and requirements | 1.0 | `threatmodel/`, `tests/test_security.py` |
| 5–7 Attacks | 1.0 | `attack/` |
| 8 Secure Boot and the Chain of Trust | 1.0 with Secure Boot | `image/build-2.0.sh`, `run-2.0.sh`, `image/repart.d/` |
| 9 Hardening Embedded Linux | 1.1 | current `image/overlay/` (units, sysusers, sshd) |
| 10 Securing Industrial Protocols | 1.2 | `image/overlay-1.2/`, `keys/pki/issue.sh`, `host/mosquitto.conf`, `host/acl` |
| 11 Device Identity, Keys and Certificates | 1.3 | `image/overlay-1.3/`, `image/build-1.3.sh`, `keys/pki/revoke.py` |
| 12 Secure Firmware Updates | 1.4 | `image/overlay-1.4/`, `image/make-bundle.sh`, `keys/update/` |
| 13 Logging and Detection | 1.5 | `image/build-1.5.sh`, `ids/` |
| 14 SBOM and Vulnerability Management | 1.6.0 | `image/build.sh` (SBOM step), `vuln/` |
| 15 Security Testing in the Pipeline | 1.6.1 | `fuzz/`, `sast/`, `ci/`, `.github/workflows/release.yml` |
| 16 Vulnerability Handling and Disclosure | 1.6.1 | `psirt/` |
| 17 Evidence and Conformity | 1.6.1 | `compliance/` |

`image/build.sh` and `image/overlay/` always build the newest version. To build an earlier one, use
the matching `build-*.sh`, as the chapters describe.

## What is not in here

- **Private keys.** `keys/` contains only the scripts and configuration files. Create your own
  Secure Boot keys (Chapter 8), SSH service CA and technician key (Chapter 9), device CA (Chapter 10),
  update CA and signing key (Chapter 12) and PSIRT OpenPGP key (Chapter 16) with the commands in the
  book. The public parts in `image/overlay*/` (`lagerwerk-ca.pem`, `keyring.pem`,
  `lagerwerk_service_ca.pub`) are the author's; replace them with yours as the chapters show, or your
  devices will not trust your certificates.
- **Build output, disk images, update bundles and test devices.** They are created by the build
  (several GB) and listed in `.gitignore`.
- **The CSAF and CVSS schemas** for Chapter 16: download them from `oasis-tcs/csaf` into `psirt/schema/`.

## Quick start

On Ubuntu 24.04 with the packages of Chapter 2 installed:

```text
sudo image/build-1.0.sh
./run-1.0.sh
python3 host/plc_sim.py
```

Appendix A of the book lists the ports, accounts, tool versions and commands.

## Reporting problems

The vulnerabilities in FieldGate 1.0 are by design, so please don't report them. Errors in the book
or in the lab instructions are welcome as GitHub issues. See SECURITY.md.

## License

The code in this repository is licensed under the MIT License (see LICENSE).
The book text is not part of this repository and remains under the author's copyright.
