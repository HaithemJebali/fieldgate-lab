# Support period - FieldGate 1.x

Decision: security updates for FieldGate 1.x until **31 December 2036**.
For devices placed on the market after 31 December 2031, at least five years
from the date they are placed on the market.

## Basis (CRA Article 13(8))

- Expected time in use: industrial gateways run 10 to 15 years; customers'
  maintenance contracts run 10 years.
- Customer expectation: tender documents of three key customers ask for
  10 years of security updates.
- Components: see table. The binding component is Ubuntu 24.04 LTS.

| Component | Source | Security maintenance by supplier | Lagerwerk plan |
|---|---|---|---|
| Ubuntu 24.04 LTS, main (179 packages) | Canonical | standard: May 2029; ESM (Ubuntu Pro): 2034; Legacy add-on: 2039 | Ubuntu Pro from 2029; move to the next LTS with release 2.0 |
| Ubuntu 24.04 LTS, universe (9 packages: rauc, rauc-service, tpm2-tools, dracut, dracut-core, python3-venv, python3.12-venv, python3-pip-whl, python3-setuptools-whl) | Ubuntu community; ESM-Apps with Ubuntu Pro | no guaranteed free maintenance | Ubuntu Pro (ESM-Apps); remove build-only packages (dracut, pip) from the image |
| Linux kernel 6.8 (Ubuntu) | Canonical | as Ubuntu 24.04 main | as above |
| Python packages (pymodbus, asyncua, cryptography, pyOpenSSL, paho-mqtt) | upstream projects | best effort, no dates | monitored daily (vuln/check.py); Lagerwerk backports fixes if upstream stops |
| FieldGate code | Lagerwerk | - | Lagerwerk |

Each security update remains available for download for at least 10 years
after it is issued, or until the end of the support period if that is later
(CRA Article 13(9)).

Review: every year, and whenever a component changes its support.
