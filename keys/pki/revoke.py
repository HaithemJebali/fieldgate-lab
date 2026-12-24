"""Revokes certificates and writes the CA's revocation list (crl.pem).
python3 revoke.py [CERT.pem ...]   add certificates, then write crl.pem"""
import datetime, os, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

certs = [os.path.abspath(p) for p in sys.argv[1:]]
os.chdir(os.path.dirname(os.path.abspath(__file__)))
ca = x509.load_pem_x509_certificate(open("ca.pem", "rb").read())
key = serialization.load_pem_private_key(open("ca-key.pem", "rb").read(), None)
revoked = set(open("revoked.txt").read().split()) if os.path.exists("revoked.txt") else set()
for path in certs:
    cert = x509.load_pem_x509_certificate(open(path, "rb").read())
    revoked.add(format(cert.serial_number, "x"))
    print(f"revoked {cert.subject.rfc4514_string()}: serial {cert.serial_number:x}")
open("revoked.txt", "w").write("".join(s + "\n" for s in sorted(revoked)))

now = datetime.datetime.now(datetime.timezone.utc)
builder = (x509.CertificateRevocationListBuilder()
           .issuer_name(ca.subject).last_update(now)
           .next_update(now + datetime.timedelta(days=30)))
for serial in revoked:
    builder = builder.add_revoked_certificate(
        x509.RevokedCertificateBuilder().serial_number(int(serial, 16))
        .revocation_date(now).build())
crl = builder.sign(key, hashes.SHA256())
open("crl.pem", "wb").write(crl.public_bytes(serialization.Encoding.PEM))
print(f"crl.pem: {len(revoked)} revoked, next update {crl.next_update_utc:%Y-%m-%d}")
